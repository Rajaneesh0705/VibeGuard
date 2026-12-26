"""Sandbox runner that builds and boots untrusted target apps in isolated Docker containers."""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

SUPPORTED_LTS_MAJORS = (20, 22, 24)
DEFAULT_NODE_MAJOR = 22
CONTAINER_PORT = 3000
BUILD_TIMEOUT_SECONDS = 300.0
BOOT_TIMEOUT_SECONDS = 30.0
MAX_LIFETIME_SECONDS = 1800
HEALTH_POLL_INTERVAL_SECONDS = 0.5

MEMORY_LIMIT = "512m"
CPU_LIMIT = "1"
PIDS_LIMIT = "128"
NON_ROOT_UID_GID = "1000:1000"

MANAGED_LABEL = "vibeguard.managed=true"

IGNORED_DIRS = {"node_modules", "dist", ".git", "data", "__pycache__"}
IGNORED_FILE_PATTERNS = (
    ".env",
    ".env.local",
    ".env.*.local",
    "*.db",
    "*.db-wal",
    "*.db-shm",
    "*.sqlite",
    "*.sqlite3",
)


def _result(
    *,
    success: bool,
    stack: str | None = None,
    app_url: str | None = None,
    container_id: str | None = None,
    stage_failed: str | None = None,
    error: str | None = None,
    logs: str = "",
) -> dict[str, Any]:
    return {
        "success": success,
        "stack": stack,
        "app_url": app_url,
        "container_id": container_id,
        "stage_failed": stage_failed,
        "error": error,
        "logs": logs,
    }


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _has_vite_config(root: Path) -> bool:
    for base in (root, root / "client", root / "frontend"):
        for ext in ("js", "mjs", "cjs", "ts"):
            if (base / f"vite.config.{ext}").is_file():
                return True
    return False


def detect_stack(repo_path: Path) -> tuple[str | None, dict[str, Any] | None]:
    """Detect whether repo_path is a supported Node/Express + Vite app."""
    pkg = _read_json(repo_path / "package.json")
    if pkg is None:
        return None, None

    deps: dict[str, Any] = {}
    for key in ("dependencies", "devDependencies"):
        section = pkg.get(key)
        if isinstance(section, dict):
            deps.update(section)

    client_pkg = _read_json(repo_path / "client" / "package.json")
    client_deps: dict[str, Any] = {}
    if client_pkg:
        for key in ("dependencies", "devDependencies"):
            section = client_pkg.get(key)
            if isinstance(section, dict):
                client_deps.update(section)

    has_express = "express" in deps
    has_vite = (
        "vite" in deps
        or "vite" in client_deps
        or "@vitejs/plugin-react" in deps
        or "@vitejs/plugin-react" in client_deps
        or _has_vite_config(repo_path)
    )

    if has_express and has_vite:
        return "node-express-vite", pkg
    return None, None


def select_node_image(pkg: dict[str, Any]) -> str:
    """Select a supported Node LTS Debian-slim image matching the project."""
    engines = pkg.get("engines")
    node_spec = engines.get("node") if isinstance(engines, dict) else None
    if isinstance(node_spec, str):
        match = re.search(r"(\d{2})", node_spec)
        if match:
            major = int(match.group(1))
            if major in SUPPORTED_LTS_MAJORS:
                return f"node:{major}-bookworm-slim"
    return f"node:{DEFAULT_NODE_MAJOR}-bookworm-slim"


def _copy_ignore(_directory: str, entries: list[str]) -> set[str]:
    ignored: set[str] = set()
    for name in entries:
        if name in IGNORED_DIRS:
            ignored.add(name)
            continue
        for pattern in IGNORED_FILE_PATTERNS:
            if fnmatch.fnmatch(name, pattern):
                ignored.add(name)
                break
    return ignored


def stage_build_context(repo_path: Path, pkg: dict[str, Any], temp_dir: Path) -> Path:
    """Copy filtered repo files into temp_dir/context and generate hardened Dockerfile."""
    context_dir = temp_dir / "context"
    shutil.copytree(repo_path, context_dir, ignore=_copy_ignore)

    scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
    base_image = select_node_image(pkg)

    lines = [
        f"FROM {base_image}",
        "RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ && rm -rf /var/lib/apt/lists/*",
        "WORKDIR /app",
        "COPY package*.json ./",
        "RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi",
        "COPY . .",
    ]

    if "build" in scripts:
        lines.append("RUN npm run build")

    lines.extend([
        "RUN mkdir -p /app/data && chown -R node:node /app",
        "USER node",
        "ENV NODE_ENV=production",
        f"EXPOSE {CONTAINER_PORT}",
    ])

    if "start" in scripts:
        cmd = ["timeout", "--signal=TERM", "--kill-after=10", str(MAX_LIFETIME_SECONDS), "npm", "start"]
    elif (context_dir / "server" / "index.js").is_file():
        cmd = ["timeout", "--signal=TERM", "--kill-after=10", str(MAX_LIFETIME_SECONDS), "node", "server/index.js"]
    else:
        cmd = ["timeout", "--signal=TERM", "--kill-after=10", str(MAX_LIFETIME_SECONDS), "node", "index.js"]

    lines.append(f"CMD {json.dumps(cmd)}")

    dockerfile_path = temp_dir / "Dockerfile"
    dockerfile_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dockerfile_path


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _run_docker(args: list[str], timeout: float | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _get_container_logs(container_id: str) -> str:
    try:
        proc = _run_docker(["logs", container_id], timeout=10)
        return (proc.stdout + proc.stderr).strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _cleanup_run_resources(run_id: str) -> None:
    """Remove all containers and networks tagged with vibeguard.run=<run_id>."""
    try:
        ps_proc = _run_docker(["ps", "-aq", "--filter", f"label=vibeguard.run={run_id}"], timeout=10)
        cids = [line.strip() for line in ps_proc.stdout.splitlines() if line.strip()]
        if cids:
            _run_docker(["rm", "-f", *cids], timeout=20)
    except (OSError, subprocess.SubprocessError):
        pass

    try:
        net_proc = _run_docker(["network", "ls", "-q", "--filter", f"label=vibeguard.run={run_id}"], timeout=10)
        nids = [line.strip() for line in net_proc.stdout.splitlines() if line.strip()]
        if nids:
            _run_docker(["network", "rm", *nids], timeout=15)
    except (OSError, subprocess.SubprocessError):
        pass


def _is_container_running(container_id: str) -> bool:
    try:
        proc = _run_docker(["inspect", "-f", "{{.State.Running}}", container_id], timeout=10)
        return proc.returncode == 0 and proc.stdout.strip().lower() == "true"
    except (OSError, subprocess.SubprocessError):
        return False


def _probe_url(url: str) -> int | None:
    try:
        with urllib.request.urlopen(url, timeout=2.0) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as err:
        return int(err.code)
    except (urllib.error.URLError, OSError):
        return None


def _wait_for_health(app_url: str, container_id: str, timeout_seconds: float) -> tuple[bool, str | None]:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if not _is_container_running(container_id):
            return False, "Container exited before becoming healthy"

        status = _probe_url(f"{app_url}/health")
        if status is not None and 200 <= status < 300:
            return True, None
        if status == 404:
            root_status = _probe_url(f"{app_url}/")
            if root_status is not None and 200 <= root_status < 300:
                return True, None

        time.sleep(HEALTH_POLL_INTERVAL_SECONDS)

    return False, f"Timed out waiting for {app_url}/health after {timeout_seconds:.0f}s"


def _parse_env_vars(env_list: list[str] | None) -> tuple[list[tuple[str, str]], str | None]:
    parsed: list[tuple[str, str]] = []
    for item in env_list or []:
        if "=" not in item:
            return [], f"Invalid --env format (expected KEY=VALUE): {item.split('=', 1)[0]}"
        key, value = item.split("=", 1)
        if not key or any(ch.isspace() for ch in key):
            return [], "Invalid --env variable name"
        parsed.append((key, value))
    return parsed, None


def _start_proxy_container(
    *,
    run_id: str,
    net_name: str,
    app_name: str,
    host_port: int,
    base_image: str,
) -> tuple[str | None, str | None]:
    """Start a lightweight TCP proxy bridging 127.0.0.1:host_port to app_name:3000 on internal net."""
    proxy_name = f"vibeguard-proxy-{run_id}"
    proxy_script = (
        "const net=require('net');"
        f"net.createServer(c=>{{const s=net.connect({CONTAINER_PORT},'{app_name}');"
        "c.pipe(s);s.pipe(c);"
        "c.on('error',()=>s.destroy());s.on('error',()=>c.destroy());"
        f"}}).listen({CONTAINER_PORT},'0.0.0.0');"
    )

    create_proc = _run_docker(
        [
            "create",
            "--name",
            proxy_name,
            "--label",
            MANAGED_LABEL,
            "--label",
            f"vibeguard.run={run_id}",
            "--label",
            "vibeguard.role=proxy",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--memory=64m",
            "--memory-swap=64m",
            "--pids-limit=32",
            "--user",
            NON_ROOT_UID_GID,
            "-p",
            f"127.0.0.1:{host_port}:{CONTAINER_PORT}",
            base_image,
            "timeout",
            "--signal=TERM",
            "--kill-after=10",
            str(MAX_LIFETIME_SECONDS),
            "node",
            "-e",
            proxy_script,
        ],
        timeout=30,
    )
    if create_proc.returncode != 0:
        return None, (create_proc.stdout + create_proc.stderr).strip() or "Failed to create proxy container"

    proxy_id = create_proc.stdout.strip()
    conn_proc = _run_docker(["network", "connect", net_name, proxy_name], timeout=15)
    if conn_proc.returncode != 0:
        return None, (conn_proc.stdout + conn_proc.stderr).strip() or "Failed to connect proxy to internal network"

    start_proc = _run_docker(["start", proxy_name], timeout=15)
    if start_proc.returncode != 0:
        return None, (start_proc.stdout + start_proc.stderr).strip() or "Failed to start proxy container"

    return proxy_id, None


def start_app(
    repo_path_str: str,
    *,
    env_vars: list[str] | None = None,
    build_timeout: float = BUILD_TIMEOUT_SECONDS,
    boot_timeout: float = BOOT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Detect stack, build Docker image, start hardened isolated container, and wait for health."""
    parsed_env, env_err = _parse_env_vars(env_vars)
    if env_err:
        return _result(success=False, stage_failed="detect", error=env_err)

    repo_path = Path(repo_path_str).resolve()
    if not repo_path.is_dir():
        return _result(
            success=False,
            stage_failed="detect",
            error=f"Repository path does not exist: {repo_path}",
        )

    stack, pkg = detect_stack(repo_path)
    if stack is None or pkg is None:
        return _result(
            success=False,
            stack="unsupported stack",
            stage_failed="detect",
            error="unsupported stack: expected Node/Express with a Vite frontend",
        )

    run_id = uuid.uuid4().hex[:12]
    temp_dir = Path(tempfile.mkdtemp(prefix="vibeguard-"))
    base_image = select_node_image(pkg)
    net_name = f"vibeguard-net-{run_id}"
    app_name = f"vibeguard-app-{run_id}"
    image_tag = f"vibeguard-img-{run_id}"

    try:
        dockerfile_path = stage_build_context(repo_path, pkg, temp_dir)

        try:
            build_proc = _run_docker(
                [
                    "build",
                    "--label",
                    MANAGED_LABEL,
                    "--label",
                    f"vibeguard.run={run_id}",
                    "--label",
                    "vibeguard.role=image",
                    "-t",
                    image_tag,
                    "-f",
                    str(dockerfile_path),
                    str(temp_dir / "context"),
                ],
                timeout=build_timeout,
            )
        except FileNotFoundError:
            return _result(
                success=False,
                stack=stack,
                stage_failed="build",
                error="Docker CLI ('docker') not found on PATH",
            )
        except subprocess.TimeoutExpired:
            return _result(
                success=False,
                stack=stack,
                stage_failed="build",
                error=f"Docker build timed out after {build_timeout:.0f}s",
            )

        build_logs = (build_proc.stdout + build_proc.stderr).strip()
        if build_proc.returncode != 0:
            return _result(
                success=False,
                stack=stack,
                stage_failed="build",
                error=f"Docker build failed with exit code {build_proc.returncode}",
                logs=build_logs,
            )

        net_proc = _run_docker(
            [
                "network",
                "create",
                "--internal",
                "--label",
                MANAGED_LABEL,
                "--label",
                f"vibeguard.run={run_id}",
                "--label",
                "vibeguard.role=network",
                net_name,
            ],
            timeout=15,
        )
        if net_proc.returncode != 0:
            _cleanup_run_resources(run_id)
            return _result(
                success=False,
                stack=stack,
                stage_failed="run",
                error="Failed to create internal Docker network",
                logs=(net_proc.stdout + net_proc.stderr).strip(),
            )

        jwt_secret = secrets.token_hex(32)
        run_args = [
            "run",
            "-d",
            "--name",
            app_name,
            "--network",
            net_name,
            "--label",
            MANAGED_LABEL,
            "--label",
            f"vibeguard.run={run_id}",
            "--label",
            "vibeguard.role=app",
            f"--memory={MEMORY_LIMIT}",
            f"--memory-swap={MEMORY_LIMIT}",
            f"--cpus={CPU_LIMIT}",
            f"--pids-limit={PIDS_LIMIT}",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user",
            NON_ROOT_UID_GID,
            "-e",
            f"PORT={CONTAINER_PORT}",
            "-e",
            f"JWT_SECRET={jwt_secret}",
        ]
        for key, value in parsed_env:
            run_args.extend(["-e", f"{key}={value}"])
        run_args.append(image_tag)

        run_proc = _run_docker(run_args, timeout=30)
        if run_proc.returncode != 0:
            _cleanup_run_resources(run_id)
            return _result(
                success=False,
                stack=stack,
                stage_failed="run",
                error=f"Docker run failed with exit code {run_proc.returncode}",
                logs=build_logs,
            )

        container_id = run_proc.stdout.strip()
        host_port = _find_free_port()
        _proxy_id, proxy_err = _start_proxy_container(
            run_id=run_id,
            net_name=net_name,
            app_name=app_name,
            host_port=host_port,
            base_image=base_image,
        )
        if proxy_err:
            _cleanup_run_resources(run_id)
            return _result(
                success=False,
                stack=stack,
                stage_failed="run",
                error=proxy_err,
                logs=build_logs,
            )

        app_url = f"http://127.0.0.1:{host_port}"
        healthy, health_err = _wait_for_health(app_url, container_id, boot_timeout)
        container_logs = _get_container_logs(container_id)
        if not healthy:
            _cleanup_run_resources(run_id)
            return _result(
                success=False,
                stack=stack,
                stage_failed="health",
                error=health_err,
                logs=container_logs or build_logs,
            )

        return _result(
            success=True,
            stack=stack,
            app_url=app_url,
            container_id=container_id,
            logs=container_logs,
        )
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def stop_app(container_id: str) -> dict[str, Any]:
    """Stop and remove the app container, its proxy container, and its internal network."""
    try:
        inspect_proc = _run_docker(
            ["inspect", "-f", "{{index .Config.Labels \"vibeguard.run\"}}", container_id],
            timeout=10,
        )
    except FileNotFoundError:
        return {
            "success": False,
            "container_id": container_id,
            "error": "Docker CLI ('docker') not found on PATH",
        }
    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "container_id": container_id,
            "error": "Timed out inspecting container",
        }

    if inspect_proc.returncode != 0:
        return {
            "success": False,
            "container_id": container_id,
            "error": (inspect_proc.stdout + inspect_proc.stderr).strip() or f"Exit code {inspect_proc.returncode}",
        }

    run_id = inspect_proc.stdout.strip()
    if run_id:
        _cleanup_run_resources(run_id)
    else:
        _run_docker(["rm", "-f", container_id], timeout=15)

    return {
        "success": True,
        "container_id": container_id,
        "error": None,
    }


def cleanup_resources() -> dict[str, Any]:
    """Remove all containers, networks, and images labelled with vibeguard.managed=true."""
    removed_containers: list[str] = []
    removed_networks: list[str] = []
    removed_images: list[str] = []
    errors: list[str] = []

    try:
        ps_proc = _run_docker(["ps", "-aq", "--filter", f"label={MANAGED_LABEL}"], timeout=10)
        cids = [line.strip() for line in ps_proc.stdout.splitlines() if line.strip()]
        if cids:
            rm_proc = _run_docker(["rm", "-f", *cids], timeout=30)
            if rm_proc.returncode == 0:
                removed_containers = cids
            else:
                errors.append((rm_proc.stdout + rm_proc.stderr).strip())

        net_proc = _run_docker(["network", "ls", "-q", "--filter", f"label={MANAGED_LABEL}"], timeout=10)
        nids = [line.strip() for line in net_proc.stdout.splitlines() if line.strip()]
        if nids:
            net_rm = _run_docker(["network", "rm", *nids], timeout=20)
            if net_rm.returncode == 0:
                removed_networks = nids
            else:
                errors.append((net_rm.stdout + net_rm.stderr).strip())

        img_proc = _run_docker(["image", "ls", "-q", "--filter", f"label={MANAGED_LABEL}"], timeout=10)
        iids = [line.strip() for line in img_proc.stdout.splitlines() if line.strip()]
        if iids:
            img_rm = _run_docker(["rmi", "-f", *iids], timeout=30)
            if img_rm.returncode == 0:
                removed_images = iids
            else:
                errors.append((img_rm.stdout + img_rm.stderr).strip())
    except FileNotFoundError:
        return {
            "success": False,
            "removed_containers": removed_containers,
            "removed_networks": removed_networks,
            "removed_images": removed_images,
            "error": "Docker CLI ('docker') not found on PATH",
        }
    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "removed_containers": removed_containers,
            "removed_networks": removed_networks,
            "removed_images": removed_images,
            "error": "Timed out cleaning up Docker resources",
        }

    return {
        "success": len(errors) == 0,
        "removed_containers": removed_containers,
        "removed_networks": removed_networks,
        "removed_images": removed_images,
        "error": "; ".join(errors) if errors else None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m sandbox.runner")
    subparsers = parser.add_subparsers(dest="command", required=True)

    start_parser = subparsers.add_parser("start", help="Build and start an app in Docker")
    start_parser.add_argument("repo_path", help="Path to the target application repository")
    start_parser.add_argument(
        "--env",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Environment variable to pass to the app container (repeatable)",
    )

    stop_parser = subparsers.add_parser("stop", help="Stop and remove a sandbox container and its network")
    stop_parser.add_argument("container_id", help="Docker app container ID to stop and remove")

    subparsers.add_parser("cleanup", help="Remove all Docker resources labelled by VibeGuard")

    args = parser.parse_args(argv)
    if args.command == "start":
        result = start_app(args.repo_path, env_vars=args.env)
        print(json.dumps(result, indent=2))
        return 0 if result["success"] else 1

    if args.command == "stop":
        result = stop_app(args.container_id)
        print(json.dumps(result, indent=2))
        return 0 if result["success"] else 1

    result = cleanup_resources()
    print(json.dumps(result, indent=2))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
