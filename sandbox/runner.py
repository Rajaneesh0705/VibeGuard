"""Sandbox runner that builds and boots target apps in Docker."""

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
HEALTH_TIMEOUT_SECONDS = 30.0
HEALTH_POLL_INTERVAL_SECONDS = 0.5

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
    """Copy filtered repo files into temp_dir/context and generate Dockerfile."""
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

    lines.append("ENV NODE_ENV=production")
    lines.append(f"EXPOSE {CONTAINER_PORT}")

    if "start" in scripts:
        lines.append('CMD ["npm", "start"]')
    elif (context_dir / "server" / "index.js").is_file():
        lines.append('CMD ["node", "server/index.js"]')
    else:
        lines.append('CMD ["node", "index.js"]')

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


def _remove_container(container_id: str | None) -> None:
    if not container_id:
        return
    try:
        _run_docker(["rm", "-f", container_id], timeout=15)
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


def start_app(repo_path_str: str, timeout_seconds: float = HEALTH_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Detect stack, build Docker image, start container, and wait for health."""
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

    temp_dir = Path(tempfile.mkdtemp(prefix="vibeguard-"))
    container_id: str | None = None
    try:
        dockerfile_path = stage_build_context(repo_path, pkg, temp_dir)
        image_tag = f"vibeguard-{uuid.uuid4().hex[:12]}"

        try:
            build_proc = _run_docker(
                ["build", "-t", image_tag, "-f", str(dockerfile_path), str(temp_dir / "context")],
                timeout=300,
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
                error="Docker build timed out",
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

        host_port = _find_free_port()
        jwt_secret = secrets.token_hex(32)
        run_proc = _run_docker(
            [
                "run",
                "-d",
                "-p",
                f"127.0.0.1:{host_port}:{CONTAINER_PORT}",
                "-e",
                f"PORT={CONTAINER_PORT}",
                "-e",
                f"JWT_SECRET={jwt_secret}",
                image_tag,
            ],
            timeout=30,
        )

        if run_proc.returncode != 0:
            run_logs = (run_proc.stdout + run_proc.stderr).strip()
            return _result(
                success=False,
                stack=stack,
                stage_failed="run",
                error=f"Docker run failed with exit code {run_proc.returncode}",
                logs=run_logs or build_logs,
            )

        container_id = run_proc.stdout.strip()
        app_url = f"http://127.0.0.1:{host_port}"

        healthy, health_err = _wait_for_health(app_url, container_id, timeout_seconds)
        container_logs = _get_container_logs(container_id)
        if not healthy:
            _remove_container(container_id)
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
    """Stop and remove a running sandbox container."""
    try:
        proc = _run_docker(["rm", "-f", container_id], timeout=15)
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
            "error": "Timed out stopping container",
        }

    if proc.returncode != 0:
        return {
            "success": False,
            "container_id": container_id,
            "error": (proc.stdout + proc.stderr).strip() or f"Exit code {proc.returncode}",
        }
    return {
        "success": True,
        "container_id": container_id,
        "error": None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m sandbox.runner")
    subparsers = parser.add_subparsers(dest="command", required=True)

    start_parser = subparsers.add_parser("start", help="Build and start an app in Docker")
    start_parser.add_argument("repo_path", help="Path to the target application repository")

    stop_parser = subparsers.add_parser("stop", help="Stop and remove a sandbox container")
    stop_parser.add_argument("container_id", help="Docker container ID to stop and remove")

    args = parser.parse_args(argv)
    if args.command == "start":
        result = start_app(args.repo_path)
        print(json.dumps(result, indent=2))
        return 0 if result["success"] else 1

    result = stop_app(args.container_id)
    print(json.dumps(result, indent=2))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
