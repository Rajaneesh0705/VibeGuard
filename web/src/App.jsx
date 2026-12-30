import React, { useEffect, useState } from 'react';

const STAGES = ['clone', 'static', 'sandbox', 'verifier', 'cleanup', 'done'];

function categoryRank(cat) {
  const c = (cat || '').toLowerCase();
  if (c.includes('cross-user') || c.includes('bola') || c.includes('idor')) return 0;
  if (c.includes('auth')) return 1;
  if (c.includes('secret')) return 2;
  if (c.includes('injection') || c.includes('xss') || c.includes('eval')) return 3;
  if (c.includes('requirement')) return 4;
  if (c.includes('input')) return 5;
  if (c.includes('dependenc') || c.includes('typosquat') || c.includes('cve') || c.includes('advisory')) return 7;
  return 6;
}

function isDependencyCategory(cat) {
  return categoryRank(cat) === 7;
}

function groupByCategory(findings) {
  const groups = {};
  for (const f of findings || []) {
    const cat = f.category || 'Other';
    if (!groups[cat]) groups[cat] = [];
    groups[cat].push(f);
  }
  return Object.entries(groups).sort(([a], [b]) => categoryRank(a) - categoryRank(b));
}

function parseVersion(v) {
  return String(v || '')
    .replace(/^v/i, '')
    .split(/[.+-]/)
    .map((p) => {
      const n = parseInt(p, 10);
      return Number.isNaN(n) ? 0 : n;
    });
}

function compareVersions(a, b) {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const da = pa[i] || 0;
    const db = pb[i] || 0;
    if (da !== db) return da - db;
  }
  return 0;
}

function groupDependencies(items) {
  const groups = {};
  for (const f of items) {
    const loc = f.location || f.title || 'unknown';
    const key = loc.split(' ')[0];
    if (!groups[key]) {
      groups[key] = { key, items: [], fixPrompts: [], fixedVersions: [], hasUnfixed: false };
    }
    groups[key].items.push(f);
    if (f.fix_prompt && !groups[key].fixPrompts.includes(f.fix_prompt)) {
      groups[key].fixPrompts.push(f.fix_prompt);
    }
    const fv = f.evidence?.fixed_version || f.evidence?.fix_version;
    if (fv) {
      if (!groups[key].fixedVersions.includes(fv)) {
        groups[key].fixedVersions.push(fv);
      }
    } else {
      groups[key].hasUnfixed = true;
    }
  }
  return Object.values(groups).map((g) => {
    const sorted = [...g.fixedVersions].sort(compareVersions);
    const highestFix = sorted.length > 0 ? sorted[sorted.length - 1] : null;
    const atIdx = g.key.lastIndexOf('@');
    const currentVer = atIdx > 0 ? g.key.slice(atIdx + 1) : null;
    const isMajorUpgrade =
      Boolean(highestFix && currentVer) &&
      parseVersion(highestFix)[0] > parseVersion(currentVer)[0];
    return { ...g, highestFix, isMajorUpgrade };
  });
}

function formatReason(reason) {
  const m = reason.match(/^(.*)\s+\(([^)]+)\)$/);
  if (m && m[1].includes(m[2])) {
    return m[1];
  }
  return reason;
}

const SECRET_KEYS = new Set(['authorization', 'token', 'password', 'secret', 'api_key', 'apikey', 'cookie']);

function maskTokens(value) {
  if (typeof value === 'string') {
    return value.replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer ***');
  }
  if (Array.isArray(value)) {
    return value.map(maskTokens);
  }
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = SECRET_KEYS.has(k.toLowerCase()) ? '***' : maskTokens(v);
    }
    return out;
  }
  return value;
}

export default function App() {
  const [page, setPage] = useState('upload');
  const [repoUrl, setRepoUrl] = useState('');
  const [prompt, setPrompt] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  const [jobId, setJobId] = useState(null);
  const [jobStatus, setJobStatus] = useState(null);
  const [reportData, setReportData] = useState(null);

  const [retesting, setRetesting] = useState(false);
  const [retestResult, setRetestResult] = useState(null);
  const [copiedId, setCopiedId] = useState(null);

  async function handleSubmit(e) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await fetch('/api/jobs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ repo_url: repoUrl, prompt }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Failed to start job');
      setJobId(data.job_id);
      setJobStatus(data);
      setReportData(null);
      setRetestResult(null);
      setPage('progress');
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  useEffect(() => {
    if (page !== 'progress' || !jobId) return;
    let cancelled = false;
    const timer = setInterval(async () => {
      try {
        const res = await fetch(`/api/jobs/${jobId}`);
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || 'Failed to fetch status');
        if (cancelled) return;
        setJobStatus(data);
        if (data.status === 'completed') {
          clearInterval(timer);
          const repRes = await fetch(`/api/jobs/${jobId}/report`);
          const repJson = await repRes.json();
          if (!repRes.ok) throw new Error(repJson.detail || 'Failed to fetch report');
          if (!cancelled) {
            setReportData(repJson);
            setPage('report');
          }
        } else if (data.status === 'failed') {
          clearInterval(timer);
          setError(data.error || 'Job failed');
        }
      } catch (err) {
        if (!cancelled) setError(err.message);
        clearInterval(timer);
      }
    }, 1500);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [page, jobId]);

  async function handleRetest() {
    if (!jobId) return;
    setRetesting(true);
    setError(null);
    try {
      const res = await fetch(`/api/jobs/${jobId}/retest`, { method: 'POST' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Retest failed');
      setRetestResult(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setRetesting(false);
    }
  }

  function handleCopy(id, text) {
    navigator.clipboard.writeText(text || '');
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  }

  const beforeVerdict = reportData?.verdict || 'INCOMPLETE';
  const verdict = retestResult?.verdict || beforeVerdict;
  const reasons = retestResult?.reasons || reportData?.reasons || [];
  const findings = retestResult?.findings || reportData?.report?.findings || [];
  const verdictClass = verdict.replace(/\s+/g, '_');
  const grouped = groupByCategory(findings);

  return (
    <div className="container">
      <header>
        <h1>VibeGuard</h1>
        {page !== 'upload' && (
          <button className="secondary" onClick={() => setPage('upload')}>
            New Scan
          </button>
        )}
      </header>

      {error && <div className="error">{error}</div>}

      {page === 'upload' && (
        <form className="card" onSubmit={handleSubmit}>
          <label htmlFor="repo-url">GitHub Repository URL</label>
          <input
            id="repo-url"
            type="url"
            required
            placeholder="https://github.com/owner/repo"
            value={repoUrl}
            onChange={(e) => setRepoUrl(e.target.value)}
          />
          <label htmlFor="prompt-text">Original App Prompt</label>
          <textarea
            id="prompt-text"
            rows={8}
            required
            placeholder="Paste the original prompt used to generate the app..."
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
          />
          <button type="submit" disabled={submitting}>
            {submitting ? 'Starting...' : 'Run VibeGuard'}
          </button>
        </form>
      )}

      {page === 'progress' && (
        <div className="card">
          <h2>Running Scan ({jobId})</h2>
          <p>
            Status: <strong>{jobStatus?.status || 'queued'}</strong> — Stage:{' '}
            <strong>{jobStatus?.current_stage || 'queued'}</strong>
          </p>
          <p>{jobStatus?.message || 'Waiting...'}</p>
          <div>
            {STAGES.map((s) => (
              <span
                key={s}
                className={`tag ${jobStatus?.current_stage === s ? 'confirmed' : 'pending'}`}
              >
                {s}
              </span>
            ))}
          </div>
        </div>
      )}

      {page === 'report' && reportData && (
        <div>
          <div className={`banner ${verdictClass}`}>
            <h2>Verdict: {verdict}</h2>
            {retestResult?.verdict && (
              <p>
                <strong>Before:</strong> {beforeVerdict} &rarr; <strong>After:</strong>{' '}
                {retestResult.verdict}
              </p>
            )}
            <ul>
              {reasons.map((r, i) => (
                <li key={i}>{formatReason(r)}</li>
              ))}
            </ul>
          </div>

          <div className="card">
            <h3>Summary by Category</h3>
            {grouped.length === 0 ? (
              <p>0 findings</p>
            ) : (
              <div>
                {grouped.map(([category, items]) => (
                  <span key={category} className="tag pending">
                    {category}: {items.length}
                  </span>
                ))}
              </div>
            )}
          </div>

          <div className="card">
            <button onClick={handleRetest} disabled={retesting}>
              {retesting ? 'Re-testing...' : 'Re-test'}
            </button>
          </div>

          {retestResult && (
            <div className="card">
              <h3>Re-test Comparison</h3>
              {['requirements', 'security'].map((section) => {
                const diff = retestResult[section] || {};
                return (
                  <div key={section}>
                    <h4>{section.toUpperCase()}</h4>
                    <p>
                      Fixed: {(diff.fixed || []).length} | Still Failing:{' '}
                      {(diff.still_failing || []).length} | Regressed:{' '}
                      {(diff.regressed || []).length}
                    </p>
                  </div>
                );
              })}
            </div>
          )}

          {grouped.length === 0 ? (
            <div className="card">No findings reported.</div>
          ) : (
            grouped.map(([category, items]) => {
              const isDep = isDependencyCategory(category);
              return (
                <div className="card" key={category}>
                  <h3>{category}</h3>
                  {isDep
                    ? groupDependencies(items).map((pkg) => {
                        const fixAll = pkg.highestFix;
                        const notes = [];
                        if (pkg.isMajorUpgrade) notes.push('major upgrade');
                        if (pkg.hasUnfixed) notes.push('some advisories have no known fix');
                        const noteSuffix = notes.length > 0 ? ` (${notes.join(', ')})` : '';
                        const atIdx = pkg.key.lastIndexOf('@');
                        const pkgName = atIdx > 0 ? pkg.key.slice(0, atIdx) : pkg.key;
                        const currentVer = atIdx > 0 ? pkg.key.slice(atIdx + 1) : 'current';
                        const fileLoc =
                          pkg.items.find((f) => f.location && f.location.includes('('))?.location?.match(/\(([^)]+)\)/)?.[1] ||
                          pkg.items[0]?.evidence?.manifest ||
                          'package.json / package-lock.json';
                        const advisoryLines = pkg.items.map((f) => {
                          const advId = f.evidence?.advisory_id || f.evidence?.cve || f.id || 'advisory';
                          return `- ${advId}: ${f.title || f.description || 'Known vulnerability'}`;
                        });
                        const promptLines = [
                          `Update ${pkgName} from ${currentVer} to ${fixAll || 'a patched version'} in ${fileLoc} to resolve ${pkg.items.length} known advisory(ies):`,
                          ...advisoryLines,
                          '',
                          'Steps:',
                          `1. Target version: ${fixAll || 'none available (check upstream)'}${pkg.hasUnfixed ? ' — note: some advisories have no known fix.' : '.'}`,
                        ];
                        if (pkg.isMajorUpgrade) {
                          promptLines.push(
                            `2. MAJOR UPGRADE WARNING (${currentVer} -> ${fixAll}): check the ${pkgName} migration notes, verify your Node.js version compatibility, and update any related plugins/peer dependencies.`
                          );
                        }
                        promptLines.push(
                          `${pkg.isMajorUpgrade ? 3 : 2}. Regenerate the lockfile (e.g., run npm install) so package-lock.json is updated.`,
                          `${pkg.isMajorUpgrade ? 4 : 3}. Run the build and start the app (npm run build && npm start) to verify there are no breaking changes.`,
                          `${pkg.isMajorUpgrade ? 5 : 4}. Do not change any application behaviour.`,
                          `${pkg.isMajorUpgrade ? 6 : 5}. List all changed files when done.`
                        );
                        const combinedPrompt = promptLines.join('\n');
                        return (
                          <details
                            key={pkg.key}
                            style={{ borderTop: '1px solid #e2e8f0', paddingTop: 12, marginTop: 12 }}
                          >
                            <summary>
                              <span className="tag suspected">Known advisory (not reproduced)</span>
                              <strong>{pkg.key}</strong> — {pkg.items.length} advisory(ies)
                              {fixAll ? ` — fix: ${fixAll}${noteSuffix}` : pkg.hasUnfixed ? ' — no known fix' : ''}
                            </summary>
                            {combinedPrompt && (
                              <div style={{ marginTop: 8 }}>
                                <button
                                  className="secondary"
                                  type="button"
                                  onClick={() => handleCopy(pkg.key, combinedPrompt)}
                                >
                                  {copiedId === pkg.key ? 'Copied!' : 'Copy Combined Fix Prompt'}
                                </button>
                                <pre>{combinedPrompt}</pre>
                              </div>
                            )}
                            {pkg.items.map((f, idx) => (
                              <div key={f.id || idx} style={{ marginTop: 8 }}>
                                <strong>{f.title}</strong>
                                <p>{f.description}</p>
                              </div>
                            ))}
                          </details>
                        );
                      })
                    : items.map((f, idx) => {
                        const key = f.id || `${category}-${idx}`;
                        const screenshot = f.evidence?.screenshot;
                        const statusLabel =
                          isDep && f.status === 'confirmed'
                            ? 'Known advisory (not reproduced)'
                            : f.status;
                        return (
                          <div
                            key={key}
                            style={{ borderTop: '1px solid #e2e8f0', paddingTop: 12, marginTop: 12 }}
                          >
                            <div>
                              <span className={`tag ${f.status}`}>{statusLabel}</span>
                              <strong>{f.title}</strong>
                            </div>
                            <p>{f.description}</p>
                            {f.location && (
                              <p>
                                Location: <code>{f.location}</code>
                              </p>
                            )}
                            {f.evidence && (
                              <details>
                                <summary>Evidence</summary>
                                <pre>{JSON.stringify(maskTokens(f.evidence), null, 2)}</pre>
                                {screenshot && (
                                  <img
                                    className="screenshot"
                                    src={`/api/jobs/${jobId}/files/${screenshot}`}
                                    alt="Evidence screenshot"
                                  />
                                )}
                              </details>
                            )}
                            {f.fix_prompt && (
                              <div style={{ marginTop: 8 }}>
                                <button
                                  className="secondary"
                                  type="button"
                                  onClick={() => handleCopy(key, f.fix_prompt)}
                                >
                                  {copiedId === key ? 'Copied!' : 'Copy Fix Prompt'}
                                </button>
                                <pre>{f.fix_prompt}</pre>
                              </div>
                            )}
                          </div>
                        );
                      })}
                </div>
              );
            })
          )}
        </div>
      )}
    </div>
  );
}
