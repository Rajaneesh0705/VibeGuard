import React, { useEffect, useState } from 'react';

const STAGES = ['clone', 'static', 'sandbox', 'verifier', 'cleanup', 'done'];

function groupByCategory(findings) {
  const groups = {};
  for (const f of findings || []) {
    const cat = f.category || 'Other';
    if (!groups[cat]) groups[cat] = [];
    groups[cat].push(f);
  }
  return groups;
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

  const verdict = reportData?.verdict || 'INCOMPLETE';
  const verdictClass = verdict.replace(/\s+/g, '_');
  const grouped = groupByCategory(reportData?.report?.findings);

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
            <ul>
              {(reportData.reasons || []).map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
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

          {Object.keys(grouped).length === 0 ? (
            <div className="card">No findings reported.</div>
          ) : (
            Object.entries(grouped).map(([category, items]) => (
              <div className="card" key={category}>
                <h3>{category}</h3>
                {items.map((f, idx) => {
                  const key = f.id || `${category}-${idx}`;
                  const screenshot = f.evidence?.screenshot;
                  return (
                    <div key={key} style={{ borderTop: '1px solid #e2e8f0', paddingTop: 12, marginTop: 12 }}>
                      <div>
                        <span className={`tag ${f.status}`}>{f.status}</span>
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
                          <pre>{JSON.stringify(f.evidence, null, 2)}</pre>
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
            ))
          )}
        </div>
      )}
    </div>
  );
}
