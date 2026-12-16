import { useEffect, useState } from "react";
import { AuthError, clearToken, getReport, getToken, listScans, login, runScan } from "./api";

const SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"];
const GRADE_CLASS = { A: "good", B: "good", C: "warn", D: "bad", F: "bad" };

function downloadJson(report) {
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  const host = new URL(report.url).hostname.replace(/[^a-z0-9.-]/gi, "_");
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `vulnscan-${host}-${report.id}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
}

function Login({ onLogin }) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await login(username, password);
      onLogin();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="card login" onSubmit={submit}>
      <h1>VulnScan</h1>
      <p className="muted">Sign in to scan the apps you own.</p>
      <label>Username<input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" /></label>
      <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" /></label>
      {error && <p className="error">{error}</p>}
      <button disabled={busy || !password}>{busy ? "Signing in..." : "Sign in"}</button>
    </form>
  );
}

function Finding({ f }) {
  const [open, setOpen] = useState(f.severity === "Critical" || f.severity === "High");
  return (
    <div className={`finding sev-${f.severity}`} onClick={() => setOpen(!open)}>
      <div className="finding-head">
        <span className={`badge sev-${f.severity}`}>{f.severity}</span>
        <span className="finding-title">{f.title}</span>
        <span className="tag">{f.check}</span>
      </div>
      {open && (
        <div className="finding-body">
          <p>{f.detail}</p>
          <p><strong>Fix:</strong> {f.fix}</p>
          <p className="muted">{f.owasp}</p>
        </div>
      )}
    </div>
  );
}

function Report({ report }) {
  const [filter, setFilter] = useState(null);
  const { summary } = report;
  const shown = filter ? report.findings.filter((f) => f.severity === filter) : report.findings;

  return (
    <section className="card">
      <div className="report-head">
        <div className={`grade ${GRADE_CLASS[summary.grade]}`}>
          {summary.grade}<small>{summary.score}/100</small>
        </div>
        <div className="report-meta">
          <h2>{report.url}</h2>
          <p className="muted">Scan #{report.id} · {new Date(report.scanned_at).toLocaleString()} · {report.count} findings</p>
          <div className="chips">
            {SEVERITIES.map((s) => (
              <button key={s} className={`chip sev-${s} ${filter === s ? "active" : ""}`}
                      onClick={() => setFilter(filter === s ? null : s)} disabled={!summary.counts[s]}>
                {s} {summary.counts[s]}
              </button>
            ))}
          </div>
        </div>
        <button className="secondary" onClick={() => downloadJson(report)}>Download report as JSON</button>
      </div>
      {shown.length === 0 && <p className="muted">No findings. Nice.</p>}
      {shown.map((f, i) => <Finding key={`${report.id}-${i}`} f={f} />)}
    </section>
  );
}

export default function App() {
  const [authed, setAuthed] = useState(Boolean(getToken()));
  const [url, setUrl] = useState("http://localhost:5000");
  const [report, setReport] = useState(null);
  const [history, setHistory] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handle = async (fn) => {
    setError("");
    try {
      await fn();
    } catch (err) {
      if (err instanceof AuthError) setAuthed(false);
      setError(err.message);
    }
  };

  const refreshHistory = () => handle(async () => setHistory(await listScans()));

  useEffect(() => {
    if (authed) refreshHistory();
  }, [authed]);

  const scan = async (e) => {
    e.preventDefault();
    setLoading(true);
    await handle(async () => {
      setReport(await runScan(url));
      await refreshHistory();
    });
    setLoading(false);
  };

  const logout = () => {
    clearToken();
    setAuthed(false);
    setReport(null);
  };

  if (!authed) return <main><Login onLogin={() => setAuthed(true)} />{error && <p className="error center">{error}</p>}</main>;

  return (
    <main>
      <header>
        <h1>VulnScan</h1>
        <button className="link" onClick={logout}>Log out</button>
      </header>

      <form className="card scan-form" onSubmit={scan}>
        <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="http://localhost:5000" />
        <button disabled={loading}>{loading ? "Scanning..." : "Scan"}</button>
      </form>
      <p className="muted small">Only allow-listed hosts can be scanned. Add a URL with parameters (e.g. ?id=1) to run the SQLi/XSS probes.</p>
      {error && <p className="error">{error}</p>}

      <div className="layout">
        <div>{report ? <Report report={report} /> : <section className="card muted">Run a scan or pick one from history.</section>}</div>
        <aside className="card">
          <h3>History</h3>
          {history.length === 0 && <p className="muted">No scans yet.</p>}
          {history.map((h) => (
            <button key={h.id} className={`history-item ${report?.id === h.id ? "active" : ""}`}
                    onClick={() => handle(async () => setReport(await getReport(h.id)))}>
              <span className={`mini-grade ${GRADE_CLASS[h.grade]}`}>{h.grade}</span>
              <span className="history-url">{h.url}</span>
              <span className="muted small">{new Date(h.ts * 1000).toLocaleString()}</span>
            </button>
          ))}
        </aside>
      </div>
    </main>
  );
}
