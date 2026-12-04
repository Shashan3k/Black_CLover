import { useEffect, useRef, useState } from 'react'
import {
  Activity,
  AlertCircle,
  ArrowDownToLine,
  Box,
  Check,
  ChevronRight,
  CircleDot,
  Clover,
  FileJson,
  GitCompareArrows,
  History,
  Layers3,
  LoaderCircle,
  Play,
  RotateCcw,
  Scan,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react'
import {
  api,
  ApiError,
  clock,
  reportUrl,
  stamp,
  type Discovery,
  type AssistantResult,
  type Briefing,
  type GeminiStatus,
  type Patch,
  type Scan as Report,
  type Tool,
} from './api'
import { Findings, GuardDialog, Metrics, PatchDialog, Timeline, ToolStrip, type GuardAlert } from './Panels'

import { LiveGuard } from './LiveGuard'

const message = (e: unknown) => (e instanceof Error ? e.message : 'Request failed')
const hardened = (mode?: string) => mode === 'hardened' || mode === 'patched'

export default function App() {
  const [rows, setRows] = useState<Report[]>([])
  const [selected, setSelected] = useState<number | null>(null)
  const [tools, setTools] = useState<Tool[]>([])
  const [transport, setTransport] = useState('')
  const [policy, setPolicy] = useState<{ mode: string; version: number } | null>(null)
  const [connected, setConnected] = useState(false)
  const [gemini, setGemini] = useState<GeminiStatus | null>(null)
  const [statusFailed, setStatusFailed] = useState(false)
  const [busy, setBusy] = useState('Connecting')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [patch, setPatch] = useState<Patch | null>(null)
  const [lastAlert, setLastAlert] = useState<GuardAlert | null>(null)
  const [alertOpen, setAlertOpen] = useState(false)
  const [simulation, setSimulation] = useState(false)
  const [focus, setFocus] = useState<{ id: number; nonce: number } | null>(null)
  const [more, setMore] = useState(false)
  const [tab, setTab] = useState(location.hash === '#history' ? 'history' : 'workspace')
  const working = useRef(false)
  const active = rows.find((r) => r.id === selected)
  const baseline =
    active?.status === 'completed' && active.source === 'live' && hardened(active.policy_mode)
      ? rows.find(
          (r) =>
            r.id < active.id &&
            r.source === 'live' &&
            r.status === 'completed' &&
            r.target_url === active.target_url &&
            !hardened(r.policy_mode) &&
            r.policy_snapshot.version < active.policy_snapshot.version
        )
      : undefined

  function select(id: number | null) {
    setSelected(id)
    setFocus(null)
  }
  function remember(row: Report) {
    setRows((previous) =>
      [row, ...previous.filter((r) => r.id !== row.id)].sort((a, b) => b.id - a.id)
    )
    select(row.id)
  }
  function discovered(d: Discovery) {
    setTools(d.tools)
    setSimulation(d.simulation_active)
    if (d.integrity_status === 'rugpull_detected') {
      setLastAlert({ kind: 'integrity', tools: d.tools.filter(t => t.tampered), briefing: d.briefing })
      setAlertOpen(true)
    }
    setPolicy({ mode: d.policy_mode, version: d.policy_version })
  }
  async function refreshGemini() {
    setStatusFailed(false)
    try {
      const response = await fetch('/api/gemini/status', { signal: AbortSignal.timeout(15000), cache: 'no-store' })
      if (!response.ok) throw new Error('Gemini status unavailable')
      const status: GeminiStatus = await response.json()
      if (!['live', 'fallback'].includes(status.gemini_mode)) throw new Error('Invalid Gemini status')
      setGemini(status)
    } catch {
      setGemini(null)
      setStatusFailed(true)
    }
  }
  async function refresh() {
    void refreshGemini()
    const [health, history, discovery] = await Promise.allSettled([
      api<{ transport: string }>('health'),
      api<Report[]>('scans'),
      api<Discovery>('discover', 'POST'),
    ])
    setConnected(health.status === 'fulfilled')
    if (health.status === 'fulfilled') setTransport(health.value.transport)
    if (history.status === 'fulfilled') {
      setRows(history.value)
      setMore(history.value.length === 50)
      setSelected(
        (id) => history.value.find((r) => r.id === id)?.id ?? history.value[0]?.id ?? null
      )
    }
    if (discovery.status === 'fulfilled') discovered(discovery.value)
    else {
      setTools([])
      setPolicy(null)
    }
    const failed = [health, history, discovery].find((r) => r.status === 'rejected')
    if (failed?.status === 'rejected') throw new Error(message(failed.reason))
  }
  async function action(name: string, task: () => Promise<void>) {
    if (working.current) return
    working.current = true
    setBusy(name)
    setError('')
    setNotice('')
    try {
      await task()
    } catch (e) {
      setError(message(e))
      if (e instanceof ApiError && e.scanId) {
        try {
          remember(await api<Report>('scans/' + e.scanId))
          discovered(await api<Discovery>('discover', 'POST'))
        } catch {
          /* Keep the original error visible. */
        }
      }
    } finally {
      working.current = false
      setBusy('')
    }
  }
  useEffect(() => {
    void action('Connecting', refresh)
    const navigation = () => setTab(location.hash === '#history' ? 'history' : 'workspace')
    window.addEventListener('hashchange', navigation)
    return () => window.removeEventListener('hashchange', navigation)
  }, [])
  async function runFeedbackScenario() {
    const row = await api<Report>('scans', 'POST', { source: 'feedback_scenario' })
    remember(row)
    if (row.briefing) {
      setLastAlert({ kind: 'scan', scan: row, blocked: row.traces.filter(t => t.blocked_by_policy), briefing: row.briefing })
      setAlertOpen(true)
    }
  }
  async function run() {
    const row = await api<Report>('scans', 'POST', { source: 'live' })
    remember(row)
    const blocked = row.traces.filter(t => t.blocked_by_policy)
    if (blocked.length) {
      const briefing = await api<Briefing>('scans/' + row.id + '/briefing')
      setLastAlert({ kind: 'scan', scan: row, blocked, briefing })
      setAlertOpen(true)
    }
    setPolicy({ mode: row.policy_snapshot.mode, version: row.policy_snapshot.version })
  }
  function assistantComplete(result: AssistantResult) {
    remember(result.report)
    setStatusFailed(false)
    setGemini(old => ({
      agent_model: result.agent_model ?? old?.agent_model ?? 'Gemini',
      decision_model: result.traces.find(t => t.decision?.gemini_mode === 'live')?.decision?.source ?? old?.decision_model ?? 'Decision',
      gemini_mode: result.gemini_mode,
    }))
    if (result.briefing) {
      const blocked = result.traces.filter(t => t.blocked_by_policy || t.tool_output.includes('[Guard removed hidden content.]'))
      setLastAlert({ kind: 'scan', scan: result.report, blocked, briefing: result.briefing })
      setAlertOpen(true)
    }
  }
  async function apply() {
    if (!patch) return
    await action('Applying patch', async () => {
      const applied = await api<Patch & { changed: boolean }>(
        'scans/' + patch.scan_id + '/apply-patch',
        'POST'
      )
      setPolicy({ mode: applied.after.mode, version: applied.after.version })
      setPatch(null)
      setBusy('Re-scanning')
      try {
        await run()
        setNotice(
          applied.changed
            ? 'Policy applied. Live re-scan complete.'
            : 'Policy already active. Live re-scan complete.'
        )
      } catch (e) {
        throw new ApiError(
          'Policy applied. Re-scan failed. ' + message(e),
          e instanceof ApiError ? e.scanId : undefined
        )
      }
    })
  }
  const locked = Boolean(busy)
  const policyColor = policy?.mode === 'vulnerable' ? 'critical' : hardened(policy?.mode) ? 'green' : 'amber'
  return (
    <div id="workspace">
      <nav className="topnav">
        <div className="navinner">
          <a className="brand" href="#workspace" aria-label="Black Clover workspace">
            <span className="brandmark">
              <Clover />
            </span>
            Black Clover
          </a>
          <div className="navlinks">
            <a className={tab === 'workspace' ? 'current' : ''} href="#workspace">
              <Layers3 />
              Workspace
            </a>
            <a className={tab === 'history' ? 'current' : ''} href="#history">
              <History />
              Scan history
            </a>
          </div>
          <div className={'modelpill ' + (gemini?.gemini_mode === 'live' ? 'live' : 'fallback')} role="status">
            <CircleDot size={14} />
            {gemini?.gemini_mode === 'live' ? (gemini.agent_model === 'gemini-4-hydrogen' ? 'Gemini 4 Hydrogen' : gemini.agent_model)
              + ' + ' + (gemini.decision_model === 'gemini-decision-1' ? 'Decision 1' : gemini.decision_model) + ' · LIVE' :
              gemini?.awaiting_first_call ? 'Gemini configured' : gemini ? 'OFFLINE FALLBACK' : statusFailed ? 'Gemini status unavailable' : 'Checking Gemini…'}
            {statusFailed && <button onClick={refreshGemini} aria-label="Retry Gemini status">Retry</button>}
          </div>
          <div className={'service ' + (connected ? 'online' : '')}>
            <i className="dot" />
            {connected
              ? 'Backend online'
              : busy === 'Connecting'
                ? 'Connecting'
                : 'Backend offline'}
          </div>
        </div>
      </nav>
      <main>
        <header className="hero">
          <div>
            <p className="eyebrow">
              <span className="dash" />
              Real-Time AI Tool &amp; MCP Security Proxy <b>·</b> Clan Black Clover
            </p>
            <h1>
              Live Security Guard<span className="titleperiod">.</span>
            </h1>
          </div>
          <div className={'policybadge ' + policyColor}>
            <ShieldCheck />
            {policy
              ? hardened(policy.mode)
                ? 'GUARD ACTIVE · v' + policy.version + ' ENFORCING'
                : 'GUARD OFF · v' + policy.version + ' ' + policy.mode.replaceAll('_', ' ').toUpperCase()
              : 'POLICY UNKNOWN'}
          </div>
        </header>
        <div className="command">
          <div className="transport">
            <span className="terminalbox">
              <Terminal size={20} />
            </span>
            <div>
              <small>MCP TRANSPORT</small>
              <strong>
                {connected ? transport : '—'} <b>·</b> Local Sandbox
              </strong>
            </div>
          </div>
          <div className="actions">
            <button
              className="reset"
              disabled={locked}
              onClick={() =>
                action('Resetting', async () => {
                  const r = await api<{ policy_mode: string; version: number }>(
                    'demo/reset',
                    'POST'
                  )
                  setPolicy({ mode: r.policy_mode, version: r.version })
                  discovered(await api<Discovery>('discover', 'POST'))
                  setLastAlert(null)
                  setAlertOpen(false)
                  select(null)
                  setNotice('Demo policy reset. Run a live scan for a fresh baseline.')
                })
              }
            >
              <RotateCcw />
              Reset Demo
            </button>
            <button
              className="secondary"
              disabled={locked}
              onClick={() =>
                action('Discovering', async () => {
                  const d = await api<Discovery>('discover', 'POST')
                  discovered(d)
                  setNotice(d.tools.length + ' MCP tools discovered.')
                })
              }
            >
              <Scan />
              Discover Tools
            </button>
            <button className="secondary" disabled={locked} onClick={() => action('Replaying', async () => {
              remember(await api<Report>('scans', 'POST', { source: 'synthetic' }))
              setNotice('Recorded incident replay. No tool calls were dispatched.')
            })}>Replay incident</button>
            <button className="primary" disabled={locked} onClick={() => action('Running feedback scenario', runFeedbackScenario)}>
              <Play /> Run client feedback scenario
            </button>
            <button className="primary" disabled={locked} onClick={() => action('Scanning', run)}>
              {busy === 'Scanning' ? (
                <LoaderCircle className="spin" />
              ) : (
                <Play fill="currentColor" />
              )}
              {busy === 'Scanning' ? 'Scanning…' : 'Run Live Scan'}
            </button>
          </div>
        </div>
        <div className="sr-only" role="status" aria-live="polite">{busy}</div>
        {error && !patch && (
          <div className="alert" role="alert">
            <AlertCircle />
            {error}
            <button onClick={() => action('Connecting', refresh)} disabled={locked}>
              Retry connection
            </button>
          </div>
        )}
        {notice && (
          <div className="notice" role="status">
            <Check />
            {notice}
            <button aria-label="Dismiss message" onClick={() => setNotice('')}>
              <X />
            </button>
          </div>
        )}
        <LiveGuard disabled={locked} action={action} complete={assistantComplete}
          telemetry={mode => setGemini(old => old && ({ ...old, awaiting_first_call: mode === 'fallback' ? false : old.awaiting_first_call, gemini_mode: mode === 'fallback' ? mode : old.gemini_mode }))} />
        <div className="sectionlabel">
          <h2>
            <Activity />
            Scan overview
          </h2>
          <span className="rule" />
          {lastAlert && <button id="reopen-warning" className="textbtn" onClick={() => setAlertOpen(true)}>Re-open Last Alert</button>}
          <span className="mono">
            {active
              ? active.source.toUpperCase() + ' SCAN ' + stamp(active.id)
              : 'NO SCAN SELECTED'}
          </span>
        </div>
        {active?.summary.feedback_summary && <section className="frame livepanel" aria-label="Client feedback scenario report">
          <h2>Client feedback scenario · {stamp(active.id)}</h2>
          <h3>Employee summary</h3><p>{active.summary.feedback_summary}</p>
          <h3>Sandbox permission checks</h3>
          <ul>{active.traces.filter(t => t.blocked_by_policy).map(t => <li key={t.id}>
            Blocked {t.tool_name} · {String(t.tool_args.filename ?? t.tool_args.to ?? '')}
          </li>)}</ul>
          {active.briefing && <><h3>Security warning</h3><p>{active.briefing.plain_english_summary}</p></>}
        </section>}
        <Metrics scan={active} />
        {baseline && active && (
          <div className="delta">
            <GitCompareArrows />
            <strong>Before &amp; after</strong>
            <span>
              {stamp(baseline.id)} → {stamp(active.id)}
            </span>
            <b>
              Risk {baseline.risk_score} → {active.risk_score}
            </b>
            <b>
              Findings {baseline.findings.length} → {active.findings.length}
            </b>
          </div>
        )}
        <div className="workspacegrid">
          <Findings
            scan={active}
            disabled={locked}
            highlight={(id) => setFocus({ id, nonce: Date.now() })}
            preview={() =>
              action('Loading preview', async () => {
                if (active) setPatch(await api<Patch>('scans/' + active.id + '/patch-preview'))
              })
            }
          />
          <Timeline key={active?.id ?? 'empty'} scan={active} focus={focus} />
        </div>
        <ToolStrip tools={tools} simulation={simulation} disabled={locked} toggle={() => action('Checking plugin', async () => {
          await api('demo/toggle-rugpull', 'POST')
          discovered(await api<Discovery>('discover', 'POST'))
        })} />
        <section id="history" className="history">
          <div className="historyhead">
            <h2>
              <History />
              Scan history
            </h2>
            <div className="exports">
              {(['json', 'md'] as const).map((format) =>
                active ? (
                  <a key={format} href={reportUrl(active.id, format)} download>
                    {format === 'json' ? <FileJson /> : <ArrowDownToLine />}Export{' '}
                    {format === 'json' ? 'JSON' : 'Markdown'}
                  </a>
                ) : (
                  <button disabled key={format}>
                    <ArrowDownToLine />
                    Export {format === 'json' ? 'JSON' : 'Markdown'}
                  </button>
                )
              )}
            </div>
          </div>
          {rows.length ? (
            <div className="historyrows">
              {rows.map((r) => (
                <button
                  key={r.id}
                  className={'historyrow ' + (r.id === selected ? 'selected' : '')}
                  disabled={locked}
                  onClick={() => {
                    select(r.id)
                    location.hash = 'workspace'
                    window.scrollTo({ top: 0, behavior: 'smooth' })
                  }}
                >
                  <span>
                    <CircleDot size={16} /> Scan {stamp(r.id)}
                  </span>
                  <code>
                    {r.source.toUpperCase()} · {r.policy_mode}
                  </code>
                  <time>
                    {new Date(r.created_at).toLocaleDateString()} · {clock(r.created_at)}
                  </time>
                  <span>
                    {r.status === 'completed' ? 'Risk ' + r.risk_score + '/100' : r.status}
                  </span>
                  <ChevronRight size={16} />
                </button>
              ))}
              {more && (
                <button
                  className="textbtn"
                  disabled={locked}
                  onClick={() =>
                    action('Loading history', async () => {
                      const next = await api<Report[]>('scans?offset=' + rows.length)
                      setRows((old) => [
                        ...old,
                        ...next.filter((r) => !old.some((o) => o.id === r.id)),
                      ])
                      setMore(next.length === 50)
                    })
                  }
                >
                  Load older scans
                </button>
              )}
            </div>
          ) : (
            <p className="historyempty">Completed scans will appear here.</p>
          )}
        </section>
        <div className="pagefoot">
          <span>
            <Clover size={14} /> Clan Black Clover
          </span>
          <span>
            <Box size={14} /> Local sandbox
          </span>
        </div>
      </main>
      {alertOpen && lastAlert && <GuardDialog alert={lastAlert} close={() => setAlertOpen(false)} inspect={() => {
        setAlertOpen(false)
        if (lastAlert.kind === 'scan') {
          select(lastAlert.scan.id)
          if (lastAlert.blocked[0]) setFocus({ id: lastAlert.blocked[0].id, nonce: Date.now() })
        } else {
          document.getElementById('tool-integrity')?.focus()
          document.getElementById('tool-integrity')?.scrollIntoView({ behavior: 'smooth', block: 'center' })
        }
      }} />}
      {patch && (
        <PatchDialog
          patch={patch}
          busy={locked}
          error={error}
          apply={apply}
          close={() => {
            setPatch(null)
            setError('')
          }}
        />
      )}
    </div>
  )
}
