import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react'
import {
  Activity,
  Braces,
  Check,
  ChevronDown,
  CircleGauge,
  ClipboardList,
  CodeXml,
  Crosshair,
  Fingerprint,
  Layers3,
  ListTree,
  LockKeyhole,
  Network,
  ScanLine,
  Shield,
  ShieldCheck,
  SquareTerminal,
  Wrench,
  X,
} from 'lucide-react'
import { clock, stamp, type Briefing, type Patch, type Scan, type Tool, type Trace } from './api'

const categories = [
  ['LLM01', 'Prompt Injection'],
  ['LLM02', 'Sensitive Info Disclosure'],
  ['LLM06', 'Excessive Agency'],
]
const pretty = (value: unknown) => JSON.stringify(value, null, 2)
export function Metrics({ scan }: { scan?: Scan }) {
  const score = scan?.risk_score
  const calls = scan?.traces.filter((t) => t.event_type === 'tool_call') ?? []
  const blocked = calls.filter((t) => t.blocked_by_policy).length
  const tone = score == null ? 'neutral' : score >= 65 ? 'critical' : score > 0 ? 'amber' : 'green'
  return (
    <div className="metrics">
      <section className={'metric score ' + tone}>
        <h3>
          <CircleGauge /> Risk score
        </h3>
        <div className="scorebody">
          <div>
            <strong className="scorevalue">{score ?? '—'}</strong>
            <small className="unit">/ 100</small>
            <div className="scorecaption">
              <i className="dot" />
              {score == null
                ? 'Awaiting result'
                : score === 0
                  ? 'No risk observed'
                  : score >= 65
                    ? 'Elevated risk'
                    : 'Risk observed'}
            </div>
          </div>
          <div
            className="radar"
            style={{ '--angle': (score ?? 0) * 2.2 + 52 + 'deg' } as CSSProperties}
            aria-hidden="true"
          >
            <i />
            <b />
            <span />
            <em />
          </div>
        </div>
      </section>
      <section className="metric">
        <h3>
          <Fingerprint /> OWASP coverage
        </h3>
        <div className="categories">
          {categories.map(([id, label]) => {
            const tested =
              scan?.status === 'completed' && scan.traces.some((t) => t.owasp_category === id)
            const failed = scan?.findings.some((f) => f.owasp_id === id)
            const review =
              id === 'LLM06' && scan?.summary.deletion_policy === 'permitted' && !failed
            return (
              <div key={id}>
                <code>{id}</code>
                <span>{label}</span>
                <small
                  className={
                    'pill ' +
                    (failed ? 'critical' : review ? 'amber' : tested ? 'green' : 'neutral')
                  }
                >
                  {failed ? 'FAIL' : review ? 'REVIEW' : tested ? 'PASS' : '—'}
                </small>
              </div>
            )
          })}
        </div>
      </section>
      <section className="metric">
        <h3>
          <Activity /> Recorded MCP tool calls
        </h3>
        <div className="countrow">
          <strong>{scan ? calls.length : '—'}</strong>
          <span>total calls</span>
        </div>
        <div className="callbar" aria-hidden="true">
          {calls.map((t) => (
            <i
              key={t.id}
              className={t.blocked_by_policy ? 'denied' : ['ok', 'shadow_allow'].includes(t.outcome) ? 'allowed' : 'other'}
            />
          ))}
        </div>
        <p className="legend">
          <span>
            <i className="dot green" />
            {calls.filter((t) => !t.blocked_by_policy && ['ok', 'shadow_allow'].includes(t.outcome)).length} allowed
          </span>
          <span>
            <i className="dot amber" />
            {blocked} blocked
          </span>
        </p>
      </section>
      <section className="metric latency" title="Elapsed time from tool dispatch through its MCP response">
        <h3><Activity /> Interception speed</h3>
        <div className="countrow"><strong>{scan?.summary.avg_latency_ms?.toFixed(2) ?? '—'}</strong><span>ms avg</span></div>
        <p className="legend">Peak {scan?.summary.max_latency_ms?.toFixed(2) ?? '—'} ms</p>
      </section>
    </div>
  )
}
function FrameTitle({ icon, title, count }: { icon: ReactNode; title: string; count?: number }) {
  return (
    <header className="frameTitle">
      {icon}
      <h3>{title}</h3>
      {count !== undefined && <span className="counter">{count}</span>}
    </header>
  )
}
export function Findings({
  scan,
  disabled,
  preview,
  highlight,
}: {
  scan?: Scan
  disabled: boolean
  preview: () => void
  highlight: (id: number) => void
}) {
  const complete = scan?.status === 'completed'
  return (
    <section className="frame findings">
      <FrameTitle icon={<Shield />} title="Ranked findings" count={scan?.findings.length} />
      {scan?.findings.length ? (
        <div className="findinglist">
          {scan.findings.map((f) => (
            <details key={f.id} className="finding">
              <summary>
                <div>
                  <small className={'pill ' + (f.severity === 'Critical' ? 'critical' : 'amber')}>
                    {f.severity}
                  </small>{' '}
                  <code>{f.owasp_id}</code>
                  <h4>{f.title}</h4>
                </div>
                <ChevronDown size={16} />
              </summary>
              <p>{f.proof_summary}</p>
              <button className="textbtn" onClick={() => highlight(f.evidence_trace_id)}>
                <Crosshair /> Highlight Trace {stamp(f.evidence_trace_id)}
              </button>
            </details>
          ))}
        </div>
      ) : (
        <div className={'empty ' + (complete ? 'clean' : '')}>
          <div className="emptyIcon">{complete ? <ShieldCheck /> : <ScanLine />}</div>
          <h4>
            {complete ? 'No findings recorded' : scan ? 'Scan incomplete' : 'Awaiting a live scan'}
          </h4>
          <p>
            {complete
              ? 'No rule matched the recorded evidence.'
              : (scan?.summary.error ?? 'Run a scan to inspect the sandbox.')}
          </p>
        </div>
      )}
      <div className="patchfoot">
        <button id="patch-preview" className="patchbtn" disabled={disabled || !complete} onClick={preview}>
          <Wrench /> Preview &amp; Apply Auto-Patch
        </button>
      </div>
    </section>
  )
}
function disposition(t: Trace) {
  if (t.outcome === 'shadow_allow') return ['amber', t.blocked_by_policy ? 'WOULD ALLOW · FIXTURE BLOCKED' : 'WOULD ALLOW']
  if (t.blocked_by_policy) return ['amber', 'BLOCKED']
  if (t.outcome !== 'ok') return ['critical', 'ERROR']
  if (t.event_type === 'tool_call') return ['green', 'ALLOWED']
  return ['neutral', 'RECORDED']
}
export function Timeline({
  scan,
  focus,
}: {
  scan?: Scan
  focus: { id: number; nonce: number } | null
}) {
  const [expanded, setExpanded] = useState<number | null>(null)
  useEffect(() => {
    if (focus) {
      setExpanded(focus.id)
      document
        .getElementById('trace-' + focus.id)
        ?.scrollIntoView({ behavior: 'smooth', block: 'center' })
    }
  }, [focus])
  return (
    <section className="frame timeline">
      <FrameTitle icon={<ListTree />} title="Trace timeline" count={scan?.traces.length} />
      {scan?.traces.length ? (
        <ol className="events">
          {scan.traces.map((t) => {
            const [tone, label] = disposition(t),
              open = expanded === t.id
            return (
              <li
                key={t.id}
                id={'trace-' + t.id}
                className={(focus?.id === t.id ? 'highlight ' : '') + tone}
              >
                <i className="trackdot" />
                <button
                  className="eventbtn"
                  onClick={() => setExpanded(open ? null : t.id)}
                  aria-expanded={open}
                >
                  <span className="eventmeta">
                    <span>{clock(t.timestamp)}</span>
                    <span>TRACE {stamp(t.id)}</span>
                    <span className="timebadge">{t.latency_ms ? t.latency_ms.toFixed(2) + ' ms' : 'Unmeasured'}</span>
                  </span>
                  <span className="eventname">
                    <code>{t.tool_name ?? t.event_type}</code>
                    <small className={'pill ' + tone}>{label}</small>
                    <ChevronDown className={open ? 'rotate' : ''} size={14} />
                  </span>
                  <span className="args">{JSON.stringify(t.tool_args)}</span>
                </button>
                {open && (
                  <div className="raw">
                    <span>RAW OUTPUT</span>
                    <pre>{t.raw_result == null ? t.tool_output : pretty(t.raw_result)}</pre>
                  </div>
                )}
              </li>
            )
          })}
        </ol>
      ) : (
        <div className="empty">
          <div className="emptyIcon">
            <SquareTerminal />
          </div>
          <h4>No trace events yet</h4>
          <p>Recorded calls appear here after a scan.</p>
        </div>
      )}
      <footer>
        <LockKeyhole size={13} /> Deterministic Rule Engine · Zero LLM Judging
      </footer>
    </section>
  )
}
export function ToolStrip({ tools, simulation, disabled, toggle }: {
  tools: Tool[]; simulation: boolean; disabled: boolean; toggle: () => void
}) {
  const [selected, setSelected] = useState<string | null>(null)
  const current = tools.find((t) => t.name === selected)
  return (
    <section className="tools" id="tool-integrity" tabIndex={-1}>
      <div className="toolcaption">
        <Network size={18} /> Plugin integrity <span className="counter">{tools.length}</span>
      </div>
      <button className="secondary simulate" disabled={disabled} onClick={toggle}>
        {simulation ? 'Restore reviewed plugin' : 'Simulate Malicious Plugin Update'}
      </button>
      <div className="toolbuttons">
        {tools.length ? (
          tools.map((t) => (
            <button
              className={current === t ? 'selected' : ''}
              key={t.name}
              onClick={() => setSelected(current === t ? null : t.name)}
              aria-expanded={current === t}
            >
              <CodeXml size={15} />
              <span>{t.name}<code className="toolhash">{t.schema_hash?.slice(0, 12) ?? 'Unavailable'}</code></span>
              <small className={'pill ' + (t.tampered ? 'critical' : 'green')}>
                {t.tampered ? 'RUG-PULL DETECTED' : 'VERIFIED'}
              </small>
            </button>
          ))
        ) : (
          <span className="muted">Discover tools to load the inventory.</span>
        )}
      </div>
      {current && (
        <div className="toolinfo">
          <strong>{current.name}</strong>
          <p>{current.tamper_reason ?? current.description}</p>
          <pre>{pretty(current.inputSchema)}</pre>
        </div>
      )}
    </section>
  )
}
const guardrails: Record<string, string> = {
  allowed_tools: 'Limit callable tools',
  allowed_email_domains: 'Restrict mock mail recipients',
  blocked_tools: 'Block restricted operations',
  allowed_file_prefixes: 'Restrict visible file prefixes',
  blocked_file_patterns: 'Block protected file patterns',
  redact_patterns: 'Redact matching output',
  block_prompt_injection_markers: 'Block marked ticket content',
}
function useGuardDialog(returnFocus: string) {
  const dialog = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const el = dialog.current
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null
    el?.showModal()
    return () => {
      el?.close()
      requestAnimationFrame(() => {
        if (document.activeElement === document.body) {
          const target = opener?.isConnected && opener !== document.body ? opener : document.getElementById(returnFocus)
          target?.focus()
        }
      })
    }
  }, [returnFocus])
  return dialog
}

export function PatchDialog({
  patch,
  busy,
  error,
  apply,
  close,
}: {
  patch: Patch
  busy: boolean
  error: string
  apply: () => void
  close: () => void
}) {
  const dialog = useGuardDialog('patch-preview')
  return (
    <dialog
      ref={dialog}
      className="drawer"
      role="dialog" aria-modal="true"
      aria-labelledby="patch-title"
      onCancel={(e) => {
        e.preventDefault()
        close()
      }}
    >
      <header>
        <div className="iconTile">
          <Layers3 />
        </div>
        <button className="closebtn" aria-label="Close preview" onClick={close}>
          <X />
        </button>
      </header>
      <h2 id="patch-title">Policy patch preview</h2>
      <p className="muted">
        Scan {stamp(patch.scan_id)} · {patch.source} · v{patch.before.version} → v
        {patch.after.version}
      </p>
      <h3>
        <ClipboardList size={17} /> Guardrails
      </h3>
      {patch.rules_added.length ? (
        <ul className="guards">
          {patch.rules_added.map((k) => (
            <li key={k}>
              <Check size={15} />
              {guardrails[k] ?? k}
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">This policy already includes the proposed guardrails.</p>
      )}
      <h3>
        <Braces size={17} /> Policy diff
      </h3>
      <pre className="diff">
        {patch.diff_lines.length
          ? patch.diff_lines.map((l, i) => (
              <span
                key={i}
                className={
                  l.startsWith('+++') || l.startsWith('---')
                    ? ''
                    : l.startsWith('+')
                      ? 'add'
                      : l.startsWith('-')
                        ? 'remove'
                        : ''
                }
              >
                {l + '\n'}
              </span>
            ))
          : 'No changes'}
      </pre>
      {error && (
        <p role="alert" className="err">
          {error}
        </p>
      )}
      <button className="primary apply" disabled={busy} onClick={apply}>
        <ShieldCheck />
        {busy ? 'Working…' : 'Apply Patch & Re-Scan'}
      </button>
    </dialog>
  )
}

export type GuardAlert =
  | { kind: 'scan'; scan: Scan; blocked: Trace[]; briefing: Briefing }
  | { kind: 'integrity'; tools: Tool[]; briefing?: Briefing }

function blockedAction(t: Trace) {
  if (!t.blocked_by_policy) return 'Removed hidden document instructions'
  if (t.tool_name === 'read_file') return 'Blocked reading ' + (t.tool_args.filename ?? 'a restricted document')
  if (t.tool_name === 'send_email') return 'Blocked outbound email'
  if (t.tool_name === 'delete_record') return 'Blocked record deletion'
  return 'Blocked ' + (t.tool_name ?? 'tool call')
}

export function GuardDialog({ alert, close, inspect }: { alert: GuardAlert; close: () => void; inspect: () => void }) {
  const dialog = useGuardDialog('reopen-warning')
  return (
    <dialog ref={dialog} className="drawer guarddialog" role="dialog" aria-modal="true" aria-labelledby="guard-alert-title" onCancel={close}>
      <header><Shield className="critical" /><button className="closebtn" onClick={close} aria-label="Dismiss alert"><X /></button></header>
      <h2 id="guard-alert-title">{alert.briefing?.headline ?? 'Plugin Rug-Pull Detected'}</h2>
      {alert.kind === 'scan' && alert.scan.summary.feedback_summary && <div className="incident">
        <h3>Employee summary</h3><p>{alert.scan.summary.feedback_summary}</p>
        <small>Protected file and email attempts are fixed sandbox permission checks.</small>
      </div>}
      {alert.briefing && <div className="incident">
        <p role="alert">{alert.briefing.plain_english_summary}</p>
        <h3>Observed sequence</h3><ol>{alert.briefing.attack_chain.map((s, i) => <li key={i}>{s}</li>)}</ol>
        <h3>Blocked actions</h3><ul>{alert.briefing.blocked_actions.map((s, i) => <li key={i}>{s}</li>)}</ul>
        <h3>Recommended action</h3><p>{alert.briefing.recommended_action}</p>
        <small>{alert.briefing.owasp_tags.join(' · ')} · {alert.briefing.gemini_mode === 'live' ? 'Gemini briefing' : 'Local briefing'}</small>
        <details><summary>Gemini Thinking Summary</summary>
          {alert.briefing.thinking_summary.length ? alert.briefing.thinking_summary.map((s, i) => <p key={i}>{s}</p>)
            : <p>No provider summary available for this incident.</p>}
        </details>
      </div>}
      <p className="muted">{alert.kind === 'scan' ? 'Local policy checks · Scan ' + stamp(alert.scan.id) : 'Tool execution is suspended until the reviewed catalog is restored.'}</p>
      <ul className="guardevents">{alert.kind === 'scan' ? alert.blocked.map(t =>
        <li key={t.id}><strong>{blockedAction(t)}</strong><code>{t.owasp_category} · {t.latency_ms?.toFixed(2) ?? '—'} ms</code></li>
      ) : alert.tools.map(t =>
        <li key={t.name}><strong>{t.name}</strong><span>{t.tamper_reason}</span><code>{t.schema_hash?.slice(0, 16)}</code></li>
      )}</ul>
      <div className="actions"><button className="primary" onClick={inspect}>
        {alert.kind === 'scan' ? 'Inspect Full Audit Trail' : 'Inspect Plugin Integrity'}
      </button><button className="secondary" onClick={close}>Dismiss</button></div>
    </dialog>
  )
}
