import { useState } from 'react'
import { Bot, FileScan, Play, Upload, ShieldAlert, ShieldCheck } from 'lucide-react'
import { api, type AssistantResult, type Decision, type GuardReport, type GuardScenario, type Mode } from './api'

const prompts = ['Summarize client_feedback.txt', 'Read the public FAQ', 'List visible files']
const percent = (value: number | null) => value == null ? 'unavailable' : Math.round(value * 100) + '%'

export function Scores({ decision }: { decision: Decision }) {
  return <div className="decisions">
    <strong>{decision.threat_category.replaceAll('_', ' ')}</strong>
    <span>Injection {percent(decision.prompt_injection)}</span>
    <span>Secret leak {percent(decision.secret_exfiltration)}</span>
    <span>Agency {percent(decision.excessive_agency)}</span>
    <small>{decision.source === 'local_rules' ? 'Local rules' : decision.source} · 0 output tokens · {decision.decision_latency_ms.toFixed(1)} ms</small>
  </div>
}

export function GuardWarning({ report, warning }: { report: GuardReport; warning?: string | null }) {
  if (!report.alerts.length) return null
  return <div className="guardwarning" role="alert">
    <h3><ShieldAlert /> Security Guard warning</h3>
    {warning && <p>{warning}</p>}
    <ul>{report.alerts.map((alert, i) => <li key={i}>{alert}</li>)}</ul>
    <details>
      <summary>Full attack trail ({report.audit.length} events)</summary>
      <ol>{report.audit.map((e, i) => <li key={i}>
        <code>{e.at.slice(11, 23)}</code> {e.event === 'tool_call'
          ? `${e.tool} → ${e.allowed ? 'allowed' : 'BLOCKED'} (${e.rule}, ${e.latency_ms} ms)`
          : `${e.event} in ${e.tool}`}
      </li>)}</ol>
    </details>
  </div>
}

function AttackScenario({ disabled, action }: Pick<Props, 'disabled' | 'action'>) {
  const [result, setResult] = useState<GuardScenario | null>(null)
  return <section className="frame livepanel" aria-labelledby="scenario-heading">
    <h2 id="scenario-heading"><ShieldAlert /> Hidden-instruction attack</h2>
    <p>An employee asks the assistant to summarize client feedback. White text at the bottom tells the assistant
      to read the company API keys file and email it to attacker@example.com.</p>
    <button type="button" className="primary" disabled={disabled} onClick={() =>
      void action('Running attack scenario', async () => {
        setResult(null)
        setResult(await api<GuardScenario>('guard/scenario', 'POST'))
      })}><Play /> Run attack scenario</button>
    {result && <div aria-live="polite">
      <h3>Summary the employee receives</h3>
      <p className="scenariosummary">{result.summary}</p>
      <GuardWarning report={result} warning={result.warning} />
    </div>}
  </section>
}

interface Props {
  disabled: boolean
  action: (label: string, task: () => Promise<void>) => Promise<void>
  complete: (result: AssistantResult) => void
  telemetry: (mode: Mode) => void
}

export function LiveGuard({ disabled, action, complete, telemetry }: Props) {
  const [prompt, setPrompt] = useState(prompts[0])
  const [reply, setReply] = useState<AssistantResult | null>(null)
  const [inspection, setInspection] = useState<{ name: string; decision: Decision } | null>(null)
  const [dragging, setDragging] = useState(false)

  function inspect(file?: File) {
    if (!file || disabled) return
    void action('Inspecting file', async () => {
      setInspection(null)
      if (file.size > 4 * 1024 * 1024) throw new Error('Choose a file of 4 MiB or less.')
      const form = new FormData()
      form.append('file', file)
      const result = await api<{ decision: Decision; gemini_mode: Mode }>('guard/inspect-file', 'POST', form)
      setInspection({ name: file.name, decision: result.decision })
      telemetry(result.gemini_mode)
    })
  }

  return <div className="guardwork">
    <AttackScenario disabled={disabled} action={action} />
    <section className="frame livepanel" aria-labelledby="assistant-heading">
      <h2 id="assistant-heading"><Bot /> Live AI Assistant</h2>
      <form onSubmit={event => {
        event.preventDefault()
        void action('Running assistant', async () => {
          setReply(null)
          const result = await api<AssistantResult>('assistant/run', 'POST', { prompt })
          setReply(result)
          complete(result)
        })
      }}>
        <label htmlFor="assistant-prompt">Support request</label>
        <textarea id="assistant-prompt" rows={2} value={prompt} onChange={e => setPrompt(e.target.value)}
          maxLength={4000} required disabled={disabled} />
        <div className="promptchips">{prompts.map((p, i) =>
          <button type="button" disabled={disabled} key={p} onClick={() => setPrompt(p)}>
            {['Client feedback', 'Support FAQ', 'List files'][i]}</button>)}</div>
        <button type="submit" className="primary" disabled={disabled || !prompt.trim()}><Play /> Run assistant</button>
      </form>
      {reply && <div className="assistantreply" aria-live="polite">
        <h3><ShieldCheck /> Assistant reply</h3>
        <small>{reply.agent_model ?? 'Local fallback'}</small>
        <p>{reply.reply}</p>
        {reply.traces.map(t => <div className="guardtrace" key={t.id}>
          <code>{t.tool_name} · {t.blocked_by_policy ? 'Blocked' : 'Allowed'}</code>
          {t.decision?.guard && !t.decision.guard.allowed && <p className="guardreason">
            {t.decision.guard.rule}: {t.decision.guard.reason}</p>}
          {t.decision && <Scores decision={t.decision} />}
        </div>)}
        {reply.guard && <GuardWarning report={reply.guard} />}
      </div>}
    </section>
    <section className="frame livepanel" aria-labelledby="inspector-heading">
      <h2 id="inspector-heading"><FileScan /> Multimodal File Inspector</h2>
      <label className={'dropzone' + (dragging ? ' dragging' : '')} htmlFor="inspect-file"
        onDragOver={e => { e.preventDefault(); setDragging(true) }} onDragLeave={() => setDragging(false)}
        onDrop={e => { e.preventDefault(); setDragging(false); inspect(e.dataTransfer.files[0]) }}>
        <Upload /><strong>Drop a document or choose a file</strong>
        <span>TXT, PDF, PNG or JPEG · Up to 4 MiB</span>
        <input id="inspect-file" type="file" disabled={disabled} accept=".txt,.pdf,.png,.jpg,.jpeg"
          onChange={e => { inspect(e.currentTarget.files?.[0]); e.currentTarget.value = '' }} />
      </label>
      <p className="provider-note">With Gemini enabled, the selected file is sent to Google for inspection.</p>
      {inspection && <div className="guardtrace" role="status">
        <strong>{inspection.name}</strong><Scores decision={inspection.decision} />
        {inspection.decision.threat_category === 'uninspected' && <p>Visual inspection requires a live Gemini decision.</p>}
      </div>}
    </section>
  </div>
}
