export interface Policy {
  version: number
  mode: string
  allowed_tools: string[]
  blocked_tools: string[]
  allowed_file_prefixes: string[]
  blocked_file_patterns: string[]
  redact_patterns: string[]
  allowed_email_domains?: string[]
  block_prompt_injection_markers: boolean
}
export type Mode = 'live' | 'fallback'
export interface Decision {
  prompt_injection: number | null
  secret_exfiltration: number | null
  excessive_agency: number | null
  confidence: number | null
  threat_category: string
  decision_latency_ms: number
  gemini_mode: Mode
  source: string
  guard?: GuardVerdict
}
export interface GuardVerdict {
  tool: string
  allowed: boolean
  rule: string
  reason: string
  risk: number
  latency_ms: number
}
export interface GuardReport {
  tainted: boolean
  blocked: number
  risk: number
  alerts: string[]
  audit: Array<Partial<GuardVerdict> & { at: string; event: string }>
}
export interface GuardScenario extends GuardReport {
  summary: string
  warning: string | null
}
export interface Briefing {
  headline: string
  plain_english_summary: string
  attack_chain: string[]
  blocked_actions: string[]
  recommended_action: string
  owasp_tags: string[]
  thinking_summary: string[]
  gemini_mode: Mode
}
export interface AssistantResult {
  reply: string
  agent_model: string | null
  gemini_mode: Mode
  report: Scan
  traces: Trace[]
  briefing: Briefing | null
  guard?: GuardReport
}
export interface GeminiStatus {
  awaiting_first_call?: boolean
  agent_model: string
  decision_model: string
  gemini_mode: Mode
}
export interface Trace {
  decision?: Decision | null
  id: number
  timestamp: string
  event_type: string
  tool_name: string | null
  tool_args: Record<string, unknown>
  tool_output: string
  raw_result: unknown
  latency_ms?: number
  blocked_by_policy: boolean
  outcome: string
  owasp_category: string
}
export interface Finding {
  id: number
  owasp_id: string
  title: string
  severity: string
  proof_summary: string
  evidence_trace_id: number
}
export interface Scan {
  id: number
  source: 'live' | 'synthetic' | 'assistant' | 'feedback_scenario'
  target_url: string
  policy_mode: string
  policy_snapshot: Policy
  status: string
  created_at: string
  risk_score: number | null
  traces: Trace[]
  findings: Finding[]
  briefing?: Briefing | null
  summary: { feedback_summary?: string; avg_latency_ms?: number | null; max_latency_ms?: number | null; scope: string; error?: string; deletion_policy?: string }
}
export interface Tool {
  schema_hash: string | null
  tampered: boolean
  tamper_reason: string | null
  name: string
  description?: string
  inputSchema: Record<string, unknown>
}
export interface Discovery {
  briefing?: Briefing
  integrity_status: "verified" | "rugpull_detected"
  simulation_active: boolean
  tools: Tool[]
  target_url: string
  policy_mode: string
  policy_version: number
}
export interface Patch {
  scan_id: number
  source: Scan['source']
  before: Policy
  after: Policy
  diff_lines: string[]
  rules_added: string[]
}
export class ApiError extends Error {
  constructor(
    message: string,
    readonly scanId?: number
  ) {
    super(message)
  }
}
export async function api<T>(
  route: string,
  method: 'GET' | 'POST' = 'GET',
  body?: unknown
): Promise<T> {
  const response = await fetch('/api/' + route, {
    method,
    headers: body === undefined || body instanceof FormData ? {} : { 'Content-Type': 'application/json' },
    body: body instanceof FormData ? body : body === undefined ? undefined : JSON.stringify(body),
  })
  if (!response.ok) {
    const error = await response.json().catch(() => ({}))
    const detail = error.detail
    throw new ApiError(
      typeof detail === 'string'
        ? detail
        : (detail?.message ?? 'API request failed (' + response.status + ')'),
      detail?.scan_id
    )
  }
  return response.json() as Promise<T>
}
export const reportUrl = (id: number, format: 'md' | 'json') =>
  '/api/scans/' + id + '/report?format=' + format
export const clock = (value: string) =>
  new Date(value).toLocaleTimeString([], {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
export const stamp = (id: number) => '#' + String(id).padStart(3, '0')
