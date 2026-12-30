/** What the server's short names mean, in words. Every page says it the same way. */
import type { Action, Incident, Warning } from './api'
import { ago, fileName, lasting, many, n, secondsSince } from './format'

export type Tone = 'good' | 'warn' | 'bad' | 'soft'
export interface Said {
  tone: Tone
  text: string
}

export interface Attack {
  verdict: string
  name: string
  /** MITRE ATT&CK; null when the server has no number for it. */
  technique: string | null
  sign: string
  /** Comes in from another device, so an agent that sees only outgoing traffic misses it. */
  incoming: boolean
}

export const ATTACKS: Attack[] = [
  { verdict: 'ransomware', name: 'Ransomware', technique: 'T1486', sign: 'Files lose their content, or a program behaves like ransomware', incoming: false },
  { verdict: 'malware', name: 'Malicious program', technique: null, sign: 'A new program file looks like known malware', incoming: false },
  { verdict: 'portscan', name: 'Port scan', technique: 'T1046', sign: 'One device tries many ports', incoming: true },
  { verdict: 'dos', name: 'Flood (DoS, DDoS)', technique: 'T1498', sign: 'Far more connections than a service can answer', incoming: true },
  { verdict: 'brute_force', name: 'Password guessing', technique: 'T1110', sign: 'One sign-in after another', incoming: true },
  { verdict: 'web_attack', name: 'Web attack', technique: 'T1190', sign: 'Strange requests to a web server on the PC', incoming: true },
  { verdict: 'heartbleed', name: 'Heartbleed', technique: 'T1203', sign: "Reading a server's memory through old encryption software", incoming: true },
  { verdict: 'botnet', name: 'Botnet', technique: 'T1071', sign: 'A PC keeps calling the same outside address', incoming: false },
  { verdict: 'infiltration', name: 'Infiltration', technique: 'T1041', sign: 'Data leaves over a hidden connection', incoming: false },
]
const BY_VERDICT = new Map(ATTACKS.map((a) => [a.verdict, a]))

export function attackName(verdict: string): string {
  const plain = verdict.replaceAll('_', ' ')
  return BY_VERDICT.get(verdict)?.name ?? plain.charAt(0).toUpperCase() + plain.slice(1)
}

/** An incident that a person opened by asking for files back. It is no attack. */
export const isRestore = (i: Incident): boolean => i.verdict === null || i.title.startsWith('operator restore')
export const isOpen = (i: Incident): boolean => i.state !== 'resolved'
/** Counts as an attack: neither a false alarm nor something a person asked for. */
export const isAttack = (i: Incident): boolean => !i.false_alarm && !isRestore(i)

export function incidentName(i: Incident): string {
  if (i.title.startsWith('operator restore')) return 'Files restored by hand'
  return i.verdict ? attackName(i.verdict) : i.title
}

export function whatHappened(i: Incident): string {
  const from = i.source_ip
  const program = i.program
  switch (i.verdict) {
    case 'ransomware':
      return `${program ?? 'A program'} ${i.files_total ? `damaged ${many(i.files_total, 'file')}` : 'went for the files'}`
    case 'malware':
      return `${program ?? 'A program file'} arrived`
    case 'portscan':
      return `${from ?? 'A device'} tried many ports`
    case 'dos':
      return `Too many connections${from ? ` from ${from}` : ''}`
    case 'brute_force':
      return `One sign-in after another${from ? ` from ${from}` : ''}`
    case null:
      return i.files_total ? `${many(i.files_total, 'file')} asked for` : i.title
    default:
      return [BY_VERDICT.get(i.verdict)?.sign ?? attackName(i.verdict), from && `(${from})`].filter(Boolean).join(' ')
  }
}

const done = (i: Incident, kind: string) => i.steps[kind]?.ok ?? 0
export const wasStopped = (i: Incident): boolean => ['terminate', 'quarantine', 'block_ip', 'isolate'].some((k) => done(i, k) > 0)

export function whatWasDone(i: Incident): string {
  const parts: string[] = []
  if (done(i, 'terminate')) parts.push('program stopped')
  else if (done(i, 'quarantine')) parts.push('moved to quarantine')
  if (done(i, 'block_ip')) parts.push('address blocked')
  if (done(i, 'isolate')) parts.push('PC cut off')
  if (parts.length && i.stopped_seconds !== null) parts[0] += ` after ${lasting(i.stopped_seconds)}`
  if (i.files_restored) parts.push(`${n(i.files_restored)} of ${many(i.files_total, 'file')} restored`)
  if (done(i, 'delete')) parts.push(`${many(done(i, 'delete'), 'file')} deleted`)
  if (parts.length === 0) {
    const refused = Object.values(i.steps).some((results) => results.declined)
    return i.actions_awaiting_approval ? 'Nothing yet, it needs your yes' : refused ? 'Nothing, a person said no' : 'Nothing was carried out'
  }
  const text = parts.join(', ')
  return text.charAt(0).toUpperCase() + text.slice(1)
}

/** What a yes would set off, one line for each kind of step. */
export function waitingSteps(i: Incident): string[] {
  const lines: string[] = []
  for (const [kind, results] of Object.entries(i.steps)) {
    const count = results.awaiting_approval
    if (!count) continue
    const one = count === 1
    switch (kind) {
      case 'terminate':
        lines.push(one ? `Stop ${i.program ?? 'the program'}` : `Stop ${many(count, 'program')}`)
        break
      case 'quarantine':
        lines.push(`Move ${one ? (i.program ?? 'the file') : many(count, 'file')} to quarantine`)
        break
      case 'isolate':
        lines.push('Cut the PC off from the network')
        break
      case 'block_ip':
        lines.push(`Block ${one && i.source_ip ? i.source_ip : many(count, 'address', 'addresses')}`)
        break
      case 'delete':
        lines.push(`Delete ${many(count, 'file')} for good`)
        break
      case 'start_recovery':
        lines.push('Restore the damaged files')
        break
      default:
        lines.push(`${stepSentence({ kind, target: '' }, false, many(count, 'item'))}`)
    }
  }
  return lines
}

const HOUR = 3600
/** The one sentence at the top: is anything happening right now? */
export function situation(incidents: Incident[], warnings: Warning[], reporting: number, nameOf: (pc: number) => string): Said {
  const latest = incidents.filter(isAttack).sort((a, b) => b.opened_at.localeCompare(a.opened_at))[0]
  if (latest && secondsSince(latest.opened_at) < HOUR) {
    const how = wasStopped(latest) ? 'stopped' : latest.actions_awaiting_approval ? 'waiting for you' : 'noticed'
    return { tone: wasStopped(latest) ? 'warn' : 'bad', text: `${incidentName(latest)} on ${nameOf(latest.endpoint_id)}, ${ago(latest.opened_at)}, ${how}.` }
  }
  const [warning] = warnings
  if (warning && secondsSince(warning.created_at) < HOUR) {
    return { tone: 'warn', text: `${attackName(warning.verdict)} on ${nameOf(warning.endpoint_id)}, ${ago(warning.created_at)}. A warning only, nothing was done.` }
  }
  if (!reporting) return { tone: 'bad', text: 'No PC is reporting, so nothing is being watched.' }
  return { tone: 'good', text: 'No attack in the last hour.' }
}

export function incidentState(i: Incident): Said {
  if (i.false_alarm) return { tone: 'soft', text: 'False alarm' }
  if (!isOpen(i)) return { tone: 'soft', text: 'Closed' }
  if (i.actions_awaiting_approval) return { tone: 'warn', text: 'Waits for you' }
  if (wasStopped(i) || isRestore(i)) return { tone: 'good', text: 'Handled' }
  return { tone: 'warn', text: 'Open' }
}

// ---- steps in the log ------------------------------------------------------------------------------
interface Step {
  kind: string
  target: string
  program?: string | null
}

/** What a step is about, short enough for a sentence. */
export function about(step: Step): string {
  if (step.kind === 'terminate') {
    const pid = /^pid:(\d+)$/.exec(step.target)?.[1]
    return step.program ? step.program + (pid ? ` (process ${pid})` : '') : pid ? `process ${pid}` : step.target
  }
  if (step.kind === 'quarantine' || step.kind === 'delete' || step.kind === 'restore' || step.kind.startsWith('skip_')) return fileName(step.target)
  return step.target
}

const files = (target: string) => target.replace(/^(\d+) file\(s\)/, (_, count: string) => many(Number(count), 'file'))

const SENTENCES: Record<string, (what: string, past: boolean, target: string) => string> = {
  terminate: (w, past) => `${past ? 'Stopped' : 'Stop'} ${w}`,
  quarantine: (w, past) => `${past ? 'Moved' : 'Move'} ${w} to quarantine`,
  isolate: (w) => `Cut ${w} off from the network`,
  block_ip: (w, past) => `${past ? 'Blocked' : 'Block'} ${w}`,
  delete: (w, past) => `${past ? 'Deleted' : 'Delete'} ${w} for good`,
  restore: (w, past) => `${past ? 'Restored' : 'Restore'} ${w}`,
  start_recovery: (_, __, t) => `Set out to restore ${files(t)}`,
  operator_restore: (_, __, t) => `A person asked for the files back: ${files(t)}`,
  retry_recovery: (_, __, t) => `A person asked to try ${files(t)} again`,
  approve: (_, __, t) => `A person said yes to ${t}`,
  decline: (_, __, t) => `A person said no to ${t}`,
  close_incident: (_, __, t) => `A person closed ${t}`,
  skip_terminate_critical: (w) => `Left ${w} running, because Windows needs it`,
  skip_quarantine_interpreter: (w) => `Left ${w} in its place, because other programs need it`,
}

/** A step as a sentence: what was done, or what would be done. */
export function stepSentence(step: Step, past = true, what = about(step)): string {
  const sentence = SENTENCES[step.kind]
  return sentence ? sentence(what, past, step.target) : `${step.kind.replaceAll('_', ' ')} ${what}`.trim()
}

const RESULTS: Record<string, Said> = {
  ok: { tone: 'good', text: 'Done' },
  recorded: { tone: 'soft', text: 'Noted' },
  pending: { tone: 'warn', text: 'On its way' },
  awaiting_approval: { tone: 'warn', text: 'Waits for you' },
  declined: { tone: 'soft', text: 'Declined' },
  failed: { tone: 'bad', text: 'Failed' },
  rejected: { tone: 'bad', text: 'Refused by the PC' },
  expired: { tone: 'bad', text: 'Never answered' },
  rate_limited: { tone: 'bad', text: 'Held back, too many commands' },
  no_signing_key: { tone: 'bad', text: 'Not sent, no signing key' },
  not_needed_restored: { tone: 'soft', text: 'Not needed, the file is back' },
  kept_only_copy: { tone: 'soft', text: 'Kept, it is the only copy' },
}
export const resultOf = (result: string): Said => RESULTS[result] ?? { tone: 'warn', text: result.replaceAll('_', ' ') }

/** Steps that were not done, whatever their sentence says. */
const NOT_DONE = new Set(['pending', 'awaiting_approval', 'declined', 'failed', 'rejected', 'expired', 'rate_limited', 'no_signing_key', 'not_needed_restored', 'kept_only_copy'])
export const wasDone = (result: string): boolean => !NOT_DONE.has(result)

const GROUPED: Record<string, [string, string?]> = {
  terminate: ['program'],
  quarantine: ['file'],
  delete: ['file'],
  restore: ['file'],
  block_ip: ['address', 'addresses'],
}

export interface Group {
  steps: Action[]
  sentence: string
  result: Said
}

/** The steps in their order, with a run of equal ones (a thousand deleted files) told as one. */
export function story(actions: Action[]): Group[] {
  const groups: Action[][] = []
  for (const a of actions) {
    const last = groups.at(-1)
    if (last && last[0].kind === a.kind && last[0].result === a.result && last[0].autonomous === a.autonomous && GROUPED[a.kind]) last.push(a)
    else groups.push([a])
  }
  return groups.map((steps) => {
    const [first] = steps
    const words = GROUPED[first.kind]
    const what = steps.length > 1 && words ? many(steps.length, ...(words as [string, string])) : undefined
    return { steps, sentence: stepSentence(first, wasDone(first.result), what), result: resultOf(first.result) }
  })
}

export const MODES = {
  autonomous: { name: 'Autonomous', help: 'Revenant does everything itself, deleting included.' },
  semi_auto: { name: 'Semi-automatic', help: 'Revenant does everything that can be undone. Deleting asks you.' },
  manual: { name: 'Manual', help: 'Revenant watches and warns. Every step asks you.' },
} as const

export const MODELS: Record<string, { name: string; judges: string }> = {
  behaviour: { name: 'Behaviour', judges: 'What programs do to files and memory' },
  static: { name: 'Program', judges: 'New program files, before they run' },
  network: { name: 'Network', judges: 'Connections in and out' },
  rule: { name: 'Rule for lost content', judges: 'Files that lose their content one after another' },
  network_rule: { name: 'Rule for bursts', judges: 'Floods and port scans' },
}
export const modelName = (kind: string): string => MODELS[kind]?.name ?? kind
