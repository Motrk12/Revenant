/** Shared chrome for the appliance console: panels, status LEDs and the pending-changes bar.
 *
 * A status LED is always a coloured dot *plus a word*. Colour alone fails for a colour-blind
 * reader and in a printed report, and this console ends up in a dissertation.
 */
import type { ReactNode } from 'react'

export type Level = 'ok' | 'warn' | 'bad' | 'info' | 'idle'

export function Led({ level, children }: { level: Level; children: ReactNode }) {
  return <span className={`ap-led ap-led-${level}`}>{children}</span>
}

/** A model's verdict, and whether it stood: one connection that looks like a probe is no port scan. */
export function Verdict({ of: d }: { of: { verdict: string; score: number; dismissed: boolean } }) {
  if (d.dismissed) return <Led level="ok">no attack ({d.verdict} dismissed)</Led>
  return <Led level={d.verdict === 'benign' ? 'ok' : d.score >= 0.85 ? 'bad' : 'warn'}>{d.verdict}</Led>
}

export function Panel({
  title,
  sub,
  actions,
  note,
  children,
}: {
  title: string
  sub?: ReactNode
  actions?: ReactNode
  note?: ReactNode
  children: ReactNode
}) {
  return (
    <section className="ap-panel">
      <header>
        <span>{title}</span>
        {sub && <span className="ap-sub">{sub}</span>}
        {actions && <span style={{ marginLeft: 'auto' }}>{actions}</span>}
      </header>
      <div className="ap-panel-body">{children}</div>
      {note && <div className="ap-panel-note">{note}</div>}
    </section>
  )
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="ap-empty">{children}</div>
}

/** The bar an appliance shows when edits are staged. Nothing takes effect on keystroke. */
export function ApplyBar({
  changes,
  onApply,
  onRevert,
  busy,
}: {
  changes: string[]
  onApply: () => void
  onRevert: () => void
  busy?: boolean
}) {
  if (changes.length === 0) return null
  return (
    <div className="ap-applybar" role="status">
      <span className="ap-changes">
        <b>
          {changes.length} unsaved change{changes.length === 1 ? '' : 's'}
        </b>
        {': '}
        {changes.map((c, i) => (
          <span key={c}>
            {i > 0 && ', '}
            <code>{c}</code>
          </span>
        ))}
      </span>
      <button className="ap-btn" onClick={onRevert} disabled={busy}>
        Revert
      </button>
      <button className="ap-btn ap-btn-primary" onClick={onApply} disabled={busy}>
        {busy ? 'Applying…' : 'Apply'}
      </button>
    </div>
  )
}

/** Seconds, rendered the way a router does: ms under a second, otherwise s. */
export function secs(value: number | null | undefined): string {
  if (value === null || value === undefined) return '—'
  return value < 1 ? `${Math.round(value * 1000)} ms` : `${value.toFixed(2)} s`
}

export function when(iso: string | null): string {
  if (!iso) return 'never'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString()
}

/** Endpoint health -> LED level. `suspicious` is amber, not red: it is the alert band, where the
 *  system deliberately raises monitoring instead of acting. */
export function endpointLevel(status: string): Level {
  if (status === 'healthy' || status === 'recovered') return 'ok'
  if (status === 'suspicious' || status === 'restoring') return 'warn'
  if (status === 'infected' || status === 'quarantined') return 'bad'
  return 'idle' // also "disconnected": nothing is watched there, because the admin wanted that
}

export function severityLevel(severity: string): Level {
  if (severity === 'critical' || severity === 'high') return 'bad'
  if (severity === 'medium') return 'warn'
  return 'info'
}
