/** The last two weeks, day by day: how many alerts, and how many of them became attacks. */
import { api, type Incident } from '../api'
import { useApi, useConsole } from '../console'
import { many, midnight, n } from '../format'
import { isAttack, wasStopped } from '../words'

export const DAYS = 14

export function firstDay(days = DAYS): Date {
  return midnight(new Date(), days - 1)
}

/** How many of these incidents were opened on each day from `since` on. */
export function perDay(incidents: Incident[], since: Date, days = DAYS): number[] {
  const counts = Array<number>(days).fill(0)
  const starts = counts.map((_, d) => midnight(since, -d).getTime())
  for (const i of incidents) {
    const day = starts.findLastIndex((start) => new Date(i.opened_at).getTime() >= start)
    if (day >= 0 && new Date(i.opened_at) < midnight(since, -days)) counts[day]++
  }
  return counts
}

export const lately = (incidents: Incident[], days = DAYS): Incident[] =>
  incidents.filter((i) => isAttack(i) && new Date(i.opened_at) >= firstDay(days))

export function Trend({ height = 150 }: { height?: number }) {
  const { incidents, slowTick } = useConsole()
  const since = firstDay()
  const { data } = useApi(() => api.alertsByDay(since, DAYS), [slowTick, since.getTime()])
  const recent = lately(incidents)
  const attacks = perDay(recent, since)
  // An attack raises an alert as well, so only the rest is drawn on top of it.
  const others = attacks.map((count, d) => Math.max(0, (data?.alerts[d] ?? 0) - count))
  const most = Math.max(1, ...attacks.map((count, d) => count + others[d]))
  const alerts = data?.alerts.reduce((sum, count) => sum + count, 0)
  const stopped = recent.filter(wasStopped).length
  const names = attacks.map((_, d) => midnight(since, -d))
  const part = (count: number) => (count ? Math.max(3, (count / most) * (height - 4)) : 0)
  return (
    <>
      <p>
        <span className={recent.length ? 'bad' : 'good'}>{recent.length ? many(recent.length, 'attack') : 'No attack'}</span>
        {recent.length > 0 && `, ${stopped === recent.length ? 'all' : stopped === 0 ? 'none' : n(stopped)} stopped`}
        {alerts !== undefined && `, ${many(alerts, 'alert')}`}
      </p>
      <div
        className="days bars"
        style={{ marginTop: 10, height }}
        role="img"
        aria-label={`Attacks and alerts from ${names[0].toLocaleDateString('en-GB', { day: 'numeric', month: 'long' })} to today`}
      >
        {names.map((day, d) => (
          <div key={d} title={`${day.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' })}: ${many(attacks[d], 'attack')}, ${many(data?.alerts[d] ?? 0, 'alert')}`}>
            <div style={{ height: part(others[d]), background: 'var(--bar)' }} />
            <div style={{ height: part(attacks[d]), background: 'var(--bad)' }} />
          </div>
        ))}
      </div>
      <div className="days names" aria-hidden="true">
        {names.map((day, d) => (
          <span key={d}>{day.getDate()}</span>
        ))}
      </div>
    </>
  )
}
