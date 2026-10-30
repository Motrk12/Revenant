// A small coloured pill for endpoint status, incident state and severity.

const TONE: Record<string, string> = {
  healthy: 'ok',
  recovered: 'ok',
  resolved: 'ok',
  done: 'ok',
  suspicious: 'warn',
  high: 'warn',
  restoring: 'warn',
  recovering: 'warn',
  responding: 'warn',
  open: 'warn',
  infected: 'bad',
  quarantined: 'bad',
  critical: 'bad',
}

export function StatusBadge({ value }: { value: string }) {
  const tone = TONE[value.toLowerCase()] ?? 'muted'
  return <span className={`badge badge-${tone}`}>{value}</span>
}
