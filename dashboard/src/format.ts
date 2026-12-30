/** Numbers, sizes and times as the console writes them. Times are the reader's own; the server
 *  sends UTC. */

export const n = (count: number): string => count.toLocaleString('en-US')

/** "1 file", "1,204 files". */
export const many = (count: number, one: string, more = `${one}s`): string => `${n(count)} ${count === 1 ? one : more}`

export function bytes(size: number | null | undefined): string {
  if (size === null || size === undefined) return 'unknown'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let v = size
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v < 10 && i > 0 ? v.toFixed(1) : Math.round(v)} ${units[i]}`
}

export const percent = (share: number): string => `${Math.round(share * 100)}%`

export function clock(iso: string, seconds = false): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: seconds ? '2-digit' : undefined })
}

/** Midnight at the reader's place, `days` before the day of `at`. */
export function midnight(at: Date = new Date(), days = 0): Date {
  return new Date(at.getFullYear(), at.getMonth(), at.getDate() - days)
}

export function day(iso: string, now: Date = new Date()): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  if (d >= midnight(now) && d < midnight(now, -1)) return 'Today'
  if (d >= midnight(now, 1) && d < midnight(now)) return 'Yesterday'
  return d.toLocaleDateString('en-GB', {
    day: 'numeric',
    month: 'short',
    year: d.getFullYear() === now.getFullYear() ? undefined : 'numeric',
  })
}

/** "Today, 21:14", "19 Dec, 17:49". */
export function when(iso: string | null | undefined, seconds = false): string {
  return iso ? `${day(iso)}, ${clock(iso, seconds)}` : 'Never'
}

/** How long a stretch of time is, in its largest unit: "3 s", "12 min", "11 days". */
export function lasting(seconds: number): string {
  if (seconds < 1) return `${Math.round(seconds * 1000)} ms`
  if (seconds < 10) return `${Number(seconds.toFixed(1))} s`
  if (seconds < 60) return `${Math.round(seconds)} s`
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min`
  if (seconds < 86_400) return many(Math.floor(seconds / 3600), 'hour')
  return many(Math.floor(seconds / 86_400), 'day')
}

export function secondsSince(iso: string, now: number = Date.now()): number {
  return Math.max(0, (now - new Date(iso).getTime()) / 1000)
}

export function ago(iso: string | null | undefined, now: number = Date.now()): string {
  if (!iso) return 'never'
  const s = secondsSince(iso, now)
  if (Number.isNaN(s)) return iso
  return s < 60 ? 'just now' : `${lasting(s)} ago`
}

/** "Wednesday 30 December, 21:40" */
export function longDate(at: Date = new Date()): string {
  return `${at.toLocaleDateString('en-GB', { weekday: 'long', day: 'numeric', month: 'long' }).replace(',', '')}, ${clock(at.toISOString())}`
}

/** The last part of a path, Windows or not. */
export const fileName = (path: string): string => path.split(/[\\/]/).pop() || path
export const folderOf = (path: string): string => path.slice(0, path.length - fileName(path).length).replace(/[\\/]$/, '')
