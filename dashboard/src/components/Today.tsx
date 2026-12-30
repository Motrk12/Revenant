/** A day drawn PC by PC: how much happened in every quarter of an hour, and a mark for each incident
 *  and each warning. */
import { useState, type ReactNode } from 'react'
import { api, isConnected, type DayOfPc, type Endpoint, type Incident, type Warning } from '../api'
import { useApi, useConsole } from '../console'
import { clock, many, midnight, n, when } from '../format'
import { nameOf, pcName, pcState, reports, silentFor } from '../pcs'
import { address } from '../routes'
import { attackName, incidentName, isRestore, whatHappened, whatWasDone } from '../words'
import { Empty, Word } from './ui'

const DAY_MS = 86_400_000
/** How much of the day a mark's label covers, in per cent. Marks closer than that share one. */
const LABEL = 15
const HOURS = [0, 3, 6, 9, 12, 15, 18, 21]

/** Today's figures. Asked for less often than the rest: the server reads every event of the day. */
export function useToday(): { since: Date; day: DayOfPc[] | null; error: string | null } {
  const { slowTick } = useConsole()
  const since = midnight()
  const { data, error } = useApi(() => api.day(since), [slowTick, since.getTime()])
  return { since, day: data?.pcs ?? null, error }
}

/** Something worth a mark: an incident, or a warning (then `incident` is missing). */
export interface Moment {
  id: string
  pc: number
  at: string
  name: string
  hot: boolean
  incident?: Incident
}

export const moments = (incidents: Incident[], warnings: Warning[]): Moment[] => [
  ...incidents.map((i) => ({ id: `i${i.id}`, pc: i.endpoint_id, at: i.opened_at, name: incidentName(i), hot: !isRestore(i) && !i.false_alarm, incident: i })),
  ...warnings.map((w) => ({ id: `w${w.id}`, pc: w.endpoint_id, at: w.created_at, name: attackName(w.verdict), hot: false })),
]

export interface Pin {
  id: string
  at: number
  /** The label is on the left of the mark, so that it does not leave the drawing. */
  left: boolean
  hot: boolean
  label: string
  moments: Moment[]
}

/** One mark for each, or for a few that follow one another closely. */
export function pinsOf(all: Moment[], since: Date): Pin[] {
  const at = (m: Moment) => ((new Date(m.at).getTime() - since.getTime()) / DAY_MS) * 100
  const today = all.filter((m) => at(m) >= 0 && at(m) < 100).sort((a, b) => a.at.localeCompare(b.at))
  const groups: Moment[][] = []
  for (const moment of today) {
    const last = groups.at(-1)
    // The last label may have to stand on the left of its mark, so there it needs twice the room.
    const room = at(moment) > 100 - LABEL ? 2 * LABEL : LABEL
    if (last && at(moment) - at(last[0]) < room) last.push(moment)
    else groups.push([moment])
  }
  return groups.map((group) => {
    const names = [...new Set(group.map((m) => m.name))]
    const what = names.length === 1 ? names[0] : `${group.length} things`
    return {
      id: group[0].id,
      at: at(group[0]),
      left: at(group[0]) > 100 - LABEL,
      hot: group.some((m) => m.hot),
      label: `${clock(group[0].at)} ${what}${names.length === 1 && group.length > 1 ? `, ${group.length} times` : ''}`,
      moments: group,
    }
  })
}

function PinText({ pin, endpoints }: { pin: Pin; endpoints: Endpoint[] }) {
  const [first] = pin.moments
  const last = pin.moments[pin.moments.length - 1]
  const pc = nameOf(first.pc, endpoints)
  const incidents = pin.moments.flatMap((m) => m.incident ?? [])
  const warnings = pin.moments.length - incidents.length
  const newest = incidents.at(-1)
  const kinds = new Map<string, number>()
  for (const m of pin.moments) kinds.set(m.name, (kinds.get(m.name) ?? 0) + 1)
  return (
    <>
      <b>
        {pin.moments.length === 1
          ? `${first.name} on ${pc} at ${clock(first.at)}.`
          : `${[...kinds].map(([name, count]) => (count > 1 ? `${name}, ${count} times` : name)).join('; ')} on ${pc} between ${clock(first.at)} and ${clock(last.at)}.`}
      </b>{' '}
      {newest && (
        <>
          {incidents.length > 1 && 'The last incident: '}
          {whatHappened(newest)}. {whatWasDone(newest)}. <a href={address(`incident/${newest.id}`)}>See the incident</a>{' '}
        </>
      )}
      {warnings > 0 && (
        <>
          {incidents.length > 0 ? `${many(warnings, 'warning')} as well` : `Only ${warnings === 1 ? 'a warning' : 'warnings'}, so nothing was done`}. <a href={address('log/detections')}>See what was found</a>
        </>
      )}
    </>
  )
}

function Bars({ values, height }: { values: number[]; height: number }) {
  const most = Math.max(...values, 1)
  // The square root, so that a quiet hour still shows next to an attack with thousands of files.
  const path = values.map((v, x) => (v ? `M${x + 0.1} 100V${(100 - Math.max(5, Math.sqrt(v / most) * 100)).toFixed(1)}h.8V100z` : '')).join('')
  return (
    <svg viewBox="0 0 96 100" preserveAspectRatio="none" height={height} aria-hidden="true">
      <path d={path} />
    </svg>
  )
}

export function Today({
  series = 'files',
  only,
  height = 62,
  most = 8,
}: {
  series?: 'files' | 'connections'
  /** Which attacks to mark, by verdict; all of them if left out. */
  only?: Set<string>
  height?: number
  most?: number
}) {
  const known = useConsole()
  const { endpoints } = known
  const { since, day, error } = useToday()
  const [chosen, setChosen] = useState('')
  const wanted = (thing: { verdict: string | null }) => !only || only.has(thing.verdict ?? '')
  const pins = pinsByPc(moments(known.incidents.filter(wanted), known.warnings.filter(wanted)), since)
  const all = endpoints
    .filter((pc) => isConnected(pc) || pins.has(pc.id))
    .sort((a, b) => Number(reports(b)) - Number(reports(a)) || (reports(a) ? 0 : (b.last_seen ?? '').localeCompare(a.last_seen ?? '')) || a.hostname.localeCompare(b.hostname))
  const lanes = all.slice(0, most)
  const every = lanes.flatMap((pc) => pins.get(pc.id) ?? [])
  const shown = every.find((p) => p.id === chosen) ?? every.toSorted((a, b) => a.at - b.at).at(-1)
  const now = ((Date.now() - since.getTime()) / DAY_MS) * 100
  const word = series === 'files' ? 'file change' : 'connection'

  if (endpoints.length === 0) return <Empty>No PC has been connected yet. The first one can be added on the page PCs.</Empty>
  return (
    <>
      <div className="scroll">
        <div className="wide">
          <div className="hours">
            <span />
            <div aria-hidden="true">
              {HOURS.filter((h) => Math.abs((h / 24) * 100 - now) > 10).map((h) => (
                <span key={h} style={{ left: `${(h / 24) * 100}%` }}>
                  {String(h).padStart(2, '0')}:00
                </span>
              ))}
              <b style={now > 93 ? { right: 0 } : { left: `${now}%` }}>{clock(new Date().toISOString())}</b>
            </div>
          </div>
          {lanes.map((pc) => {
            const values = day && (day.find((d) => d.endpoint_id === pc.id)?.[series] ?? [])
            const total = values?.reduce((sum, v) => sum + v, 0) ?? 0
            const silent = silentFor(pc)
            const note =
              total > 0 || !values
                ? null
                : silent === Infinity
                  ? 'It has not reported yet'
                  : silent !== null
                    ? `Nothing since ${when(pc.last_seen)}`
                    : `No ${word} today`
            return (
              <div className="lane" key={pc.id}>
                <div>
                  <b className="break">{pcName(pc, endpoints)}</b>
                  <br />
                  <span className="small">
                    <Word of={pcState(pc)} />
                  </span>
                </div>
                <div className="track" style={{ height }} role="group" aria-label={`${pcName(pc, endpoints)}: ${values ? many(total, word) : 'loading'} today`}>
                  {values && total > 0 && <Bars values={values} height={height - 18} />}
                  {note && !pins.has(pc.id) && <span className="note">{note}</span>}
                  {(pins.get(pc.id) ?? []).map((pin) => (
                    <PinMark key={pin.id} pin={pin} pressed={shown?.id === pin.id} onPress={() => setChosen(pin.id)} />
                  ))}
                  <span className="now" style={{ left: `${now}%` }} />
                </div>
              </div>
            )
          })}
        </div>
      </div>
      {error && <Empty>The figures of today could not be loaded ({error}).</Empty>}
      {all.length > lanes.length && (
        <p style={{ marginTop: 12 }}>
          <a href={address('pcs')}>{n(all.length - lanes.length)} more PCs</a>
        </p>
      )}
      {shown && (
        <p style={{ marginTop: 14 }} aria-live="polite">
          <PinText pin={shown} endpoints={endpoints} />
        </p>
      )}
    </>
  )
}

function pinsByPc(all: Moment[], since: Date): Map<number, Pin[]> {
  const byPc = new Map<number, Moment[]>()
  for (const m of all) byPc.set(m.pc, [...(byPc.get(m.pc) ?? []), m])
  const pins = new Map<number, Pin[]>()
  for (const [pc, theirs] of byPc) {
    const found = pinsOf(theirs, since)
    if (found.length) pins.set(pc, found)
  }
  return pins
}

function PinMark({ pin, pressed, onPress }: { pin: Pin; pressed: boolean; onPress: () => void }): ReactNode {
  const hot = pin.hot ? ' hot' : ''
  return (
    <>
      <span className={`mark${hot}`} style={{ left: `${pin.at}%` }} />
      <button type="button" className={`pin${hot}`} style={pin.left ? { right: `${100 - pin.at}%` } : { left: `${pin.at}%` }} aria-pressed={pressed} onClick={onPress}>
        {pin.label}
      </button>
    </>
  )
}
