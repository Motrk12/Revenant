/** What can be said about a PC from what its agent last reported. */
import { endpointLabel, isConnected, type Endpoint } from './api'
import { lasting, secondsSince } from './format'
import type { Said } from './words'

/** An agent reports every few seconds. After this long without a word something is wrong. */
export const SILENT_AFTER = 5 * 60
/** Agents from this version on see connections that come in; earlier ones only those going out. */
const SEES_INCOMING = [0, 3, 1]

function atLeast(version: string, wanted: number[]): boolean {
  const parts = version.split('.').map(Number)
  for (let i = 0; i < wanted.length; i++) {
    const part = parts[i] || 0
    if (part !== wanted[i]) return part > wanted[i]
  }
  return true
}

export const seesIncoming = (pc: Endpoint): boolean => atLeast(pc.agent_version, SEES_INCOMING)

/** For how many seconds nothing was heard, once that is too long; null while it reports. */
export function silentFor(pc: Endpoint, now: number = Date.now()): number | null {
  if (!pc.last_seen) return Infinity
  const seconds = secondsSince(pc.last_seen, now)
  return seconds > SILENT_AFTER ? seconds : null
}

/** "0.3.1.0", as .NET writes a version, without the part that never changes. */
export const agentVersion = (pc: Endpoint): string => pc.agent_version.replace(/^(\d+\.\d+\.\d+)\.0$/, '$1')

/** "Microsoft Windows NT 10.0.26300.0": Windows 11 still calls itself 10 and only its build tells. */
export function windowsName(pc: Endpoint): string {
  const build = /^Microsoft Windows NT 10\.0\.(\d+)/.exec(pc.os_version)?.[1]
  return build ? `Windows ${Number(build) >= 22_000 ? 11 : 10}, build ${build}` : pc.os_version || 'Not reported'
}

export const reports = (pc: Endpoint, now?: number): boolean => isConnected(pc) && silentFor(pc, now) === null

export function pcState(pc: Endpoint, now: number = Date.now()): Said {
  if (!isConnected(pc)) return { tone: 'soft', text: 'Disconnected' }
  const silent = silentFor(pc, now)
  if (silent === Infinity) return { tone: 'bad', text: 'Never reported' }
  if (silent !== null) return { tone: 'bad', text: `Silent for ${lasting(silent)}` }
  switch (pc.status) {
    case 'infected':
      return { tone: 'bad', text: 'Open incident' }
    case 'quarantined':
      return { tone: 'bad', text: 'Cut off' }
    case 'restoring':
      return { tone: 'warn', text: 'Restoring files' }
    case 'suspicious':
      return { tone: 'warn', text: 'Something odd' }
  }
  return seesIncoming(pc) ? { tone: 'good', text: 'Protected' } : { tone: 'warn', text: 'Update the agent' }
}

export const isProtected = (pc: Endpoint, now?: number): boolean => reports(pc, now) && seesIncoming(pc)

/** Connected PCs that report the same computer name, as groups of two or more. */
export function sameComputerName(pcs: Endpoint[]): Endpoint[][] {
  const groups = new Map<string, Endpoint[]>()
  for (const pc of pcs.filter(isConnected)) {
    const name = pc.hostname.toLowerCase()
    groups.set(name, [...(groups.get(name) ?? []), pc])
  }
  return [...groups.values()].filter((group) => group.length > 1)
}

/** The computer's name, with the name from enrolment where two would look the same. */
export function pcName(pc: Endpoint, all: Endpoint[]): string {
  const twins = all.filter((other) => other.hostname.toLowerCase() === pc.hostname.toLowerCase())
  return twins.length > 1 ? endpointLabel(pc) : pc.hostname
}

export function nameOf(id: number, all: Endpoint[]): string {
  const pc = all.find((one) => one.id === id)
  return pc ? pcName(pc, all) : `PC ${id}`
}
