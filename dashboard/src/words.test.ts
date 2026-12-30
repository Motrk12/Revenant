/** The sentences the pages are made of, and the list of what needs a person. */
import { describe, expect, it } from 'vitest'
import type { Action, VaultStatus } from './api'
import { needsYou, vaultProblem, type Known } from './needs'
import { pcState, sameComputerName, windowsName } from './pcs'
import { readRoute } from './routes'
import { config, incident, pc, warning } from './test/console'
import { situation, story, waitingSteps, whatWasDone } from './words'

const minutesAgo = (n: number) => new Date(Date.now() - n * 60_000).toISOString()
const step = (over: Partial<Action>): Action => ({ id: 1, kind: 'delete', target: 'C:\\d\\a.txt', program: null, result: 'ok', autonomous: true, ts: minutesAgo(1), ...over })

describe('the sentence at the top', () => {
  const say = (...given: Parameters<typeof situation>) => situation(...given)
  const name = (id: number) => `PC-0${id}`

  it('names an attack of the last hour, and says how it stands', () => {
    const stopped = incident({ opened_at: minutesAgo(4), steps: { terminate: { ok: 1 } } })
    expect(say([stopped], [], 1, name)).toEqual({ tone: 'warn', text: 'Ransomware on PC-01, 4 min ago, stopped.' })
    const held = incident({ opened_at: minutesAgo(4), actions_awaiting_approval: 2, steps: { isolate: { awaiting_approval: 2 } } })
    expect(say([held], [], 1, name)).toEqual({ tone: 'bad', text: 'Ransomware on PC-01, 4 min ago, waiting for you.' })
  })

  it('does not keep quiet about an attack that only raised a warning', () => {
    expect(say([], [warning({ created_at: minutesAgo(3) })], 1, name)).toEqual({
      tone: 'warn', text: 'Flood (DoS, DDoS) on PC-01, 3 min ago. A warning only, nothing was done.',
    })
  })

  it('is calm only while somebody watches, and forgets false alarms and old ones', () => {
    const old = incident({ opened_at: minutesAgo(90) })
    const wrong = incident({ opened_at: minutesAgo(5), false_alarm: true })
    expect(say([wrong, old], [warning({ created_at: minutesAgo(90) })], 1, name).text).toBe('No attack in the last hour.')
    expect(say([], [], 0, name)).toEqual({ tone: 'bad', text: 'No PC is reporting, so nothing is being watched.' })
  })
})

describe('what was done and what waits', () => {
  it('counts what really happened', () => {
    const done = incident({ steps: { terminate: { ok: 1 }, delete: { ok: 1000 } }, files_total: 1000, files_restored: 1000, stopped_seconds: 1.4 })
    expect(whatWasDone(done)).toBe('Program stopped after 1.4 s, 1,000 of 1,000 files restored, 1,000 files deleted')
    expect(whatWasDone(incident({ steps: { delete: { awaiting_approval: 3 } }, actions_awaiting_approval: 3 }))).toBe('Nothing yet, it needs your yes')
    expect(whatWasDone(incident({ steps: { delete: { declined: 3 } } }))).toBe('Nothing, a person said no')
  })

  it('names each thing a yes would set off', () => {
    const held = incident({ source_ip: '10.0.0.9', steps: { isolate: { awaiting_approval: 1 }, block_ip: { awaiting_approval: 1, ok: 2 }, delete: { awaiting_approval: 1204 }, restore: { ok: 4 } } })
    expect(waitingSteps(held)).toEqual(['Cut the PC off from the network', 'Block 10.0.0.9', 'Delete 1,204 files for good'])
  })

  it('tells a run of equal steps as one, in order', () => {
    const groups = story([
      step({ id: 1, kind: 'terminate', target: 'pid:4321', program: 'evil.exe' }),
      step({ id: 2 }), step({ id: 3 }), step({ id: 4, result: 'failed' }),
      step({ id: 5, kind: 'start_recovery', target: '2 file(s)', result: 'recorded' }),
    ])
    expect(groups.map((g) => g.sentence)).toEqual(['Stopped evil.exe (process 4321)', 'Deleted 2 files for good', 'Delete a.txt for good', 'Set out to restore 2 files'])
    expect(groups[2].result).toEqual({ tone: 'bad', text: 'Failed' })
  })

  it('never says that a file was deleted when it was kept', () => {
    for (const result of ['not_needed_restored', 'kept_only_copy', 'declined', 'awaiting_approval']) {
      const [group] = story([step({ result, autonomous: false })])
      expect(group.sentence).not.toMatch(/Deleted/)
    }
  })
})

describe('what needs a person', () => {
  const GB = 1024 ** 3
  const free = (gb: number): VaultStatus => ({ available: true, reason: null, disk_free_bytes: gb * GB, min_free_bytes: GB })
  const known = (over: Partial<Known> = {}): Known => ({ endpoints: [], incidents: [], config: config(), metrics: null, vault: free(50), ...over })
  const titles = (over: Partial<Known>) => needsYou(known(over)).map((need) => need.title)

  it('is nothing while everything is in order', () => {
    expect(titles({ endpoints: [pc()] })).toEqual([])
  })

  it('warns when the vault is down, full or nearly full', () => {
    expect(vaultProblem({ available: false, reason: 'no answer' })?.text).toContain('nothing is backed up')
    expect(vaultProblem(free(0.5))?.tone).toBe('bad')
    expect(vaultProblem(free(2))?.tone).toBe('warn')
    expect(vaultProblem(free(50))).toBeNull()
    expect(vaultProblem(null)).toBeNull()
  })

  it('puts decisions first, and the same thing on the same PC together', () => {
    const scan = (id: number) => incident({ id, verdict: 'portscan', actions_awaiting_approval: 1, steps: { isolate: { awaiting_approval: 1 } } })
    const needs = needsYou(known({ endpoints: [pc({ agent_version: '0.3.0.0' })], incidents: [scan(3), scan(2), incident({ id: 1, actions_awaiting_approval: 1, steps: { delete: { awaiting_approval: 1 } } })] }))
    expect(needs.map((need) => need.title)).toEqual(['2 incidents wait for you: port scan on PC-01', 'Ransomware on PC-01: may Revenant act?', 'PC-01 cannot see attacks coming in'])
    expect(needs[0].incidents?.map((i) => i.id)).toEqual([3, 2])
  })

  it('says what is wrong with the server, loudest first', () => {
    expect(titles({ config: config({ operator_auth_enabled: false, mtls_enforced: false, models_loaded: [] }) })).toEqual([
      'No model is loaded', 'PCs are not asked for their certificate', 'This console is open to everybody',
    ])
    const changed = { integrity: { audit_chain_verified: false, audit_entries: 11, chained_entries: 11 } } as Known['metrics']
    expect(titles({ metrics: changed })).toEqual(['The log was changed'])
  })

  it('notices PCs that are silent, stuck, or in the list twice', () => {
    const backup = { state: 'waiting' as const, files_total: 9, files_stored: 1, bytes_total: 0, bytes_stored: 0, unreadable: 0, cloud_only: 0, problem: 'the vault does not answer' }
    expect(titles({ endpoints: [pc({ last_seen: minutesAgo(180) }), pc({ id: 2, hostname: 'B', backup }), pc({ id: 3, hostname: 'C', last_seen: null })] })).toEqual([
      'PC-01 has been silent for 3 hours', 'Backups of B are stuck', 'C has never reported',
    ])
    const [twice] = needsYou(known({ endpoints: [pc({ last_seen: minutesAgo(1) }), pc({ id: 2, hostname: 'pc-01', client_cn: 'old', last_seen: minutesAgo(9000) })] }))
    expect(twice.title).toBe('PC-01 is in the list twice')
    expect(twice.text).toContain('disconnect old')
    expect(twice.to).toBe('#/pcs/2')
  })

  it('leaves disconnected PCs out of it', () => {
    const gone = { disconnected_at: '2026-12-26T03:00:00Z', last_seen: null, own_vault_key: false }
    expect(sameComputerName([pc(), pc({ id: 2, ...gone })])).toEqual([])
    expect(titles({ endpoints: [pc(gone)] })).toEqual([])
    expect(titles({ endpoints: [pc({ own_vault_key: false })] })).toEqual(['PC-01 still uses the old backup key'])
  })
})

describe('a PC in words', () => {
  it('is protected only while it reports with an agent that sees everything', () => {
    expect(pcState(pc()).text).toBe('Protected')
    expect(pcState(pc({ last_seen: minutesAgo(10) })).text).toBe('Silent for 10 min')
    expect(pcState(pc({ last_seen: null })).text).toBe('Never reported')
    expect(pcState(pc({ agent_version: '0.3.0.0' })).text).toBe('Update the agent')
    expect(pcState(pc({ status: 'infected' })).text).toBe('Open incident')
  })

  it('has the Windows it really runs', () => {
    expect(windowsName(pc())).toBe('Windows 11, build 26200')
    expect(windowsName(pc({ os_version: 'Microsoft Windows NT 10.0.19045.0' }))).toBe('Windows 10, build 19045')
    expect(windowsName(pc({ os_version: '' }))).toBe('Not reported')
  })
})

describe('addresses', () => {
  it('carry a page, a part of it, and what to look for', () => {
    expect(readRoute('#/files?q=my%20file')).toEqual({ page: 'files', part: '', search: 'my file', pc: '' })
    expect(readRoute('#/log/reports?pc=13')).toEqual({ page: 'log', part: 'reports', search: '', pc: '13' })
    expect(readRoute('#/log-events').part).toBe('reports')
    expect(readRoute('#/<script>').page).toBe('overview')
    expect(readRoute('').page).toBe('overview')
  })
})
