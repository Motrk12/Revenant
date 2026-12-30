/** What the other pages must not get wrong: rules, the log, restores, the network and the server. */
import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  api,
  type ActionLogEntry,
  type CommandRow,
  type DetectionRow,
  type EventRow,
  type OperationalMetrics,
  type PolicyTable,
  type RecoveryFileRow,
  type RecoveryJobRow,
  type SystemStatus,
} from '../../api'
import { config, incident, pc, show, warning } from '../../test/console'
import { Restores } from '../Restores'
import { AttackTypes } from './AttackTypes'
import { restorable } from './Files'
import { Log } from './Log'
import { Network } from './Network'
import { Reports } from './Reports'
import { Rules } from './Rules'
import { Server } from './Server'

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

const now = () => new Date().toISOString()
const pcs = { endpoints: [pc()] }

describe('rules', () => {
  const table: PolicyTable = {
    modes: ['autonomous', 'semi_auto', 'manual'],
    rules: [
      { id: 1, action: 'terminate', irreversible: false, decision: { autonomous: 'immediate', semi_auto: 'immediate', manual: 'approval' }, hits: 10 },
      { id: 4, action: 'delete', irreversible: true, decision: { autonomous: 'immediate', semi_auto: 'approval', manual: 'approval' }, hits: 80 },
    ],
  }
  const open = () => {
    vi.spyOn(api, 'policyTable').mockResolvedValue(table)
    return { ...show(<Rules />), set: vi.spyOn(api, 'setMode').mockResolvedValue('manual') }
  }

  it('changes the mode only when that is confirmed', async () => {
    const { set, data } = open()
    const manual = within(screen.getByRole('group', { name: 'Mode' })).getByRole('button', { name: /Manual/ })
    fireEvent.click(manual)
    expect(set).not.toHaveBeenCalled()
    expect(screen.getByText(/Not changed yet. It is Semi-automatic/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Leave it' }))
    expect(screen.queryByText(/Not changed yet/)).toBeNull()

    fireEvent.click(manual)
    fireEvent.click(screen.getByRole('button', { name: 'Change to Manual' }))
    await waitFor(() => expect(data.refresh).toHaveBeenCalled())
    expect(set).toHaveBeenCalledWith('manual')
  })

  it('says so when the mode could not be changed', async () => {
    const { set } = open()
    set.mockRejectedValue(new Error('set mode -> 503'))
    fireEvent.click(within(screen.getByRole('group', { name: 'Mode' })).getByRole('button', { name: /Manual/ }))
    fireEvent.click(screen.getByRole('button', { name: 'Change to Manual' }))
    expect((await screen.findByRole('alert')).textContent).toContain('The mode was not changed')
  })

  it('shows the decisions the server computed', async () => {
    open()
    const row = (await screen.findByText('Delete a file')).closest('tr')!
    expect(within(row).getAllByText('Asks you')).toHaveLength(2) // semi-automatic and manual
    expect(within(row).getByText('No, it is gone')).toBeTruthy()
    expect(screen.getByRole('columnheader', { name: 'Semi-automatic (now)' })).toBeTruthy()
    expect(screen.getByText('From 85% on')).toBeTruthy()
    expect(screen.getByText('25 in 60 seconds')).toBeTruthy()
  })
})

describe('the log', () => {
  const entry = (over: Partial<ActionLogEntry>): ActionLogEntry => ({
    id: 2, incident_id: 1, kind: 'terminate', target: 'pid:4821', program: 'evil.exe', result: 'ok', autonomous: true, ts: now(), detection_id: 1,
    prev_hash: 'c'.repeat(64), entry_hash: 'b'.repeat(64), ...over,
  })
  const open = (part = '', search = '') => show(<Log part={part} search={search} pc="" />, pcs)

  it('shows that the entries are chained, and what the chain cannot do', async () => {
    vi.spyOn(api, 'actions').mockResolvedValue({ entries: [entry({}), entry({ id: 1, prev_hash: null, target: 'pid:7' })], next: null })
    open()
    fireEvent.click(await screen.findByRole('button', { name: 'Stopped evil.exe (process 4821)' }))
    expect(screen.getByText('cccccccccccccccc')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Stopped evil.exe (process 7)' }))
    expect(screen.getByText('None, this is the first entry')).toBeTruthy()
    expect(screen.getByText(/It does not prevent one: whoever can write to the database could/)).toBeTruthy()
  })

  it('tells a step that waits from one that was done by itself', async () => {
    vi.spyOn(api, 'actions').mockResolvedValue({ entries: [entry({ id: 3, kind: 'delete', target: 'C:\\a.txt', result: 'awaiting_approval', autonomous: false }), entry({})], next: null })
    open()
    fireEvent.click(await screen.findByRole('button', { name: 'Delete a.txt for good' }))
    expect(screen.getByText('Waits for you')).toBeTruthy()
    expect(screen.getByText('Nobody yet')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: /^Stopped/ }))
    expect(screen.getByText('Revenant')).toBeTruthy()
  })

  it('searches the whole log on the server, page by page, without showing an entry twice', async () => {
    const actions = vi.spyOn(api, 'actions').mockImplementation(async (p = {}) =>
      p.before ? { entries: [entry({ id: 1, target: 'pid:1' })], next: null } : { entries: [entry({ id: 2, target: 'pid:2' })], next: 2 },
    )
    const { again } = open('', 'evil')
    fireEvent.click(await screen.findByRole('button', { name: 'Show older ones' }))
    await screen.findByRole('button', { name: /process 1\)/ })
    expect(actions).toHaveBeenLastCalledWith({ q: 'evil', kind: [], limit: 100, before: 2 })
    expect(screen.queryByRole('button', { name: 'Show older ones' })).toBeNull()

    // A new entry pushes number 2 off the first page. It must still be on the screen, once.
    actions.mockResolvedValue({ entries: [entry({ id: 3, target: 'pid:3' })], next: 3 })
    again({ tick: 1 })
    await screen.findByRole('button', { name: /process 3\)/ })
    expect(screen.getAllByRole('button', { name: /process \d\)/ }).map((b) => b.textContent?.slice(-2))).toEqual(['3)', '2)', '1)'])
  })

  it('never shows what a command carries, only the names', async () => {
    const row: CommandRow = {
      id: 9, endpoint_id: 1, hostname: 'PC-01', action_id: 33, kind: 'restore', target: 'C:\\docs\\a.txt', arg_names: ['content_base64'], status: 'acked',
      success: true, result: 'ab'.repeat(32), signature_prefix: 'c2lnbmF0dXJlLWJ5', issued_at: now(), delivered_at: now(), acked_at: now(), ack_seconds: 0.3,
    }
    vi.spyOn(api, 'commandLog').mockResolvedValue([row])
    open('commands')
    fireEvent.click(await screen.findByRole('button', { name: 'Restored a.txt' }))
    expect(screen.getByText('300 ms')).toBeTruthy()
    expect(screen.getByText('content_base64 (values withheld)')).toBeTruthy()
    expect(screen.getByText(/What a command carries is never shown here/)).toBeTruthy()
  })

  it('shows text an attacker chose as text, never as markup', async () => {
    const hostile: EventRow = { id: 5, ts: now(), endpoint_id: 1, hostname: 'PC-01', type: 'file', payload: { path: 'C:\\<img src=x onerror=alert(1)>.txt', kind: 'Changed' } }
    vi.spyOn(api, 'events').mockResolvedValue([hostile])
    const { container } = open('reports')
    fireEvent.click(await screen.findByRole('button', { name: /onerror=alert/ }))
    expect(container.querySelector('img')).toBeNull()
    expect(container.querySelector('pre')?.textContent).toContain('<img src=x onerror=alert(1)>.txt')
  })

  describe('of what was found', () => {
    const found = (over: Partial<DetectionRow>): DetectionRow => ({
      id: 1, ts: now(), endpoint_id: 1, hostname: 'PC-01', model_kind: 'behaviour', verdict: 'ransomware', score: 0.97, technique: 'T1486', event_id: null, dismissed: false, ...over,
    })

    it('leaves the harmless out until asked, and can be searched', async () => {
      const ask = vi.spyOn(api, 'detections').mockResolvedValue([found({}), found({ id: 2, verdict: 'portscan', model_kind: 'network' })])
      open('detections')
      await screen.findByRole('button', { name: 'Ransomware' })
      expect(ask).toHaveBeenLastCalledWith({ limit: 1000, threats: 'true' })
      expect(screen.getAllByText('97%')).toHaveLength(2)
      fireEvent.change(screen.getByLabelText('Search the log'), { target: { value: 'port' } })
      expect(screen.queryByRole('button', { name: 'Ransomware' })).toBeNull()
      fireEvent.click(screen.getByLabelText('Also what was found to be harmless'))
      await waitFor(() => expect(ask).toHaveBeenLastCalledWith({ limit: 1000, threats: undefined }))
    })

    it('says that a dismissed one is no attack, and offers no restore for it', async () => {
      vi.spyOn(api, 'detections').mockResolvedValue([found({ dismissed: true })])
      open('detections')
      fireEvent.click(await screen.findByRole('button', { name: 'Ransomware' }))
      expect(screen.getByText(/^No attack:/)).toBeTruthy()
      expect(screen.queryByRole('button', { name: 'Restore files' })).toBeNull()
    })

    it('brings files back only after asking', async () => {
      const ask = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValue(true)
      vi.spyOn(api, 'detections').mockResolvedValue([found({})])
      const restore = vi.spyOn(api, 'restoreFromDetection').mockResolvedValue({ incident_id: 7, files: 3, restoring: 2, waiting: 0, no_clean_version: 1, failed: 0 })
      open('detections')
      const button = await screen.findByRole('button', { name: 'Restore files' })
      fireEvent.click(button)
      expect(ask).toHaveBeenCalled()
      expect(restore).not.toHaveBeenCalled()
      fireEvent.click(button)
      expect(await screen.findByText('2 of 3 files on the way back, 1 had no earlier version')).toBeTruthy()
      expect(restore).toHaveBeenCalledWith(1)
    })
  })
})

describe('restores', () => {
  const run = (over: Partial<RecoveryJobRow> = {}): RecoveryJobRow => ({
    id: 3, incident_id: 4, status: 'running', total_files: 2, restored_files: 1, created_at: now(), states: { restored: 1, waiting: 1 }, verified: 1, next_try_at: null, ...over,
  })
  const file = (over: Partial<RecoveryFileRow>): RecoveryFileRow => ({
    path: 'C:\\docs\\a.txt', clean_version: null, clean_sha256: null, restored_sha256: null, status: 'waiting', detail: null, attempts: 1, next_try_at: null, verified: false, ...over,
  })

  it('say why a file is not back yet, and try again when asked', async () => {
    const jobs = vi.spyOn(api, 'recoveryJobs').mockResolvedValue([run()])
    vi.spyOn(api, 'recoveryFiles').mockResolvedValue([file({ detail: 'on the PC: the file is in use' })])
    const retry = vi.spyOn(api, 'retryRecovery').mockResolvedValue({ incident_id: 4, files: 2, restoring: 1, waiting: 0, no_clean_version: 0, failed: 0 })
    show(<Restores />)
    fireEvent.click(await screen.findByRole('button', { name: 'Show the files' }))
    expect(await screen.findByText('on the PC: the file is in use')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Try 1 again' }))
    expect(await screen.findByText('Tried again: 1 on the way back.')).toBeTruthy()
    expect(retry).toHaveBeenCalledWith(3)
    await waitFor(() => expect(jobs).toHaveBeenCalledTimes(2))
  })

  it('show the reason when the server refuses to try again', async () => {
    vi.spyOn(api, 'recoveryJobs').mockResolvedValue([run({ states: { failed: 2 } })])
    vi.spyOn(api, 'retryRecovery').mockRejectedValue(new Error('planned by an older version'))
    show(<Restores />)
    fireEvent.click(await screen.findByRole('button', { name: 'Try 2 again' }))
    expect((await screen.findByRole('alert')).textContent).toBe('planned by an older version')
  })

  it('offer nothing to try again once every file is settled', async () => {
    vi.spyOn(api, 'recoveryJobs').mockResolvedValue([run({ status: 'done', states: { restored: 1, changed_since: 1 } })])
    show(<Restores />)
    await screen.findByText('All back')
    expect(screen.queryByRole('button', { name: /again/ })).toBeNull()
  })

  it('call a file the same as before only when the server compared it', async () => {
    vi.spyOn(api, 'recoveryJobs').mockResolvedValue([run({ status: 'completed_with_errors' })])
    vi.spyOn(api, 'recoveryFiles').mockResolvedValue([file({ status: 'restored', verified: true }), file({ path: 'C:\\docs\\b.txt', status: 'no_clean_version' })])
    show(<Restores incidentId={4} open />)
    expect(await screen.findByText('No clean version')).toBeTruthy()
    expect(screen.getAllByText(', same content')).toHaveLength(1)
  })

  it('never promise more than was copied', () => {
    const backup = { state: 'done' as const, files_total: 5, files_stored: 5, bytes_total: 0, bytes_stored: 0, unreadable: 0, cloud_only: 0, problem: null }
    const say = (over: Parameters<typeof pc>[0]) => restorable(pc(over), now()).said.text
    expect(say({ backup })).toBe('Yes')
    expect(say({ backup: { ...backup, files_stored: 4 } })).toBe('All but 1 file')
    expect(say({ backup: { ...backup, state: 'copying', files_stored: 4 } })).toBe('Not yet')
    expect(say({ backup: { ...backup, problem: 'the vault does not answer' } })).toBe('Not everything')
    expect(say({ backup: null })).toBe('Changed files only')
    expect(say({ backup, last_seen: null })).toMatch(/^Up to/)
    expect(restorable(pc({ last_seen: null }), null).said.text).toBe('No')
  })
})

describe('the network', () => {
  const blocked = (id: number, kind = 'block_ip', target = '192.168.1.57'): ActionLogEntry => ({
    id, incident_id: 4, kind, target, program: null, result: 'ok', autonomous: true, ts: now(), detection_id: null, prev_hash: null, entry_hash: null,
  })
  const open = (entries: ActionLogEntry[]) => {
    vi.spyOn(api, 'day').mockResolvedValue({ since: '', bucket_seconds: 900, pcs: [] })
    vi.spyOn(api, 'actions').mockResolvedValue({ entries, next: null })
    show(<Network />, { ...pcs, incidents: [incident({ verdict: 'portscan' })] })
  }

  it('lists each blocked address once, with the PC it is blocked on', async () => {
    open([blocked(3), blocked(2), blocked(1, 'isolate', 'PC-01')])
    const pane = screen.getByRole('region', { name: 'Blocked addresses' })
    expect(await within(pane).findAllByText('192.168.1.57')).toHaveLength(1)
    expect(within(pane).getByText('PC-01')).toBeTruthy()
    expect(within(screen.getByRole('region', { name: 'PCs that were cut off' })).getByText('PC-01')).toBeTruthy()
    expect(screen.getByText(/name="RevenantBlock 192.168.1.57"/)).toBeTruthy() // how to take it back
  })

  it('explains the empty lists', async () => {
    open([])
    expect(await screen.findByText(/^None. When an attack comes from a known address/)).toBeTruthy()
    expect(screen.getByText(/^None. A PC that is cut off/)).toBeTruthy()
  })
})

describe('attack types', () => {
  it('say where each is watched for, and count a warning as seen', () => {
    vi.spyOn(api, 'alertsByDay').mockResolvedValue({ alerts: [] })
    show(<AttackTypes />, { endpoints: [pc(), pc({ id: 2, hostname: 'B', agent_version: '0.3.0.0' })], warnings: [warning()] })
    const looksFor = within(screen.getByRole('region', { name: 'What Revenant looks for' }))
    const flood = looksFor.getByText('Flood (DoS, DDoS)').closest('tr')!
    expect(within(flood).getByText('1 of 2 PCs')).toBeTruthy() // the older agent sees nothing come in
    expect(within(flood).getByText('(warning)')).toBeTruthy()
    expect(within(looksFor.getByText('Ransomware').closest('tr')!).getByText('All 2 PCs')).toBeTruthy()
    expect(within(looksFor.getByText('Botnet').closest('tr')!).getByText('Never')).toBeTruthy()
  })
})

const METRICS = {
  generated_at: now(),
  incidents: { total: 0 }, detections: { total: 12, alerts_raised: 1 },
  response: { actions_total: 3, autonomy_rate: 1, awaiting_approval: 0, guardrail_blocks: { critical_process_skipped: 0, rate_limited: 0 } },
  latency: { command_to_ack_seconds: { count: 1, mean: 0.3, p95: null }, detection_to_command_seconds: { count: 0, mean: null, p95: null } },
  recovery: { files_total: 0, files_hash_verified: 0 },
  integrity: { audit_chain_verified: true, audit_entries: 11, chained_entries: 11 },
} as unknown as OperationalMetrics

describe('the server', () => {
  const status: SystemStatus = {
    hostname: 'SERVER', platform: 'Windows-11', python: '3.11.9', cpu_count: 8, started_at: now(), uptime_seconds: 3725, cpu_percent: null,
    memory: { total_bytes: 8 * 1024 ** 3, used_bytes: 4 * 1024 ** 3, percent: 50 }, disk: null, row_counts: { events: 12 },
  }
  const open = (system: Parameters<typeof config>[0] = {}, metrics: OperationalMetrics | null = METRICS) => {
    vi.spyOn(api, 'systemStatus').mockResolvedValue(status)
    show(<Server />, { config: config(system), metrics, vault: { available: true, reason: null } })
    return (part: string) => within(screen.getByRole('region', { name: 'Its parts' })).getByRole('rowheader', { name: part }).closest('tr')!.textContent
  }

  it('is fine only when every part is', () => {
    const part = open()
    expect(screen.getByText('Everything runs.')).toBeTruthy()
    expect(part('Certificates of the PCs')).toContain('Asked for')
  })

  it('warns loudly when PCs are not asked for their certificate', () => {
    const part = open({ mtls_enforced: false })
    expect(part('Certificates of the PCs')).toMatch(/Not asked for.*can claim to be a PC/)
    expect(screen.getByText('1 part needs a look.')).toBeTruthy()
  })

  it('says what a missing key, model or vault means, and that a broken log was changed', () => {
    const part = open(
      { signing_key_loaded: false, models_loaded: [], vault_configured: false },
      { ...METRICS, integrity: { audit_chain_verified: false, audit_entries: 11, chained_entries: 11 } },
    )
    expect(part('Signing key')).toMatch(/Missing.*accept no command/)
    expect(part('Models')).toContain('None loaded')
    expect(part('Vault')).toContain('Not set up')
    expect(part('Log')).toContain('Broken')
  })

  it('invents no figure it does not have', async () => {
    open()
    const busy = screen.getByRole('region', { name: 'How busy it is' })
    expect(await within(busy).findByText('50% 4.0 GB of 8.0 GB')).toBeTruthy()
    expect(within(busy).getAllByText('Not known')).toHaveLength(2) // the processor and the disk
    expect(within(busy).getByText(/\(1 hour\)/)).toBeTruthy()
    const fast = screen.getByRole('region', { name: 'How fast it answers' })
    expect(within(fast).getByText('300 ms')).toBeTruthy()
    expect(within(fast).getAllByText('Not measured yet')).toHaveLength(3)
  })
})

describe('a report', () => {
  it('counts only attacks, inside the period', () => {
    vi.spyOn(api, 'vaultInventory').mockResolvedValue({ files: 0, versions: 0, total_bytes: 0, matching: 0, by_pc: [], items: [] })
    const long = new Date(Date.now() - 60 * 86_400_000).toISOString()
    show(<Reports />, {
      ...pcs,
      metrics: METRICS,
      incidents: [incident({ files_total: 8, files_restored: 7, steps: { terminate: { ok: 1 } }, stopped_seconds: 2 }), incident({ id: 3, false_alarm: true }), incident({ id: 2, opened_at: long })],
    })
    const sheet = screen.getByRole('article', { name: 'Report' })
    expect(sheet.textContent).toContain('1 attack, all stopped. 7 of 8 damaged files came back from the backup.')
    expect(sheet.textContent).toContain('1 incident turned out to be a false alarm.')
    fireEvent.click(screen.getByRole('button', { name: '90 days' }))
    expect(sheet.textContent).toContain('2 attacks, 1 stopped.')
  })
})
