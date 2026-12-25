import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  api,
  type AppConfig,
  type CommandRow,
  type EventRow,
  type Incident,
  type PolicyTable as PolicyTableData,
  type RecoveryFileRow,
  type RecoveryJobRow,
} from '../api'
import { Sidebar, TopBar } from './Shell'
import { BarCell, Donut, Gauge } from './Widget'
import { LogViewer } from './pages/LogViewer'
import { PolicyTable } from './pages/PolicyTable'
import { RecoveryJobs, vaultProblem } from './pages/Recovery'
import { DashboardStatus } from './pages/DashboardStatus'

const config: AppConfig = {
  system: {
    version: '0.1.0',
    models_loaded: ['static', 'behaviour', 'network'],
    signing_key_loaded: true,
    vault_configured: true,
    mtls_enforced: true,
    operator_auth_enabled: false,
    database_ok: true,
  },
  policy: {
    mode: 'semi_auto',
    alert_threshold: 0.5,
    respond_threshold: 0.85,
    rate_limit_max_commands: 25,
    rate_limit_window_seconds: 60,
    critical_processes: ['lsass.exe', 'csrss.exe'],
    irreversible_actions: ['delete'],
    editable: false,
  },
}

function incident(over: Partial<Incident> = {}): Incident {
  return {
    id: 4,
    endpoint_id: 1,
    severity: 'critical',
    state: 'responding',
    title: 'Ransomware on PC-01',
    opened_at: new Date().toISOString(),
    resolved_at: null,
    actions_awaiting_approval: 2,
    ...over,
  }
}

beforeEach(() => {
  vi.restoreAllMocks()
  localStorage.clear()
})

describe('navigation shell', () => {
  it('opens the group of the current page and navigates from the tree', () => {
    const onNavigate = vi.fn()
    render(<Sidebar page="vault" onNavigate={onNavigate} collapsed={false} host="protecting PC-01" version="0.1.0" />)
    // the Recovery group is open because Vault inventory is the current page
    expect(screen.getByRole('button', { name: 'Vault inventory' })).toHaveAttribute('aria-current', 'page')
    fireEvent.click(screen.getByRole('button', { name: 'Recovery jobs' }))
    expect(onNavigate).toHaveBeenCalledWith('recovery-jobs')
  })

  it('finds a page from the menu search and goes there on Enter', () => {
    const onNavigate = vi.fn()
    render(
      <TopBar
        page="dash-status"
        onNavigate={onNavigate}
        onToggleSidebar={() => {}}
        mode="autonomous"
        connection="online"
        pending={[]}
        alerts={[]}
        onSignOut={() => {}}
        authRequired
      />,
    )
    fireEvent.change(screen.getByLabelText('Search menu'), { target: { value: 'command' } })
    expect(screen.getByRole('button', { name: /Command log/ })).toBeTruthy()
    fireEvent.keyDown(screen.getByLabelText('Search menu'), { key: 'Enter' })
    expect(onNavigate).toHaveBeenCalledWith('log-commands')
  })

  it('counts pending approvals and recent serious alerts on the bell', () => {
    render(
      <TopBar
        page="dash-status"
        onNavigate={() => {}}
        onToggleSidebar={() => {}}
        mode="semi_auto"
        connection="online"
        pending={[incident()]}
        alerts={[
          { id: 1, severity: 'critical', acknowledged: false, created_at: new Date().toISOString(), detection_id: 1, verdict: 'ransomware', score: 0.99, technique: 'T1486', endpoint_id: 1 },
          { id: 2, severity: 'low', acknowledged: false, created_at: new Date().toISOString(), detection_id: 2, verdict: 'portscan', score: 0.6, technique: 'T1046', endpoint_id: 1 },
        ]}
        onSignOut={() => {}}
        authRequired
      />,
    )
    const bell = screen.getByRole('button', { name: 'Notifications: 2' }) // the low alert is not counted
    fireEvent.click(bell)
    expect(screen.getByText(/#4 Ransomware on PC-01 — 2 held/)).toBeTruthy()
    expect(screen.getByText(/ransomware · T1486/)).toBeTruthy()
  })

  it('signs the network admin out from the administrator menu', () => {
    const onSignOut = vi.fn()
    render(
      <TopBar
        page="dash-status"
        onNavigate={() => {}}
        onToggleSidebar={() => {}}
        mode="autonomous"
        connection="online"
        pending={[]}
        alerts={[]}
        onSignOut={onSignOut}
        authRequired
      />,
    )
    fireEvent.click(screen.getByRole('button', { name: 'Administrator menu' }))
    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }))
    expect(onSignOut).toHaveBeenCalled()
  })
})

describe('widgets', () => {
  it('a gauge with no reading says unavailable instead of inventing a number', () => {
    render(<Gauge label="CPU" percent={null} />)
    expect(screen.getByRole('img', { name: 'CPU unavailable' })).toBeTruthy()
    expect(screen.getByText('unavailable on this platform')).toBeTruthy()
  })

  it('a gauge reads its percentage out', () => {
    render(<Gauge label="Memory" percent={42.4} detail="3 GB of 8 GB" />)
    expect(screen.getByRole('img', { name: 'Memory 42 percent' })).toBeTruthy()
  })

  it('a donut names every slice in its legend, so colour is never the only key', () => {
    render(
      <Donut
        slices={[
          { name: 'critical', value: 3, color: 'red' },
          { name: 'low', value: 1, color: 'blue' },
        ]}
        center={4}
        centerLabel="open"
      />,
    )
    expect(screen.getByText('critical')).toBeTruthy()
    expect(screen.getByText('low')).toBeTruthy()
  })

  it('a bar cell writes its value out', () => {
    render(<BarCell value={7} max={10} />)
    expect(screen.getByText('7')).toBeTruthy()
  })
})

describe('policy table', () => {
  it('renders the decisions the backend computed, with the current mode marked', async () => {
    const table: PolicyTableData = {
      modes: ['autonomous', 'semi_auto', 'manual'],
      rules: [
        { id: 1, action: 'terminate', irreversible: false, decision: { autonomous: 'immediate', semi_auto: 'immediate', manual: 'approval' }, hits: 10 },
        { id: 4, action: 'delete', irreversible: true, decision: { autonomous: 'immediate', semi_auto: 'approval', manual: 'approval' }, hits: 80 },
      ],
    }
    vi.spyOn(api, 'policyTable').mockResolvedValue(table)
    render(<PolicyTable config={config} mode="semi_auto" tick={0} onNavigate={() => {}} />)
    await waitFor(() => expect(screen.getByText('delete')).toBeTruthy())
    const row = screen.getByText('delete').closest('tr')!
    expect(within(row).getAllByText('needs approval')).toHaveLength(2) // semi-automatic and manual
    expect(within(row).getByText(/no — the file is gone/)).toBeTruthy()
    expect(screen.getByText('current')).toBeTruthy()
    expect(screen.getByText('lsass.exe')).toBeTruthy()
  })
})

describe('log viewer', () => {
  it('never shows command argument values, only their names', async () => {
    const row: CommandRow = {
      id: 9, endpoint_id: 1, hostname: 'PC-01', action_id: 33, kind: 'restore', target: 'C:/docs/a.txt',
      arg_names: ['content_base64'], status: 'acked', success: true, result: 'ab'.repeat(32),
      signature_prefix: 'c2lnbmF0dXJlLWJ5', issued_at: new Date().toISOString(),
      delivered_at: new Date().toISOString(), acked_at: new Date().toISOString(), ack_seconds: 0.3,
    }
    vi.spyOn(api, 'commandLog').mockResolvedValue([row])
    render(<LogViewer view="commands" tick={0} />)
    await waitFor(() => expect(screen.getByText('C:/docs/a.txt')).toBeTruthy())
    expect(screen.getByText('300 ms')).toBeTruthy()
    fireEvent.click(screen.getByText('C:/docs/a.txt'))
    expect(screen.getByText('content_base64 (values withheld)')).toBeTruthy()
    expect(screen.getByText(/Argument values are never shown/)).toBeTruthy()
  })

  it('renders an attacker-chosen event payload as text, never as markup', async () => {
    const hostile: EventRow = {
      id: 5, ts: new Date().toISOString(), endpoint_id: 1, hostname: 'PC-01', type: 'file',
      payload: { path: '<img src=x onerror=alert(1)>.txt', kind: 'modified' },
    }
    vi.spyOn(api, 'events').mockResolvedValue([hostile])
    const { container } = render(<LogViewer view="events" tick={0} />)
    await waitFor(() => expect(screen.getByText(/onerror=alert/)).toBeTruthy())
    fireEvent.click(screen.getByText(/onerror=alert/))
    expect(container.querySelector('img')).toBeNull()
    expect(document.querySelector('.fx-pre')?.textContent).toContain('<img src=x onerror=alert(1)>.txt')
  })

  it('filters detections by verdict', async () => {
    vi.spyOn(api, 'detections').mockResolvedValue([
      { id: 1, ts: new Date().toISOString(), endpoint_id: 1, hostname: 'PC-01', model_kind: 'behaviour', verdict: 'ransomware', score: 0.99, technique: 'T1486', event_id: null },
      { id: 2, ts: new Date().toISOString(), endpoint_id: 1, hostname: 'PC-01', model_kind: 'behaviour', verdict: 'benign', score: 0.01, technique: null, event_id: null },
    ])
    render(<LogViewer view="detections" tick={0} />)
    await waitFor(() => expect(screen.getByText('2 shown')).toBeTruthy())
    fireEvent.change(screen.getByLabelText('verdict'), { target: { value: 'benign' } })
    expect(screen.getByText('1 shown')).toBeTruthy()
  })
})

function run(over: Partial<RecoveryJobRow> = {}): RecoveryJobRow {
  return {
    id: 3, incident_id: 4, status: 'running', total_files: 2, restored_files: 1, created_at: new Date().toISOString(),
    states: { restored: 1, waiting: 1 }, verified: 1, next_try_at: null, ...over,
  }
}

function file(over: Partial<RecoveryFileRow>): RecoveryFileRow {
  return {
    path: 'C:/docs/a.txt', clean_version: null, clean_sha256: null, restored_sha256: null, status: 'waiting',
    detail: null, attempts: 1, next_try_at: null, verified: false, ...over,
  }
}

describe('recovery', () => {
  it('says why a file is not back yet, and tries again when asked', async () => {
    const jobs = vi.spyOn(api, 'recoveryJobs').mockResolvedValue([run()])
    vi.spyOn(api, 'recoveryFiles').mockResolvedValue([file({ detail: 'on the PC: the file is in use' })])
    const retry = vi
      .spyOn(api, 'retryRecovery')
      .mockResolvedValue({ incident_id: 4, files: 2, restoring: 1, waiting: 0, no_clean_version: 0, failed: 0 })
    render(<RecoveryJobs tick={0} />)
    fireEvent.click(await screen.findByText('1/2 hash-verified'))
    expect(await screen.findByText('on the PC: the file is in use')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Try again (1)' }))
    expect(await screen.findByText('Job 3: 1 being restored.')).toBeTruthy()
    expect(retry).toHaveBeenCalledWith(3)
    await waitFor(() => expect(jobs).toHaveBeenCalledTimes(2))
  })

  it('shows the reason when the server refuses to try again', async () => {
    vi.spyOn(api, 'recoveryJobs').mockResolvedValue([run({ states: { failed: 2 } })])
    vi.spyOn(api, 'retryRecovery').mockRejectedValue(new Error('planned by an older version'))
    render(<RecoveryJobs tick={0} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Try again (2)' }))
    expect(await screen.findByText('Job 3: planned by an older version')).toBeTruthy()
  })

  it('offers nothing to try again once every file is settled', async () => {
    vi.spyOn(api, 'recoveryJobs').mockResolvedValue([run({ status: 'done', states: { restored: 1, changed_since: 1 } })])
    render(<RecoveryJobs tick={0} />)
    await screen.findByText('1/2 hash-verified')
    expect(screen.queryByRole('button', { name: /Try again/ })).toBeNull()
  })

  it('warns when the vault is down, full or nearly full', () => {
    const GB = 1024 ** 3
    const free = (n: number) => vaultProblem({ available: true, reason: null, disk_free_bytes: n * GB, min_free_bytes: GB })
    expect(vaultProblem({ available: false, reason: 'no answer' })?.text).toContain('nothing is backed up')
    expect(free(0.5)?.level).toBe('bad')
    expect(free(2)?.level).toBe('warn')
    expect(free(50)).toBeNull()
    expect(vaultProblem(null)).toBeNull()
  })

  it('shows each file as verified only when the restored hash matched the clean one', async () => {
    vi.spyOn(api, 'recoveryJobs').mockResolvedValue([run({ status: 'completed_with_errors', states: { restored: 1, no_clean_version: 1 } })])
    vi.spyOn(api, 'recoveryFiles').mockResolvedValue([
      file({ clean_version: 1, clean_sha256: 'ab'.repeat(32), restored_sha256: 'ab'.repeat(32), status: 'restored', verified: true }),
      file({ path: 'C:/docs/b.txt', status: 'no_clean_version' }),
    ])
    render(<RecoveryJobs tick={0} />)
    await waitFor(() => expect(screen.getByText('1/2 hash-verified')).toBeTruthy())
    fireEvent.click(screen.getByText('1/2 hash-verified'))
    expect(await screen.findByText('no clean version')).toBeTruthy()
    expect(screen.getAllByText('match')).toHaveLength(1)
  })
})

describe('status dashboard', () => {
  it('flags unenforced mTLS on the topology and reports resources honestly', async () => {
    vi.spyOn(api, 'systemStatus').mockResolvedValue({
      hostname: 'SERVER', platform: 'Windows-11', python: '3.11.9', cpu_count: 8,
      started_at: new Date().toISOString(), uptime_seconds: 3725, cpu_percent: null,
      memory: { total_bytes: 8 * 1024 ** 3, used_bytes: 4 * 1024 ** 3, percent: 50 }, disk: null,
      row_counts: { events: 12, actions: 3 },
    })
    vi.spyOn(api, 'timeline').mockResolvedValue({ since: '', until: '', bucket_seconds: 60, points: [] })
    vi.spyOn(api, 'threatStats').mockResolvedValue({ totals: { detections: 0, threats: 0, benign: 0 }, threats: [], endpoints: [] })
    vi.spyOn(api, 'commandLog').mockResolvedValue([])
    const devConfig = { ...config, system: { ...config.system, mtls_enforced: false } }
    render(
      <DashboardStatus config={devConfig} metrics={null} endpoints={[]} incidents={[]} mode="autonomous" pending={[]} tick={0} onNavigate={() => {}} />,
    )
    expect(screen.getByText('● mTLS NOT enforced')).toBeTruthy()
    await waitFor(() => expect(screen.getByText('1h 2m')).toBeTruthy()) // uptime
    expect(screen.getByRole('img', { name: 'CPU unavailable' })).toBeTruthy()
    expect(screen.getByRole('img', { name: 'Memory 50 percent' })).toBeTruthy()
  })
})
