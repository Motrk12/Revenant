/** What tests of the console's pages share: a console around them, and things to put in it. */
import { render } from '@testing-library/react'
import type { ReactElement } from 'react'
import { vi } from 'vitest'
import type { AppConfig, Endpoint, Incident, SessionInfo, Warning } from '../api'
import { ConsoleContext, type ConsoleData } from '../console'

export const session = (over: Partial<SessionInfo> = {}): SessionInfo => ({
  role: 'admin', username: null, endpoint_id: null, hostname: null, auth_required: true, from_host: true, ...over,
})

export const pc = (over: Partial<Endpoint> = {}): Endpoint => ({
  id: 1, hostname: 'PC-01', client_cn: 'agent-1', os_version: 'Microsoft Windows NT 10.0.26200.0', status: 'healthy',
  agent_version: '0.3.2.0', last_seen: new Date().toISOString(), disconnected_at: null, own_vault_key: true, backup: null, ...over,
})

export const incident = (over: Partial<Incident> = {}): Incident => ({
  id: 4, endpoint_id: 1, severity: 'critical', state: 'responding', title: 'ransomware on PC-01',
  opened_at: new Date().toISOString(), resolved_at: null, actions_awaiting_approval: 0,
  verdict: 'ransomware', technique: 'T1486', score: 0.99, source_ip: null, program: null, steps: {},
  files_total: 0, files_restored: 0, stopped_seconds: null, false_alarm: false, ...over,
})

export const warning = (over: Partial<Warning> = {}): Warning => ({
  id: 9, endpoint_id: 1, created_at: new Date().toISOString(), verdict: 'dos', score: 1, technique: 'T1498', detection_id: 90, ...over,
})

export const config = (system: Partial<AppConfig['system']> = {}): AppConfig => ({
  system: {
    version: '0.1.0', models_loaded: ['static', 'behaviour', 'network'], signing_key_loaded: true, vault_configured: true,
    mtls_enforced: true, operator_auth_enabled: true, database_ok: true, ...system,
  },
  policy: {
    mode: 'semi_auto', alert_threshold: 0.5, respond_threshold: 0.85, rate_limit_max_commands: 25, rate_limit_window_seconds: 60,
    critical_processes: ['lsass.exe', 'csrss.exe'], script_hosts: ['python.exe'], irreversible_actions: ['delete'], editable: false,
  },
})

/** Shows a page as the console would, and returns what it was given (with `refresh` to look at). */
export function show(page: ReactElement, over: Partial<ConsoleData> = {}) {
  const data: ConsoleData = {
    session: session(), endpoints: [], incidents: [], warnings: [], mode: 'semi_auto', config: config(), metrics: null, vault: null,
    offline: false, outdated: false, tick: 0, slowTick: 0, autoRefresh: true, setAutoRefresh: vi.fn(), refresh: vi.fn(async () => {}), signOut: vi.fn(), ...over,
  }
  const around = (inside: ReactElement, more: Partial<ConsoleData> = {}) => <ConsoleContext value={{ ...data, ...more }}>{inside}</ConsoleContext>
  const view = render(around(page))
  return { ...view, data, again: (more: Partial<ConsoleData>) => view.rerender(around(page, more)) }
}
