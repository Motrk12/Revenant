import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { Status } from './Status'
import type { AppConfig, Endpoint } from '../../api'

const base: AppConfig = {
  system: {
    version: '0.1.0',
    models_loaded: ['static', 'network', 'behaviour'],
    signing_key_loaded: true,
    vault_configured: true,
    mtls_enforced: true,
    operator_auth_enabled: true,
    database_ok: true,
  },
  policy: {
    mode: 'autonomous',
    alert_threshold: 0.5,
    respond_threshold: 0.85,
    rate_limit_max_commands: 25,
    rate_limit_window_seconds: 60,
    critical_processes: ['lsass.exe'],
    irreversible_actions: ['delete'],
    editable: false,
  },
}

const endpoint: Endpoint = {
  id: 1,
  hostname: 'REVENANT-PC',
  client_cn: null,
  os_version: 'Windows 11 Pro',
  status: 'infected',
  agent_version: '0.1.0',
  last_seen: new Date().toISOString(),
  disconnected_at: null,
  own_vault_key: true,
  backup: null,
}

describe('Status page', () => {
  it('warns loudly when mutual TLS is not being enforced', () => {
    const config = { ...base, system: { ...base.system, mtls_enforced: false } }
    render(<Status config={config} metrics={null} endpoints={[]} />)
    expect(screen.getByText(/NOT enforced \(dev header\)/)).toBeTruthy()
    expect(screen.getByText(/anyone who can reach this port can claim to be any endpoint/)).toBeTruthy()
  })

  it('does not warn when mutual TLS is enforced', () => {
    render(<Status config={base} metrics={null} endpoints={[]} />)
    expect(screen.getByText('enforced')).toBeTruthy()
    expect(screen.queryByText(/anyone who can reach this port/)).toBeNull()
  })

  it('calls out a missing signing key as fatal to response', () => {
    const config = { ...base, system: { ...base.system, signing_key_loaded: false } }
    render(<Status config={config} metrics={null} endpoints={[]} />)
    expect(screen.getByText(/missing — no command can be issued/)).toBeTruthy()
  })

  it('says recovery is disabled when no vault is configured', () => {
    const config = { ...base, system: { ...base.system, vault_configured: false } }
    render(<Status config={config} metrics={null} endpoints={[]} />)
    expect(screen.getByText(/not configured — recovery disabled/)).toBeTruthy()
  })

  it('reports a broken audit chain as altered, not merely failed', () => {
    const metrics = {
      integrity: { audit_chain_verified: false, audit_entries: 11, chained_entries: 11 },
    } as never
    render(<Status config={base} metrics={metrics} endpoints={[]} />)
    expect(screen.getByText(/BROKEN — the log has been altered/)).toBeTruthy()
  })

  it('lists endpoints with a status word, not just a colour', () => {
    render(<Status config={base} metrics={null} endpoints={[endpoint]} />)
    expect(screen.getByText('REVENANT-PC')).toBeTruthy()
    expect(screen.getByText('infected')).toBeTruthy()
  })

  it('explains that no endpoint has registered yet', () => {
    render(<Status config={base} metrics={null} endpoints={[]} />)
    expect(screen.getByText(/No endpoint has contacted this backend yet/)).toBeTruthy()
  })
})
