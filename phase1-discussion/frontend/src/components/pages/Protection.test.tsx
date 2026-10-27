import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { Protection } from './Protection'
import type { AppConfig, Incident } from '../../api'

const config: AppConfig = {
  system: {
    version: '0.1.0',
    models_loaded: ['static', 'network', 'behaviour'],
    signing_key_loaded: true,
    vault_configured: true,
    mtls_enforced: false,
    operator_auth_enabled: false,
    database_ok: true,
  },
  policy: {
    mode: 'autonomous',
    alert_threshold: 0.5,
    respond_threshold: 0.85,
    rate_limit_max_commands: 25,
    rate_limit_window_seconds: 60,
    critical_processes: ['lsass.exe', 'csrss.exe'],
    irreversible_actions: ['delete'],
    editable: false,
  },
}

const held: Incident = {
  id: 2,
  endpoint_id: 1,
  severity: 'high',
  state: 'responding',
  title: 'Port scan from 192.168.1.57',
  opened_at: new Date().toISOString(),
  resolved_at: null,
  actions_awaiting_approval: 1,
}

function setup(overrides: Partial<Parameters<typeof Protection>[0]> = {}) {
  const onSetMode = vi.fn().mockResolvedValue(undefined)
  render(
    <Protection
      config={config}
      mode="autonomous"
      onSetMode={onSetMode}
      pending={[]}
      onApprove={vi.fn()}
      onReject={vi.fn()}
      {...overrides}
    />,
  )
  return { onSetMode }
}

describe('Protection page', () => {
  it('does not change the mode on click — it stages it', () => {
    const { onSetMode } = setup()
    fireEvent.click(screen.getByRole('button', { name: /Semi-automatic/ }))
    expect(onSetMode).not.toHaveBeenCalled()
    expect(screen.getByText(/staged — not applied yet/)).toBeTruthy()
    expect(screen.getByText(/1 unsaved change/)).toBeTruthy()
  })

  it('applies the staged mode only when Apply is pressed', async () => {
    const { onSetMode } = setup()
    fireEvent.click(screen.getByRole('button', { name: /Semi-automatic/ }))
    fireEvent.click(screen.getByRole('button', { name: 'Apply' }))
    expect(onSetMode).toHaveBeenCalledWith('semi_auto')
  })

  it('discards a staged change on Revert', () => {
    const { onSetMode } = setup()
    fireEvent.click(screen.getByRole('button', { name: /Manual/ }))
    fireEvent.click(screen.getByRole('button', { name: 'Revert' }))
    expect(onSetMode).not.toHaveBeenCalled()
    expect(screen.queryByText(/unsaved change/)).toBeNull()
  })

  it('shows no apply bar until something is staged', () => {
    setup()
    expect(screen.queryByText(/unsaved change/)).toBeNull()
  })

  it('describes semi-automatic as stopping and restoring but holding deletion', () => {
    setup({ mode: 'semi_auto' })
    expect(
      screen.getByText(/Stops the attack and restores your files immediately/),
    ).toBeTruthy()
    expect(screen.getByText(/Only permanent deletion waits for you/)).toBeTruthy()
  })

  it('shows the thresholds the control unit actually uses', () => {
    setup()
    expect(screen.getByText('0.85')).toBeTruthy()
    expect(screen.getByText(/25 per 60s, per endpoint/)).toBeTruthy()
  })

  it('lists the protected processes as never auto-terminated', () => {
    setup()
    expect(screen.getByText('lsass.exe')).toBeTruthy()
    expect(screen.getAllByText(/never auto-terminated/).length).toBe(2)
  })

  it('says plainly that the policy is not editable from the browser', () => {
    setup()
    expect(screen.getByText(/deliberately not wired up yet/)).toBeTruthy()
  })

  it('surfaces held actions for approval even when the incident reads as responding', () => {
    const onApprove = vi.fn()
    setup({ pending: [held], onApprove })
    expect(screen.getByText(/#2 Port scan from 192.168.1.57/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }))
    expect(onApprove).toHaveBeenCalledWith(2)
  })
})
