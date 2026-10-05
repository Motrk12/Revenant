import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import type { Incident, Mode } from '../api'
import { Controls } from './Controls'

const pending: Incident[] = [
  {
    id: 3,
    endpoint_id: 1,
    severity: 'critical',
    state: 'open',
    title: 'ransomware on PC-01',
    opened_at: '2026-01-01T12:00:00Z',
    resolved_at: null,
  },
]

function renderControls(mode: Mode, overrides: Partial<Parameters<typeof Controls>[0]> = {}) {
  const props = {
    mode,
    onSetMode: vi.fn(),
    pendingIncidents: pending,
    onApprove: vi.fn(),
    onReject: vi.fn(),
    ...overrides,
  }
  return { ...render(<Controls {...props} />), props }
}

describe('Controls', () => {
  it('offers all three modes', () => {
    renderControls('autonomous')
    for (const label of ['Autonomous', 'Semi-automatic', 'Manual']) {
      expect(screen.getByRole('button', { name: label })).toBeInTheDocument()
    }
  })

  it('switches response mode', async () => {
    const onSetMode = vi.fn()
    renderControls('autonomous', { onSetMode })
    await userEvent.click(screen.getByRole('button', { name: 'Manual' }))
    expect(onSetMode).toHaveBeenCalledWith('manual')
  })

  it('switches to semi-automatic', async () => {
    const onSetMode = vi.fn()
    renderControls('autonomous', { onSetMode })
    await userEvent.click(screen.getByRole('button', { name: 'Semi-automatic' }))
    expect(onSetMode).toHaveBeenCalledWith('semi_auto')
  })

  it.each([
    ['autonomous', 'Autonomous'],
    ['semi_auto', 'Semi-automatic'],
    ['manual', 'Manual'],
  ] as const)('marks %s as the pressed button', (mode, label) => {
    renderControls(mode)
    expect(screen.getByRole('button', { name: label })).toHaveAttribute('aria-pressed', 'true')
  })

  it('explains what the selected mode does', () => {
    renderControls('semi_auto')
    expect(screen.getByTestId('mode-hint')).toHaveTextContent(/only deletion waits for you/i)
  })

  it('hides approvals in autonomous mode, where nothing ever waits', () => {
    renderControls('autonomous')
    expect(screen.queryByTestId('pending-incident')).toBeNull()
  })

  it.each(['semi_auto', 'manual'] as const)('shows pending approvals in %s mode', (mode) => {
    renderControls(mode)
    expect(screen.getByTestId('pending-incident')).toHaveTextContent('ransomware on PC-01')
  })

  it('approves a pending incident in semi-automatic mode', async () => {
    const onApprove = vi.fn()
    renderControls('semi_auto', { onApprove })
    await userEvent.click(screen.getByRole('button', { name: 'Approve' }))
    expect(onApprove).toHaveBeenCalledWith(3)
  })

  it('approves and rejects a pending incident in manual mode', async () => {
    const onApprove = vi.fn()
    const onReject = vi.fn()
    renderControls('manual', { onApprove, onReject })

    await userEvent.click(screen.getByRole('button', { name: 'Approve' }))
    expect(onApprove).toHaveBeenCalledWith(3)

    await userEvent.click(screen.getByRole('button', { name: 'Reject' }))
    expect(onReject).toHaveBeenCalledWith(3)
  })

  it('says so when nothing is awaiting approval', () => {
    renderControls('semi_auto', { pendingIncidents: [] })
    expect(screen.getByText('Nothing awaiting approval.')).toBeInTheDocument()
    expect(screen.queryByTestId('pending-incident')).toBeNull()
  })
})
