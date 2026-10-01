import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import type { Incident } from '../api'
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

describe('Controls', () => {
  it('switches response mode', async () => {
    const onSetMode = vi.fn()
    render(
      <Controls
        mode="autonomous"
        onSetMode={onSetMode}
        pendingIncidents={[]}
        onApprove={vi.fn()}
        onReject={vi.fn()}
      />,
    )
    await userEvent.click(screen.getByRole('button', { name: 'Manual' }))
    expect(onSetMode).toHaveBeenCalledWith('manual')
  })

  it('shows pending approvals only in manual mode and approves one', async () => {
    const onApprove = vi.fn()
    const { rerender } = render(
      <Controls
        mode="autonomous"
        onSetMode={vi.fn()}
        pendingIncidents={pending}
        onApprove={onApprove}
        onReject={vi.fn()}
      />,
    )
    // In autonomous mode the approvals list is hidden.
    expect(screen.queryByTestId('pending-incident')).toBeNull()

    rerender(
      <Controls
        mode="manual"
        onSetMode={vi.fn()}
        pendingIncidents={pending}
        onApprove={onApprove}
        onReject={vi.fn()}
      />,
    )
    expect(screen.getByTestId('pending-incident')).toHaveTextContent('ransomware on PC-01')
    await userEvent.click(screen.getByRole('button', { name: 'Approve' }))
    expect(onApprove).toHaveBeenCalledWith(3)
  })
})
