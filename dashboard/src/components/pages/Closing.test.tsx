/** Closing incidents, one or all of the same kind, and how a dismissed verdict is shown. */
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api, type Incident, type IncidentDetail } from '../../api'
import { Verdict } from '../Appliance'
import { Incidents } from './Incidents'

const incident = (id: number, title = 'portscan on PC-01', held = 1): Incident => ({
  id, endpoint_id: 1, severity: 'critical', state: 'open', title,
  opened_at: '2026-12-19T10:00:00Z', resolved_at: null, actions_awaiting_approval: held,
})
const detail = (id: number, result: string) =>
  ({
    ...incident(id), recovery_jobs: [],
    actions: [{ id: 5, kind: 'isolate', target: 'PC-01', result, autonomous: false, ts: '2026-12-19T10:00:00Z' }],
  }) as unknown as IncidentDetail

describe('Closing incidents', () => {
  beforeEach(() => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
  })
  afterEach(() => vi.restoreAllMocks())

  it('closes one, and says that what waits is not carried out', async () => {
    const close = vi.spyOn(api, 'closeIncidents').mockResolvedValue({ closed: [3], left: [] })
    const onChanged = vi.fn()
    render(<Incidents incidents={[incident(3), incident(2)]} selected={detail(3, 'awaiting_approval')} onSelect={vi.fn()} history={false} onChanged={onChanged} />)
    fireEvent.click(screen.getByRole('button', { name: 'Close' }))
    expect((await screen.findByRole('status')).textContent).toBe('Closed: 1.')
    expect(close).toHaveBeenCalledWith([3], { decline_waiting: true, false_alarm: false })
    expect(vi.mocked(window.confirm).mock.calls[0][0]).toContain('is not carried out')
    expect(onChanged).toHaveBeenCalled()
  })

  it('closes all of the same kind as a false alarm, and no other', async () => {
    const close = vi.spyOn(api, 'closeIncidents').mockResolvedValue({
      closed: [3, 1], left: [{ id: 2, reason: 'files still being restored: 3' }],
    })
    const others = [incident(3), incident(2), incident(1), incident(4, 'ransomware on PC-01'), { ...incident(5), state: 'resolved' }, { ...incident(6), endpoint_id: 2 }]
    render(<Incidents incidents={others} selected={detail(3, 'ok')} onSelect={vi.fn()} history={false} />)
    fireEvent.click(screen.getByLabelText('Close the 2 other open incidents "portscan on PC-01" the same way'))
    fireEvent.click(screen.getByRole('button', { name: 'False alarm' }))
    expect((await screen.findByRole('status')).textContent).toBe(
      'Closed: 2. Still open: #2 (files still being restored: 3).')
    expect(close).toHaveBeenCalledWith([3, 2, 1], { decline_waiting: true, false_alarm: true })
    expect(vi.mocked(window.confirm).mock.calls[0][0]).toContain('these 3 incidents as a false alarm')
  })

  it('does nothing when the question is answered with no, and offers nothing for a closed one', async () => {
    vi.mocked(window.confirm).mockReturnValue(false)
    const close = vi.spyOn(api, 'closeIncidents')
    const { rerender } = render(<Incidents incidents={[incident(3)]} selected={detail(3, 'ok')} onSelect={vi.fn()} history={false} />)
    fireEvent.click(screen.getByRole('button', { name: 'False alarm' }))
    await waitFor(() => expect(window.confirm).toHaveBeenCalled())
    expect(close).not.toHaveBeenCalled()
    rerender(<Incidents incidents={[]} selected={{ ...detail(3, 'ok'), state: 'resolved' }} onSelect={vi.fn()} history />)
    expect(screen.queryByRole('button', { name: 'Close' })).toBeNull()
  })
})

describe('Verdict', () => {
  it('says that a dismissed verdict is no attack', () => {
    const { container, rerender } = render(<Verdict of={{ verdict: 'portscan', score: 0.99, dismissed: true }} />)
    expect(container.textContent).toBe('no attack (portscan dismissed)')
    expect(container.querySelector('.ap-led-ok')).toBeTruthy()
    rerender(<Verdict of={{ verdict: 'portscan', score: 0.99, dismissed: false }} />)
    expect(container.querySelector('.ap-led-bad')).toBeTruthy()
  })
})
