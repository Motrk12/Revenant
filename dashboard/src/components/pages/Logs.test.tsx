import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { Logs } from './Logs'
import { Firewall } from './Firewall'
import type { ActionLogEntry, Alert } from '../../api'

function action(over: Partial<ActionLogEntry>): ActionLogEntry {
  return {
    id: 1,
    incident_id: 1,
    kind: 'terminate',
    target: 'pid:4821',
    result: 'ok',
    autonomous: true,
    ts: new Date().toISOString(),
    detection_id: 1,
    prev_hash: 'a'.repeat(64),
    entry_hash: 'b'.repeat(64),
    ...over,
  }
}

const alerts: Alert[] = [
  {
    id: 1,
    severity: 'critical',
    acknowledged: false,
    created_at: new Date().toISOString(),
    detection_id: 1,
    verdict: 'ransomware',
    score: 0.97,
    technique: 'T1486',
    endpoint_id: 1,
  },
]

describe('Logs page', () => {
  it('shows the chain fields so the log is visibly chained', () => {
    render(
      <Logs
        alerts={[]}
        actions={[action({ id: 2, prev_hash: 'c'.repeat(64) }), action({ id: 1, prev_hash: null })]}
        metrics={null}
        autoRefresh
        onToggleAutoRefresh={vi.fn()}
      />,
    )
    expect(screen.getByText('cccccccc')).toBeTruthy()
    expect(screen.getByText('genesis')).toBeTruthy() // the first entry has no predecessor
  })

  it('states that the chain is tamper-evident rather than tamper-proof', () => {
    render(
      <Logs
        alerts={[]}
        actions={[action({})]}
        metrics={null}
        autoRefresh
        onToggleAutoRefresh={vi.fn()}
      />,
    )
    expect(screen.getByText(/anyone who can write to the database could recompute/)).toBeTruthy()
  })

  it('distinguishes a held action from an autonomous one', () => {
    render(
      <Logs
        alerts={[]}
        actions={[action({ id: 3, kind: 'delete', result: 'awaiting_approval', autonomous: false })]}
        metrics={null}
        autoRefresh
        onToggleAutoRefresh={vi.fn()}
      />,
    )
    expect(screen.getByText('awaiting_approval')).toBeTruthy()
    expect(screen.getByText('approved')).toBeTruthy()
  })

  it('filters the audit trail', () => {
    render(
      <Logs
        alerts={[]}
        actions={[action({ id: 1, kind: 'terminate' }), action({ id: 2, kind: 'block_ip', target: '10.0.0.9' })]}
        metrics={null}
        autoRefresh
        onToggleAutoRefresh={vi.fn()}
      />,
    )
    fireEvent.change(screen.getByLabelText('Filter log'), { target: { value: 'block' } })
    expect(screen.getByText('block_ip')).toBeTruthy()
    expect(screen.queryByText('terminate')).toBeNull()
  })

  it('can be switched to the detections view, which shows the threat score', () => {
    render(
      <Logs
        alerts={alerts}
        actions={[]}
        metrics={null}
        autoRefresh
        onToggleAutoRefresh={vi.fn()}
      />,
    )
    fireEvent.click(screen.getByRole('button', { name: 'Detections' }))
    expect(screen.getByText('97.0%')).toBeTruthy()
    expect(screen.getByText('T1486')).toBeTruthy()
  })

  it('restores an alert from the vault after the operator confirms', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ incident_id: 7, files: 3, restoring: 2, no_clean_version: 1, failed: 0 }),
    })
    vi.stubGlobal('fetch', fetchMock)
    render(
      <Logs alerts={alerts} actions={[]} metrics={null} autoRefresh onToggleAutoRefresh={vi.fn()} />,
    )
    fireEvent.click(screen.getByRole('button', { name: 'Detections' }))
    fireEvent.click(screen.getByRole('button', { name: 'Restore files' }))
    await waitFor(() => expect(screen.getByText(/restoring 2 of 3, 1 had no earlier version/)).toBeTruthy())
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/detections/1/restore', expect.objectContaining({ method: 'POST' }))
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it('lets auto-refresh be turned off', () => {
    const onToggle = vi.fn()
    render(
      <Logs alerts={[]} actions={[]} metrics={null} autoRefresh onToggleAutoRefresh={onToggle} />,
    )
    fireEvent.click(screen.getByLabelText(/auto-refresh/))
    expect(onToggle).toHaveBeenCalledWith(false)
  })
})

describe('Firewall page', () => {
  it('lists each blocked source once, counting repeats as hits', () => {
    render(
      <Firewall
        actions={[
          action({ id: 3, kind: 'block_ip', target: '192.168.1.57' }),
          action({ id: 2, kind: 'block_ip', target: '192.168.1.57' }),
          action({ id: 1, kind: 'terminate' }),
        ]}
      />,
    )
    expect(screen.getAllByText('192.168.1.57').length).toBe(1)
    expect(screen.getByText('DROP')).toBeTruthy()
    expect(screen.getByText('2')).toBeTruthy() // hit count
  })

  it('says unblocking must issue a signed command rather than delete a row', () => {
    render(<Firewall actions={[action({ kind: 'block_ip', target: '10.0.0.9' })]} />)
    expect(screen.getByText(/must issue a signed command rather than delete a row/)).toBeTruthy()
  })

  it('explains the empty state instead of showing a blank table', () => {
    render(<Firewall actions={[]} />)
    expect(screen.getByText(/No source has been blocked/)).toBeTruthy()
    expect(screen.getByText(/No endpoint has been isolated/)).toBeTruthy()
  })
})
