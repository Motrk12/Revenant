import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { IncidentDetail } from '../api'
import { IncidentTimeline } from './IncidentTimeline'

const incident: IncidentDetail = {
  id: 7,
  endpoint_id: 1,
  severity: 'critical',
  state: 'responding',
  title: 'ransomware on PC-01',
  opened_at: '2026-01-01T12:00:00Z',
  resolved_at: null,
  actions: [
    { id: 1, kind: 'terminate', target: 'pid:4321', result: 'ok', autonomous: true, ts: 't1' },
    { id: 2, kind: 'quarantine', target: 'evil.exe', result: 'ok', autonomous: true, ts: 't2' },
    { id: 3, kind: 'delete', target: 'C:/a.txt', result: 'pending', autonomous: true, ts: 't3' },
    { id: 4, kind: 'start_recovery', target: '1 file(s)', result: 'recorded', autonomous: true, ts: 't4' },
  ],
  recovery_jobs: [{ id: 1, status: 'running', total_files: 1, restored_files: 0 }],
}

describe('IncidentTimeline', () => {
  it('renders the ordered response steps', () => {
    render(<IncidentTimeline incident={incident} />)
    const steps = screen.getAllByTestId('timeline-step')
    expect(steps).toHaveLength(4)
    expect(steps[0]).toHaveTextContent('Terminated process')
    expect(steps[1]).toHaveTextContent('Quarantined')
    expect(steps[2]).toHaveTextContent('Deleted malicious file')
    expect(steps[3]).toHaveTextContent('Started recovery')
  })

  it('shows the incident title and recovery progress', () => {
    render(<IncidentTimeline incident={incident} />)
    expect(screen.getByText(/ransomware on PC-01/)).toBeInTheDocument()
    expect(screen.getByText(/0\/1 files restored/)).toBeInTheDocument()
  })
})
