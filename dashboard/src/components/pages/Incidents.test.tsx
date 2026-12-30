/** Incidents: saying yes or no to what waits, closing one or many, and the story of one. */
import { fireEvent, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api, type Action, type Incident, type IncidentDetail } from '../../api'
import { incident, pc, show } from '../../test/console'
import { Needs } from '../Needs'
import { IncidentPage } from './IncidentPage'
import { Incidents } from './Incidents'

const scan = (id: number, over: Partial<Incident> = {}): Incident =>
  incident({
    id, verdict: 'portscan', title: 'portscan on PC-01', state: 'open', opened_at: '2026-12-19T10:00:00Z', actions_awaiting_approval: 1,
    source_ip: '10.0.0.9', steps: { isolate: { awaiting_approval: 1 } }, ...over,
  })
const step = (over: Partial<Action>): Action => ({ id: 1, kind: 'delete', target: 'C:\\d\\a.txt', program: null, result: 'ok', autonomous: true, ts: '2026-12-19T10:00:05Z', ...over })
const detail = (of: Incident, actions: Action[] = []): IncidentDetail => ({ ...of, actions, recovery_jobs: [] })
const asked = () => vi.mocked(window.confirm).mock.calls[0][0]

beforeEach(() => {
  vi.spyOn(window, 'confirm').mockReturnValue(true)
  vi.spyOn(api, 'commandLog').mockResolvedValue([])
})
afterEach(() => vi.restoreAllMocks())

function open(shown: IncidentDetail, others: Incident[] = []) {
  vi.spyOn(api, 'incident').mockResolvedValue(shown)
  return show(<IncidentPage id={shown.id} />, { endpoints: [pc()], incidents: [shown, ...others] })
}

describe('deciding', () => {
  it('names what a yes sets off, and what cannot be undone, before anything is sent', async () => {
    vi.mocked(window.confirm).mockReturnValueOnce(false)
    const approve = vi.spyOn(api, 'approve').mockResolvedValue(detail(scan(3)))
    const held = scan(3, { actions_awaiting_approval: 9, steps: { isolate: { awaiting_approval: 1 }, delete: { awaiting_approval: 8 } } })
    const { data } = show(<Needs />, { endpoints: [pc()], incidents: [held] })
    fireEvent.click(screen.getByRole('button', { name: 'Do it' }))
    expect(asked()).toMatch(/Cut the PC off from the network\n {2}Delete 8 files for good[^]*Deleting cannot be undone[^]*on the PC itself/)
    expect(approve).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole('button', { name: 'Do it' }))
    await waitFor(() => expect(data.refresh).toHaveBeenCalled())
    expect(approve).toHaveBeenCalledWith(3)
  })

  it('can say no, on the server and not only on the page', async () => {
    const decline = vi.spyOn(api, 'decline').mockResolvedValue({ declined: 2 })
    show(<Needs />, { endpoints: [pc()], incidents: [scan(3)] })
    fireEvent.click(screen.getByRole('button', { name: "Don't" }))
    expect((await screen.findByRole('status')).textContent).toBe('Declined: 2 steps. Nothing was carried out.')
    expect(decline).toHaveBeenCalledWith(3)
  })

  it('shows why a yes did not go through', async () => {
    vi.spyOn(api, 'approve').mockRejectedValue(new Error('approve -> 409'))
    open(detail(scan(3)))
    fireEvent.click(await screen.findByRole('button', { name: 'Do it' }))
    expect((await screen.findByRole('alert')).textContent).toBe('approve -> 409')
  })
})

describe('closing', () => {
  it('closes one, and says that what waits is not carried out', async () => {
    const close = vi.spyOn(api, 'closeIncidents').mockResolvedValue({ closed: [3], left: [] })
    const { data } = open(detail(scan(3)))
    fireEvent.click(await screen.findByRole('button', { name: 'Solved' }))
    expect((await screen.findByRole('status')).textContent).toBe('Closed: 1.')
    expect(close).toHaveBeenCalledWith([3], { decline_waiting: true, false_alarm: false })
    expect(asked()).toContain('is not carried out')
    expect(data.refresh).toHaveBeenCalled()
  })

  it('closes all of the same kind as a false alarm, and no other', async () => {
    const close = vi.spyOn(api, 'closeIncidents').mockResolvedValue({ closed: [3, 1], left: [{ id: 2, reason: 'files still being restored: 3' }] })
    open(detail(scan(3)), [scan(2), scan(1), incident({ id: 4 }), scan(5, { state: 'resolved' }), scan(6, { endpoint_id: 2 })])
    fireEvent.click(await screen.findByLabelText('Close the 2 other open ones like it, too'))
    fireEvent.click(screen.getByRole('button', { name: 'False alarm' }))
    expect((await screen.findByRole('status')).textContent).toBe('Closed: 2. Still open: 2 (files still being restored: 3).')
    expect(close).toHaveBeenCalledWith([3, 2, 1], { decline_waiting: true, false_alarm: true })
    expect(asked()).toContain('these 3 incidents as a false alarm')
  })

  it('closes a whole group from the list', async () => {
    const close = vi.spyOn(api, 'closeIncidents').mockResolvedValue({ closed: [3, 2], left: [] })
    show(<Incidents />, { endpoints: [pc()], incidents: [scan(3), scan(2), incident({ id: 1 })] })
    fireEvent.click(screen.getByRole('button', { name: 'Close 2 incidents' })) // the largest group comes first
    await waitFor(() => expect(close).toHaveBeenCalledWith([3, 2], { decline_waiting: true, false_alarm: true }))
  })

  it('does nothing when the question is answered with no, and offers nothing for a closed one', async () => {
    vi.mocked(window.confirm).mockReturnValue(false)
    const close = vi.spyOn(api, 'closeIncidents')
    const { unmount } = open(detail(scan(3)))
    fireEvent.click(await screen.findByRole('button', { name: 'False alarm' }))
    expect(window.confirm).toHaveBeenCalled()
    expect(close).not.toHaveBeenCalled()
    unmount()
    open(detail(scan(3, { state: 'resolved', resolved_at: '2026-12-20T10:00:00Z', false_alarm: true, actions_awaiting_approval: 0 })))
    expect((await screen.findByRole('region', { name: 'Closed' })).textContent).toContain('As a false alarm')
    expect(screen.queryByRole('button', { name: 'Solved' })).toBeNull()
  })
})

describe('the list', () => {
  it('starts with the open ones and says how many wait', () => {
    show(<Incidents />, { endpoints: [pc()], incidents: [scan(3), incident({ id: 2, state: 'resolved', files_total: 8, files_restored: 8 })] })
    expect(screen.getByText('One is open, and one of them waits for you.')).toBeTruthy()
    expect(screen.queryByText('A program damaged 8 files')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Closed 1' }))
    expect(screen.getByText('A program damaged 8 files')).toBeTruthy()
  })

  it('measures only attacks that nobody had to be asked about', () => {
    show(<Incidents />, { endpoints: [pc()], incidents: [incident({ id: 7, stopped_seconds: 1.4 }), incident({ id: 6 })] })
    expect(screen.getByRole('region', { name: 'How fast attacks were stopped' }).textContent).toContain('Ransomware1.4 s')
  })
})

describe('the story of one', () => {
  const told = async (actions: Action[]) => {
    open(detail(incident(), actions))
    return (await screen.findAllByTestId('step')).map((s) => s.textContent)
  }

  it('tells the steps in their order', async () => {
    const steps = await told([
      step({ id: 1, kind: 'terminate', target: 'pid:4321', program: 'evil.exe' }),
      step({ id: 2, kind: 'quarantine', target: 'C:\\x\\evil.exe' }),
      step({ id: 3, result: 'pending' }),
      step({ id: 4, kind: 'start_recovery', target: '1 file(s)', result: 'recorded' }),
    ])
    expect(steps).toHaveLength(4)
    expect(steps[0]).toContain('Stopped evil.exe (process 4321)Done. Revenant decided this by itself.')
    expect(steps[1]).toContain('Moved evil.exe to quarantine')
    expect(steps[2]).toContain('Delete a.txt for goodOn its way.')
    expect(steps[3]).toContain('Set out to restore 1 file')
  })

  it('does not claim that a kept file was deleted or approved', async () => {
    const [restored] = await told([step({ result: 'not_needed_restored', autonomous: false })])
    expect(restored).toContain('Not needed, the file is back')
    expect(restored).not.toMatch(/Deleted|approved/)
  })

  it('says when a file was kept because it is the only copy', async () => {
    const [kept] = await told([step({ result: 'kept_only_copy', autonomous: false })])
    expect(kept).toContain('Kept, it is the only copy')
    expect(kept).not.toMatch(/Deleted|approved/)
  })

  it('says when there is no such incident', async () => {
    vi.spyOn(api, 'incident').mockRejectedValue(new Error('/api/v1/incidents/99 -> 404'))
    show(<IncidentPage id={99} />)
    expect(await screen.findByText('There is no incident with this number.')).toBeTruthy()
  })
})
