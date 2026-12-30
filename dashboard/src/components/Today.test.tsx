import { fireEvent, screen, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../api'
import { midnight } from '../format'
import { incident, pc, show, warning } from '../test/console'
import { Today, moments, pinsOf } from './Today'
import { perDay } from './Trend'

const since = new Date(2026, 11, 30)
const at = (hour: number, minute = 0) => new Date(2026, 11, 30, hour, minute).toISOString()

describe('marks on a day', () => {
  const pins = (...hours: number[]) => pinsOf(moments(hours.map((hour, id) => incident({ id, opened_at: at(hour) })), []), since)

  it('stand where it happened, and close ones share a mark', () => {
    expect(pins(6, 7, 14).map((p) => [Math.round(p.at), p.moments.length])).toEqual([[25, 2], [58, 1]])
  })

  it('do not leave the drawing late in the day, nor cover the one before', () => {
    expect(pins(10, 23).map((p) => [p.left, p.moments.length])).toEqual([[false, 1], [true, 1]])
    expect(pins(17, 23)).toHaveLength(1) // the label of 23:00 goes to the left, where that of 17:00 is
  })

  it('leave out other days', () => {
    expect(pinsOf(moments([incident({ opened_at: new Date(2026, 11, 29, 23).toISOString() })], []), since)).toEqual([])
  })
})

describe('today', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'], now: new Date(2026, 11, 30, 18) })
    vi.spyOn(api, 'day').mockResolvedValue({
      since: '', bucket_seconds: 900,
      pcs: [{ endpoint_id: 1, files: [3, ...Array<number>(95).fill(0)], connections: Array<number>(96).fill(0), programs: 0, last: { file: null, process: null, network: null } }],
    })
  })
  afterEach(() => {
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it('shows each PC, and says so when one is silent', async () => {
    show(<Today />, { endpoints: [pc({ last_seen: at(18) }), pc({ id: 2, hostname: 'B', last_seen: new Date(2026, 11, 19, 14, 15).toISOString() })] })
    expect(await screen.findByRole('group', { name: 'PC-01: 3 file changes today' })).toBeTruthy()
    expect(screen.getByText('Nothing since 19 Dec, 14:15')).toBeTruthy()
  })

  it('tells what a mark stands for, warnings included', async () => {
    show(<Today />, {
      endpoints: [pc({ last_seen: at(18) })],
      incidents: [incident({ opened_at: at(6), files_total: 38, files_restored: 38 })],
      warnings: [warning({ id: 2, created_at: at(15, 5) }), warning({ id: 1, created_at: at(15) })],
    })
    // The latest is told without pressing anything.
    expect(screen.getByText('Flood (DoS, DDoS), 2 times on PC-01 between 15:00 and 15:05.')).toBeTruthy()
    expect(screen.getByText(/Only warnings, so nothing was done/)).toBeTruthy()
    fireEvent.click(within(await screen.findByRole('group', { name: /PC-01/ })).getByRole('button', { name: '06:00 Ransomware' }))
    expect(screen.getByText(/A program damaged 38 files. 38 of 38 files restored/)).toBeTruthy()
    expect(screen.getByRole('link', { name: 'See the incident' }).getAttribute('href')).toBe('#/incident/4')
  })

  it('marks only what a page asks for', () => {
    show(<Today series="connections" only={new Set(['dos'])} />, { endpoints: [pc({ last_seen: at(18) })], incidents: [incident({ opened_at: at(6) })], warnings: [warning({ created_at: at(15) })] })
    expect(screen.queryByRole('button', { name: /Ransomware/ })).toBeNull()
    expect(screen.getByRole('button', { name: '15:00 Flood (DoS, DDoS)' })).toBeTruthy()
  })
})

describe('attacks per day', () => {
  it('are counted on the reader’s own days, also when the clocks change', () => {
    const start = new Date(2026, 9, 24) // Europe and Egypt both change their clocks around here
    const on = (day: number, hour: number) => incident({ opened_at: new Date(2026, 9, day, hour).toISOString() })
    expect(perDay([on(24, 0), on(25, 23), on(26, 1), on(30, 12), on(23, 23), on(31, 0)], start, 7)).toEqual([1, 1, 1, 0, 0, 0, 1])
    expect(midnight(start, -7).getDate()).toBe(31)
  })
})
