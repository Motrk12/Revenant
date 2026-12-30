/** The PCs: disconnecting one, codes for new and known ones, and what to do about each. */
import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api, auth, type Endpoint, type EnrollCode, type VaultInventory } from '../../api'
import { pc as anyPc, session, show } from '../../test/console'
import { Pcs, advice } from './Pcs'

const pc = (over: Partial<Endpoint> = {}) => anyPc({ hostname: 'DESKTOP-A', ...over })
const off = { status: 'disconnected' as const, disconnected_at: '2026-12-26T03:00:00Z' }
const code = (over: Partial<EnrollCode> = {}): EnrollCode => ({
  id: 'c1', code: 'aaaa-bbbb-cccc', common_name: 'agent-1', label: '', endpoint_id: null, expires_in_seconds: 1800,
  server_url: 'http://192.168.1.128:8000', command: '.\\Revenant.Agent.exe --enroll aaaa-bbbb-cccc', ...over,
})
const HELD: VaultInventory = { files: 0, versions: 0, total_bytes: 0, matching: 0, by_pc: [], items: [] }

beforeEach(() => {
  vi.spyOn(auth, 'enrollInfo').mockResolvedValue({ download_available: true, download_url: '/d', enroll_url: 'x' })
  vi.spyOn(auth, 'enrollCodes').mockResolvedValue([])
  vi.spyOn(api, 'vaultInventory').mockResolvedValue(HELD)
})
afterEach(() => vi.restoreAllMocks())

const open = (endpoints: Endpoint[], id: number | null = null) => show(<Pcs id={id} />, { endpoints })

describe('a PC in the list', () => {
  it('is disconnected only after saying what stops and what stays', async () => {
    const ask = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValue(true)
    const disconnect = vi.spyOn(auth, 'disconnect').mockResolvedValue(pc(off))
    const { data } = open([pc()])
    const button = screen.getByRole('button', { name: 'Disconnect agent-1 (DESKTOP-A)' })

    fireEvent.click(button)
    expect(ask.mock.calls[0][0]).toMatch(/no longer protected or backed up[^]*stored backups stay/)
    expect(disconnect).not.toHaveBeenCalled()

    fireEvent.click(button)
    await waitFor(() => expect(data.refresh).toHaveBeenCalledTimes(1))
    expect(disconnect).toHaveBeenCalledWith(1)
  })

  it('stays, with the reason, when the server refuses', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    vi.spyOn(auth, 'disconnect').mockRejectedValue(new Error('no such PC'))
    open([pc()])
    fireEvent.click(screen.getByRole('button', { name: /^Disconnect/ }))
    expect((await screen.findByRole('alert')).textContent).toBe('no such PC')
  })

  it('can be connected again with a code of its own', async () => {
    const again = vi.spyOn(auth, 'createReconnectCode').mockResolvedValue(code({ endpoint_id: 1 }))
    open([pc(off)])
    expect(screen.queryByRole('button', { name: /^Disconnect/ })).toBeNull() // it already is
    fireEvent.click(screen.getByRole('button', { name: 'Connect agent-1 (DESKTOP-A) again' }))
    const box = await screen.findByRole('status')
    expect(box.textContent).toContain('The code to connect agent-1 (DESKTOP-A) again. It works once, within 30 min')
    expect(within(box).getByText('aaaa-bbbb-cccc')).toBeTruthy()
    expect(again).toHaveBeenCalledWith(1, '')
  })

  it('is the one the address names', () => {
    open([pc(), pc({ id: 2, hostname: 'B' })], 2)
    expect(screen.getByRole('heading', { level: 2, name: 'B' })).toBeTruthy()
    expect(screen.getByText('All 2 are fully protected.')).toBeTruthy()
  })

  it('comes with what to do about it', () => {
    expect(advice(pc())).toBe('Nothing to do.')
    expect(advice(pc({ last_seen: '2026-12-19T10:00:00Z' }))).toMatch(/^Switch it on/)
    expect(advice(pc({ agent_version: '0.3.0.0' }))).toMatch(/press Update/)
    expect(advice(pc(off))).toMatch(/not watched/)
  })
})

describe('adding a PC', () => {
  it('lets the code be made for a new PC or for one in the list', async () => {
    const again = vi.spyOn(auth, 'createReconnectCode').mockResolvedValue(code({ endpoint_id: 2 }))
    const fresh = vi.spyOn(auth, 'createEnrollCode').mockResolvedValue(code())
    open([pc(), pc({ id: 2, client_cn: 'kimoo', ...off })])
    const choice = screen.getByLabelText('This code is for') as HTMLSelectElement
    expect(Array.from(choice.options).map((o) => o.textContent)).toEqual(['A new PC', 'agent-1 (DESKTOP-A)', 'kimoo (DESKTOP-A), disconnected'])
    expect(screen.getByText(/connected before is recognized by itself/)).toBeTruthy()

    fireEvent.change(choice, { target: { value: '2' } })
    expect(screen.queryByLabelText('Name (optional)')).toBeNull() // it keeps its own
    expect(screen.getByText(/becomes kimoo \(DESKTOP-A\) and keeps its history and backups/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Create a code' }))
    await waitFor(() => expect(again).toHaveBeenCalledWith(2, ''))

    await waitFor(() => expect(choice.value).toBe('')) // back to a new PC for the next one
    fireEvent.change(await screen.findByLabelText('Name (optional)'), { target: { value: 'pc-3' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create a code' }))
    await waitFor(() => expect(fresh).toHaveBeenCalledWith('pc-3', ''))
  })

  it('shows a new code once, with the steps on the PC', async () => {
    vi.spyOn(auth, 'createEnrollCode').mockResolvedValue(code())
    open([])
    expect(screen.queryByLabelText('This code is for')).toBeNull() // no other PC to choose
    fireEvent.click(screen.getByRole('button', { name: 'Create a code' }))
    const box = await screen.findByRole('status')
    expect(box.textContent).toContain('is shown only now')
    expect(within(box).getByText('RevenantAgent.exe')).toBeTruthy()
    expect(within(box).getByText(code().command)).toBeTruthy() // still there, folded, for a terminal
    expect(await screen.findByRole('link', { name: 'Download the agent' })).toBeTruthy()
  })

  it('works only on the management server', async () => {
    show(<Pcs id={null} />, { endpoints: [pc()], session: session({ from_host: false }) })
    expect((await screen.findByRole('note')).textContent).toMatch(/only on the management server itself/)
    expect(screen.queryByRole('button', { name: /Create a code|Disconnect|again/ })).toBeNull()
  })
})
