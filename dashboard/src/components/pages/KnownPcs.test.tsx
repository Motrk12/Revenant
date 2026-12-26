import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { auth, type Endpoint, type EnrollCode } from '../../api'
import { Enrollment } from './Enrollment'
import { sameComputerName } from './KnownPcs'

const pc = (over: Partial<Endpoint>): Endpoint => ({
  id: 1,
  hostname: 'DESKTOP-A',
  client_cn: 'agent-1',
  os_version: 'Windows 11',
  status: 'healthy',
  agent_version: '0.3.0.0',
  last_seen: null,
  disconnected_at: null,
  own_vault_key: true,
  backup: null,
  ...over,
})

const off = { status: 'disconnected' as const, disconnected_at: '2026-12-26T03:00:00Z' }

const code = (over: Partial<EnrollCode>): EnrollCode => ({
  id: 'c1',
  code: 'aaaa-bbbb-cccc',
  common_name: 'agent-1',
  label: '',
  endpoint_id: null,
  expires_in_seconds: 1800,
  server_url: 'http://192.168.1.128:8000',
  command: '.\\Revenant.Agent.exe --enroll aaaa-bbbb-cccc',
  ...over,
})

function show(endpoints: Endpoint[], onChanged = vi.fn()) {
  vi.spyOn(auth, 'enrollInfo').mockResolvedValue({ download_available: true, download_url: '/d', enroll_url: 'x' })
  vi.spyOn(auth, 'enrollCodes').mockResolvedValue([])
  render(<Enrollment endpoints={endpoints} fromHost tick={0} onChanged={onChanged} />)
  return onChanged
}

afterEach(() => vi.restoreAllMocks())

describe('the PCs this server knows', () => {
  it('disconnects one only after saying what stops and what stays', async () => {
    const ask = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValue(true)
    const disconnect = vi.spyOn(auth, 'disconnect').mockResolvedValue(pc(off))
    const changed = show([pc({})])
    const button = screen.getByRole('button', { name: 'Disconnect agent-1 (DESKTOP-A)' })

    fireEvent.click(button)
    expect(ask.mock.calls[0][0]).toMatch(/no longer protected or backed up[^]*stored backups stay/)
    expect(disconnect).not.toHaveBeenCalled()

    fireEvent.click(button)
    await waitFor(() => expect(changed).toHaveBeenCalledTimes(1))
    expect(disconnect).toHaveBeenCalledWith(1)
  })

  it('shows why a PC could not be disconnected', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    vi.spyOn(auth, 'disconnect').mockRejectedValue(new Error('no such PC'))
    show([pc({})])
    fireEvent.click(screen.getByRole('button', { name: /^Disconnect/ }))
    expect((await screen.findByRole('alert')).textContent).toBe('no such PC')
  })

  it('makes a code that connects a listed PC again', async () => {
    const again = vi.spyOn(auth, 'createReconnectCode').mockResolvedValue(code({ endpoint_id: 1 }))
    show([pc(off)])
    expect(screen.queryByRole('button', { name: /^Disconnect/ })).toBeNull() // it already is

    fireEvent.click(screen.getByRole('button', { name: 'Connect agent-1 (DESKTOP-A) again' }))
    const box = await screen.findByRole('status')
    expect(box.textContent).toContain('The code to connect agent-1 (DESKTOP-A) again. It works once')
    expect(within(box).getByText('aaaa-bbbb-cccc')).toBeTruthy()
    expect(again).toHaveBeenCalledWith(1, '')
  })

  it('lets the code be made for a new PC or for one in the list', async () => {
    const again = vi.spyOn(auth, 'createReconnectCode').mockResolvedValue(code({ endpoint_id: 2 }))
    const fresh = vi.spyOn(auth, 'createEnrollCode').mockResolvedValue(code({}))
    show([pc({}), pc({ id: 2, client_cn: 'kimoo', ...off })])
    const choice = screen.getByLabelText('This code is for') as HTMLSelectElement
    expect(Array.from(choice.options).map((o) => o.textContent)).toEqual([
      'A new PC', 'agent-1 (DESKTOP-A)', 'kimoo (DESKTOP-A), disconnected',
    ])
    expect(screen.getByText(/connected before is recognized by itself/)).toBeTruthy()

    fireEvent.change(choice, { target: { value: '2' } })
    expect(screen.queryByLabelText('Name (optional)')).toBeNull() // it keeps its own
    expect(screen.getByText(/becomes kimoo \(DESKTOP-A\) and keeps its history and backups/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Create enrollment code' }))
    await waitFor(() => expect(again).toHaveBeenCalledWith(2, ''))

    await waitFor(() => expect(choice.value).toBe('')) // back to a new PC for the next one
    fireEvent.change(await screen.findByLabelText('Name (optional)'), { target: { value: 'pc-3' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create enrollment code' }))
    await waitFor(() => expect(fresh).toHaveBeenCalledWith('pc-3', ''))
  })

  it('points out a computer that is in the list twice', () => {
    show([pc({}), pc({ id: 2, hostname: 'desktop-a', client_cn: 'Tarek' }), pc({ id: 3, hostname: 'OTHER', client_cn: 'x' })])
    expect(screen.getByText(/is in the list twice/).textContent).toMatch(/DESKTOP-A is in the list twice: agent-1, Tarek\./)
  })

  it('leaves disconnected PCs out of that', () => {
    expect(sameComputerName([pc({}), pc({ id: 2, ...off })])).toEqual([])
  })

  it('names the PCs that still use the shared vault key', () => {
    show([pc({ own_vault_key: false }), pc({ id: 2, hostname: 'B', client_cn: 'old', own_vault_key: false, ...off }), pc({ id: 3, hostname: 'C' })])
    expect(screen.getByText(/One PC still stores its backups/).textContent).toMatch(/earlier versions: agent-1\. Update the agent/)
  })
})
