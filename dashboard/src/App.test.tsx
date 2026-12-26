import { act, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from './App'
import { api, type AppConfig, type Endpoint, type SessionInfo, type VaultStatus } from './api'

const session: SessionInfo = {
  role: 'admin', username: null, endpoint_id: null, hostname: null, auth_required: true, from_host: true,
}

const UP: VaultStatus = { available: true, reason: null, disk_free_bytes: 50 * 1024 ** 3, min_free_bytes: 1024 ** 3 }

class SilentSocket {
  onmessage = null
  onclose = null
  close() {}
}

let visible: DocumentVisibilityState = 'visible'

beforeEach(() => {
  vi.useFakeTimers()
  vi.stubGlobal('WebSocket', SilentSocket)
  visible = 'visible'
  vi.spyOn(document, 'visibilityState', 'get').mockImplementation(() => visible)
  location.hash = '#/recovery-jobs'
  vi.spyOn(api, 'endpoints').mockResolvedValue([])
  vi.spyOn(api, 'alerts').mockResolvedValue([])
  vi.spyOn(api, 'incidents').mockResolvedValue([])
  vi.spyOn(api, 'mode').mockResolvedValue({ mode: 'autonomous' })
  vi.spyOn(api, 'actions').mockResolvedValue([])
  vi.spyOn(api, 'config').mockResolvedValue({ system: { version: '0' } } as AppConfig)
  vi.spyOn(api, 'operational').mockRejectedValue(new Error('not needed here'))
  vi.spyOn(api, 'recoveryJobs').mockResolvedValue([])
  vi.spyOn(api, 'vaultStatus').mockResolvedValue(UP)
})

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  location.hash = ''
})

const seconds = (n: number) => act(() => vi.advanceTimersByTimeAsync(n * 1000))

describe('the PC named in the sidebar', () => {
  const pc: Endpoint = {
    id: 1, hostname: 'OLD-PC', client_cn: 'old', os_version: '', status: 'disconnected', agent_version: '0.1.0.0',
    last_seen: null, disconnected_at: '2026-12-26T03:00:00Z', own_vault_key: false, backup: null,
  }

  it('is never one that is disconnected', async () => {
    vi.mocked(api.endpoints).mockResolvedValue([pc])
    const { rerender } = render(<App session={session} onSignOut={() => {}} />)
    await seconds(1)
    expect(screen.getByText('no endpoint connected')).toBeTruthy()

    vi.mocked(api.endpoints).mockResolvedValue([pc, { ...pc, id: 2, hostname: 'PC-02', status: 'healthy', disconnected_at: null }])
    await seconds(5)
    rerender(<App session={session} onSignOut={() => {}} />)
    expect(screen.getByText('protecting PC-02')).toBeTruthy()
  })
})

describe('the console looks for news by itself', () => {
  it('warns about a stopped vault and takes the warning back, without anybody refreshing', async () => {
    render(<App session={session} onSignOut={() => {}} />)
    await seconds(1)
    expect(screen.queryByRole('alert')).toBeNull()

    vi.mocked(api.vaultStatus).mockResolvedValue({ available: false, reason: 'no answer' })
    await seconds(5)
    expect(screen.getByRole('alert').textContent).toContain('The vault is not available: no answer')

    vi.mocked(api.vaultStatus).mockResolvedValue(UP)
    await seconds(5)
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('leaves the server alone while nobody looks at the page', async () => {
    render(<App session={session} onSignOut={() => {}} />)
    await seconds(1)
    const before = vi.mocked(api.incidents).mock.calls.length
    visible = 'hidden'
    await seconds(60)
    expect(vi.mocked(api.incidents).mock.calls.length).toBe(before)

    visible = 'visible'
    document.dispatchEvent(new Event('visibilitychange'))
    await seconds(0)
    expect(vi.mocked(api.incidents).mock.calls.length).toBe(before + 1)
  })
})
