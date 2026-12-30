import { act, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from './App'
import { api, type VaultStatus } from './api'
import { config, incident, pc, session } from './test/console'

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
  location.hash = '#/rules'
  vi.spyOn(api, 'endpoints').mockResolvedValue([])
  vi.spyOn(api, 'incidents').mockResolvedValue([])
  vi.spyOn(api, 'warnings').mockResolvedValue([])
  vi.spyOn(api, 'mode').mockResolvedValue({ mode: 'autonomous' })
  vi.spyOn(api, 'config').mockResolvedValue(config())
  vi.spyOn(api, 'operational').mockRejectedValue(new Error('not needed here'))
  vi.spyOn(api, 'policyTable').mockResolvedValue({ modes: [], rules: [] })
  vi.spyOn(api, 'vaultStatus').mockResolvedValue(UP)
})

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  location.hash = ''
})

const seconds = (n: number) => act(() => vi.advanceTimersByTimeAsync(n * 1000))
const open = () => render(<App session={session()} onSignOut={() => {}} />)

describe('the PC named under the menu', () => {
  it('is never one that is disconnected', async () => {
    const gone = pc({ hostname: 'OLD-PC', disconnected_at: '2026-12-26T03:00:00Z' })
    vi.mocked(api.endpoints).mockResolvedValue([gone])
    open()
    await seconds(1)
    expect(screen.getByText(/No PC is connected/)).toBeTruthy()

    vi.mocked(api.endpoints).mockResolvedValue([gone, pc({ id: 2, hostname: 'PC-02' })])
    await seconds(5)
    expect(screen.getByText(/Protecting PC-02/)).toBeTruthy()
  })
})

describe('the console looks for news by itself', () => {
  it('warns about a stopped vault and takes the warning back, without anybody refreshing', async () => {
    open()
    await seconds(1)
    expect(screen.queryByRole('alert')).toBeNull()

    vi.mocked(api.vaultStatus).mockResolvedValue({ available: false, reason: 'no answer' })
    await seconds(5)
    expect(screen.getByRole('alert').textContent).toContain('The vault is not available. No answer. Until it is back, nothing is backed up')

    vi.mocked(api.vaultStatus).mockResolvedValue(UP)
    await seconds(5)
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('says that the server is gone, and keeps showing what it last said', async () => {
    vi.mocked(api.endpoints).mockResolvedValue([pc()])
    open()
    await seconds(1)
    vi.mocked(api.endpoints).mockRejectedValue(new Error('gone'))
    await seconds(5)
    expect(screen.getByRole('alert').textContent).toContain('The server does not answer')
    expect(screen.getByText(/Protecting PC-01/)).toBeTruthy()
  })

  it('leaves the server alone while nobody looks at the page', async () => {
    open()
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

describe('a newer console on the server', () => {
  const script = document.createElement('script')
  const serve = (name: string) =>
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, text: async () => `<script type="module" src="/assets/${name}.js"></script>` })))

  beforeEach(() => {
    script.setAttribute('src', '/assets/index-old.js')
    document.head.append(script)
  })
  afterEach(() => script.remove())

  it('is offered on a page that has been open since before', async () => {
    serve('index-old')
    open()
    await seconds(35)
    expect(screen.queryByText(/newer version/)).toBeNull()
    serve('index-new')
    await seconds(35)
    expect(screen.getByRole('button', { name: 'Load it' })).toBeTruthy()
  })
})

describe('addresses', () => {
  const go = async (hash: string) => {
    act(() => {
      location.hash = hash
      window.dispatchEvent(new HashChangeEvent('hashchange'))
    })
    await seconds(0)
    return screen.getByRole('heading', { level: 1 }).textContent
  }

  it('open the page they name, and those of the console before this one still work', async () => {
    vi.mocked(api.incidents).mockResolvedValue([incident()])
    vi.spyOn(api, 'actions').mockResolvedValue({ entries: [], next: null })
    vi.spyOn(api, 'commandLog').mockResolvedValue([])
    vi.spyOn(api, 'incident').mockResolvedValue({ ...incident(), actions: [], recovery_jobs: [] })
    open()
    await seconds(1)
    expect(await go('#/programs')).toBe('Programs')
    expect(await go('#/log-commands')).toBe('Log')
    expect(screen.getByRole('link', { name: 'Commands' }).getAttribute('aria-current')).toBe('page')
    expect(await go('#/history')).toBe('Incidents')
    expect(await go('#/incident/4')).toBe('Ransomware on PC 1')
    expect(await go('#/incident/what')).toBe('Incidents')
  })
})
