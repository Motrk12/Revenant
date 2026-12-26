import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import Root from '../Root'
import type { Endpoint, MyEndpoint, SessionInfo } from '../api'
import { EndpointHome } from './EndpointHome'
import { Login } from './Login'
import { Accounts } from './pages/Accounts'

function session(over: Partial<SessionInfo> = {}): SessionInfo {
  return {
    role: null,
    username: null,
    endpoint_id: null,
    hostname: null,
    auth_required: true,
    from_host: true,
    ...over,
  }
}

function reply(status: number, body: unknown) {
  return { ok: status < 400, status, json: async () => body }
}

const pc: Endpoint = {
  id: 1,
  hostname: 'DESKTOP-BF1QSE1',
  client_cn: 'agent-pc01',
  os_version: 'Microsoft Windows NT 10.0.26200.0',
  status: 'suspicious',
  agent_version: '0.1.0.0',
  last_seen: new Date().toISOString(),
  disconnected_at: null,
  own_vault_key: true,
  backup: null,
}

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('sign-in screen', () => {
  it('offers the operator token and an endpoint account', () => {
    render(<Login onSignedIn={vi.fn()} />)
    expect(screen.getByRole('tab', { name: 'Network admin' })).toBeTruthy()
    expect(screen.getByLabelText('Operator token')).toBeTruthy()

    fireEvent.click(screen.getByRole('tab', { name: 'Endpoint' }))
    expect(screen.getByLabelText('Username')).toBeTruthy()
    expect(screen.getByLabelText('Password')).toBeTruthy()
    expect(screen.queryByLabelText('Operator token')).toBeNull()
  })

  it('signs the network admin in with the token', async () => {
    const fetchMock = vi.fn().mockResolvedValue(reply(200, session({ role: 'admin' })))
    vi.stubGlobal('fetch', fetchMock)
    const onSignedIn = vi.fn()
    render(<Login onSignedIn={onSignedIn} />)

    fireEvent.change(screen.getByLabelText('Operator token'), { target: { value: 's3cret' } })
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))

    await waitFor(() => expect(onSignedIn).toHaveBeenCalledWith(expect.objectContaining({ role: 'admin' })))
    const call = fetchMock.mock.calls.find(([path]) => path === '/api/v1/session/admin')!
    expect(JSON.parse(call[1].body)).toEqual({ token: 's3cret' })
  })

  it("shows the backend's reason when an endpoint sign-in fails", async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(reply(401, { detail: 'wrong username or password' })))
    render(<Login onSignedIn={vi.fn()} />)
    fireEvent.click(screen.getByRole('tab', { name: 'Endpoint' }))
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'pc01' } })
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'nope' } })
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))

    expect(await screen.findByRole('alert')).toHaveProperty('textContent', 'wrong username or password')
    // Kept, so it can be checked with Show instead of being retyped blind into the lockout.
    expect((screen.getByLabelText('Password') as HTMLInputElement).value).toBe('nope')
  })

  it('can show the password, and says when the keyboard types another language', () => {
    render(<Login onSignedIn={vi.fn()} />)
    fireEvent.click(screen.getByRole('tab', { name: 'Endpoint' }))
    const box = screen.getByLabelText('Password') as HTMLInputElement
    expect(box.type).toBe('password')
    fireEvent.click(screen.getByRole('button', { name: 'Show password' }))
    expect(box.type).toBe('text')

    expect(screen.queryByText(/non-English letters/)).toBeNull()
    fireEvent.change(box, { target: { value: 'ؤخقق' } }) // "correct" typed on an Arabic layout
    expect(screen.getByText(/non-English letters/)).toBeTruthy()
  })
})

describe('which screen a browser gets', () => {
  it('a signed-out browser gets the sign-in screen', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(reply(200, session())))
    render(<Root />)
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeTruthy()
  })

  it('an endpoint account gets its own endpoint page', async () => {
    const mine: MyEndpoint = {
      endpoint: pc,
      detections: [{ id: 3, model_kind: 'behaviour', verdict: 'ransomware', score: 0.807, technique: 'T1486', ts: new Date().toISOString() }],
      incidents: [],
      recovery: { files_total: 0, restored: 0, hash_mismatch: 0, no_clean_version: 0, failed: 0, changed_since: 0, pending: 0 },
    }
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) =>
        Promise.resolve(
          path === '/api/v1/session'
            ? reply(200, session({ role: 'endpoint', username: 'pc01', endpoint_id: 1, hostname: pc.hostname }))
            : reply(200, mine),
        ),
      ),
    )
    render(<Root />)
    expect(await screen.findByText('80.7%')).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'DESKTOP-BF1QSE1' })).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Sign out' })).toBeTruthy()
  })
})

describe('endpoint page', () => {
  it('says what it means when the PC is disconnected', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        reply(200, {
          endpoint: { ...pc, status: 'disconnected', disconnected_at: new Date().toISOString() },
          detections: [],
          incidents: [],
          recovery: { files_total: 0, restored: 0, hash_mismatch: 0, no_clean_version: 0, failed: 0, changed_since: 0, pending: 0 },
        }),
      ),
    )
    render(<EndpointHome session={session({ role: 'endpoint', username: 'pc01' })} onSignOut={vi.fn()} />)
    expect((await screen.findByRole('note')).textContent).toMatch(/not protected, and its files are no longer backed up/)
    expect(screen.getByText('stopped')).toBeTruthy() // the backup
  })

  it('says when nothing has happened instead of showing empty tables', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        reply(200, {
          endpoint: { ...pc, status: 'healthy' },
          detections: [],
          incidents: [],
          recovery: { files_total: 0, restored: 0, hash_mismatch: 0, no_clean_version: 0, failed: 0, changed_since: 0, pending: 0 },
        }),
      ),
    )
    render(<EndpointHome session={session({ role: 'endpoint', username: 'pc01' })} onSignOut={vi.fn()} />)
    expect(await screen.findByText('Nothing has been detected on this endpoint.')).toBeTruthy()
    expect(screen.getByText('No file has needed restoring.')).toBeTruthy()
  })

  it("explains one of the endpoint's own incidents through its own assistant route", async () => {
    const fetchMock = vi.fn((path: string) =>
      Promise.resolve(
        path === '/api/v1/my/assistant/incidents/7/explain'
          ? reply(200, {
              incident_id: 7,
              available: true,
              answer: 'Your files were encrypted, the program was stopped and every file was restored.',
              reason: '',
              model: 'llama3.2:3b',
              disclaimer: 'AI-generated explanation. It cannot take any action.',
              context: {},
            })
          : reply(200, {
              endpoint: pc,
              detections: [],
              incidents: [
                { id: 7, severity: 'critical', state: 'resolved', title: 'Ransomware on documents', opened_at: new Date().toISOString(), resolved_at: null },
              ],
              recovery: { files_total: 8, restored: 8, hash_mismatch: 0, no_clean_version: 0, failed: 0, changed_since: 0, pending: 0 },
            }),
      ),
    )
    vi.stubGlobal('fetch', fetchMock)
    render(<EndpointHome session={session({ role: 'endpoint', username: 'pc01' })} onSignOut={vi.fn()} />)

    fireEvent.click(await screen.findByRole('button', { name: 'Explain incident 7' }))
    fireEvent.click(screen.getByTestId('explain-button'))

    expect((await screen.findByTestId('assistant-answer')).textContent).toMatch(/every file was restored/)
    expect(screen.getByTestId('ai-badge').textContent).toBe('AI-generated')
    const paths = fetchMock.mock.calls.map(([p]) => p)
    expect(paths).toContain('/api/v1/my/assistant/incidents/7/explain')
    expect(paths.some((p) => p.startsWith('/api/v1/assistant/'))).toBe(false) // never the admin's route
  })
})

describe('endpoint accounts', () => {
  it('creates an account for the chosen endpoint, on the management server', async () => {
    const created = { id: 5, username: 'pc01', endpoint_id: 1, hostname: pc.hostname, client_cn: null, created_at: new Date().toISOString() }
    const fetchMock = vi.fn((path: string, init?: RequestInit) =>
      Promise.resolve(
        init?.method === 'POST' ? reply(201, created) : reply(200, path === '/api/v1/accounts' ? [] : []),
      ),
    )
    vi.stubGlobal('fetch', fetchMock)
    render(<Accounts endpoints={[pc]} fromHost tick={0} />)

    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'pc01' } })
    fireEvent.change(screen.getByLabelText(/^Password/), { target: { value: 'correct horse' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create account' }))

    expect(await screen.findByText(/Created pc01 for DESKTOP-BF1QSE1/)).toBeTruthy()
    const post = fetchMock.mock.calls.find(([, init]) => init?.method === 'POST')!
    expect(JSON.parse(post[1]!.body as string)).toEqual({ username: 'pc01', password: 'correct horse', endpoint_id: 1 })
  })

  it('lists the endpoints by the names chosen at enrollment', () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(reply(200, [])))
    const karim = { ...pc, id: 6, client_cn: 'kimoo' }
    const lab = { ...pc, id: 3, hostname: 'YOUSSEF', client_cn: 'Youssef' } // same name: shown once
    render(<Accounts endpoints={[karim, lab]} fromHost tick={0} />)

    const options = Array.from((screen.getByLabelText('Endpoint') as HTMLSelectElement).options)
    expect(options.map((o) => o.textContent)).toEqual(['kimoo (DESKTOP-BF1QSE1)', 'YOUSSEF'])
    expect(options[0].value).toBe('6')
  })

  it('offers no disconnected PC for a new account', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(reply(200, [])))
    const gone: Endpoint = { ...pc, id: 7, client_cn: 'old', status: 'disconnected', disconnected_at: new Date().toISOString() }
    const { rerender } = render(<Accounts endpoints={[gone, pc]} fromHost tick={0} />)
    expect(Array.from((screen.getByLabelText('Endpoint') as HTMLSelectElement).options).map((o) => o.value)).toEqual(['1'])
    rerender(<Accounts endpoints={[gone]} fromHost tick={0} />)
    expect(screen.getByText('Every endpoint is disconnected. Connect one first.')).toBeTruthy()
    await screen.findByText('No endpoint account yet.')
  })

  it('is read-only away from the management server', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(reply(200, [])))
    render(<Accounts endpoints={[pc]} fromHost={false} tick={0} />)
    expect(screen.getByRole('note').textContent).toMatch(/only on the management server itself/)
    expect((screen.getByLabelText('Username') as HTMLInputElement).disabled).toBe(true)
    expect((screen.getByRole('button', { name: 'Create account' }) as HTMLButtonElement).disabled).toBe(true)
    await screen.findByText('No endpoint account yet.')
  })
})

describe('enrollment', () => {
  it('offers the agent download on the sign-in page when one is built', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) =>
        Promise.resolve(
          path === '/api/v1/enroll/info'
            ? reply(200, { download_available: true, download_url: '/download/revenant-agent.zip', enroll_url: 'x' })
            : reply(200, session()),
        ),
      ),
    )
    render(<Login onSignedIn={vi.fn()} />)
    const link = (await screen.findByRole('link', { name: 'Download the agent' })) as HTMLAnchorElement
    expect(link.getAttribute('href')).toBe('/download/revenant-agent.zip')
  })

  it('creates an enrollment code and shows it once, with the agent window steps', async () => {
    const code = {
      id: 'c1', code: 'aa-bb-cc', common_name: 'agent-pc02', label: 'lab PC', endpoint_id: null,
      expires_in_seconds: 1800, server_url: 'http://192.168.1.128:8000',
      command: '.\\Revenant.Agent.exe --enroll aa-bb-cc --server http://192.168.1.128:8000',
    }
    const fetchMock = vi.fn((path: string, init?: RequestInit) => {
      if (init?.method === 'POST') return Promise.resolve(reply(201, code))
      if (path === '/api/v1/enroll/info')
        return Promise.resolve(reply(200, { download_available: true, download_url: '/d', enroll_url: 'x' }))
      return Promise.resolve(reply(200, [])) // enroll/codes list
    })
    vi.stubGlobal('fetch', fetchMock)
    const { Enrollment } = await import('./pages/Enrollment')
    render(<Enrollment endpoints={[]} fromHost tick={0} onChanged={vi.fn()} />)

    fireEvent.click(screen.getByRole('button', { name: 'Create enrollment code' }))
    expect(await screen.findByText(code.code)).toBeTruthy()
    expect(screen.getByText(/works once/)).toBeTruthy()
    expect(screen.getByText('RevenantAgent.exe')).toBeTruthy()
    expect(screen.getByText(code.command)).toBeTruthy() // still there, folded, for a terminal
    const post = fetchMock.mock.calls.find(([, init]) => init?.method === 'POST')!
    expect(post[0]).toBe('/api/v1/enroll/codes')
    expect(screen.queryByLabelText('This code is for')).toBeNull() // no other PC to choose
  })

  it('cannot create codes away from the management server', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(reply(200, [])))
    const { Enrollment } = await import('./pages/Enrollment')
    render(<Enrollment endpoints={[pc]} fromHost={false} tick={0} onChanged={vi.fn()} />)
    expect(screen.getByRole('note').textContent).toMatch(/only on the management server itself/)
    expect(screen.queryByRole('button', { name: 'Create enrollment code' })).toBeNull()
    expect(screen.queryByRole('button', { name: /Disconnect|again/ })).toBeNull()
  })
})
