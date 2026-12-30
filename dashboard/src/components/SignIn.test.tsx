/** Who gets to see what: the sign-in page, the page of a PC's own user, and the sign-ins the admin makes. */
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import Root from '../Root'
import type { MyEndpoint } from '../api'
import { pc as anyPc, session as anySession, show } from '../test/console'
import { EndpointHome } from './EndpointHome'
import { Login } from './Login'
import { Accounts } from './pages/Accounts'

const session = (over: Parameters<typeof anySession>[0] = {}) => anySession({ role: null, ...over })
const theirs = session({ role: 'endpoint', username: 'pc01', endpoint_id: 1, hostname: 'DESKTOP-BF1QSE1' })
const pc = anyPc({ hostname: 'DESKTOP-BF1QSE1', client_cn: 'agent-pc01', status: 'suspicious' })

const reply = (status: number, body: unknown) => ({ ok: status < 400, status, json: async () => body })
const mine = (over: Partial<MyEndpoint> = {}): MyEndpoint => ({
  endpoint: pc, detections: [], incidents: [],
  recovery: { files_total: 0, restored: 0, hash_mismatch: 0, no_clean_version: 0, failed: 0, changed_since: 0, pending: 0 }, ...over,
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('the sign-in page', () => {
  const open = (answer: unknown = reply(200, session())) => {
    const fetchMock = vi.fn().mockResolvedValue(answer)
    vi.stubGlobal('fetch', fetchMock)
    const onSignedIn = vi.fn()
    render(<Login onSignedIn={onSignedIn} />)
    return { fetchMock, onSignedIn }
  }
  const asUser = () => fireEvent.click(screen.getByRole('tab', { name: "This PC's user" }))

  it('offers the operator token, and a username for the person at a PC', () => {
    open()
    expect(screen.getByRole('tab', { name: 'Network admin' }).getAttribute('aria-selected')).toBe('true')
    expect(screen.getByLabelText('Operator token')).toBeTruthy()
    asUser()
    expect(screen.getByLabelText('Username')).toBeTruthy()
    expect(screen.getByLabelText('Password')).toBeTruthy()
    expect(screen.queryByLabelText('Operator token')).toBeNull()
  })

  it('signs the network admin in with the token', async () => {
    const { fetchMock, onSignedIn } = open(reply(200, session({ role: 'admin' })))
    fireEvent.change(screen.getByLabelText('Operator token'), { target: { value: 's3cret' } })
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    await waitFor(() => expect(onSignedIn).toHaveBeenCalledWith(expect.objectContaining({ role: 'admin' })))
    const call = fetchMock.mock.calls.find(([path]) => path === '/api/v1/session/admin')!
    expect(JSON.parse(call[1].body)).toEqual({ token: 's3cret' })
  })

  it('shows the reason when it fails, and keeps the password', async () => {
    open(reply(401, { detail: 'wrong username or password' }))
    asUser()
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'pc01' } })
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'nope' } })
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('alert')).toHaveProperty('textContent', 'wrong username or password')
    // Kept, so it can be checked with Show instead of being typed again blind into the lockout.
    expect((screen.getByLabelText('Password') as HTMLInputElement).value).toBe('nope')
  })

  it('can show the password, and says when the keyboard types another language', () => {
    open()
    asUser()
    const box = screen.getByLabelText('Password') as HTMLInputElement
    expect(box.type).toBe('password')
    fireEvent.click(screen.getByRole('button', { name: 'Show password' }))
    expect(box.type).toBe('text')
    expect(screen.queryByText(/non-English letters/)).toBeNull()
    fireEvent.change(box, { target: { value: 'ؤخقق' } }) // "correct" typed on an Arabic layout
    expect(screen.getByText(/non-English letters/)).toBeTruthy()
  })

  it('offers the agent when there is one to download', async () => {
    open(reply(200, { download_available: true, download_url: '/download/revenant-agent.zip', enroll_url: 'x' }))
    const link = await screen.findByRole('link', { name: 'Download the agent' })
    expect(link.getAttribute('href')).toBe('/download/revenant-agent.zip')
  })
})

describe('which page a browser gets', () => {
  it('is the sign-in page when nobody is signed in', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(reply(200, session())))
    render(<Root />)
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeTruthy()
  })

  it('is their own PC for the user of a PC', async () => {
    const found = { id: 3, model_kind: 'behaviour', verdict: 'ransomware', score: 0.807, technique: 'T1486', ts: new Date().toISOString(), dismissed: false }
    vi.stubGlobal('fetch', vi.fn(async (path: string) => reply(200, path === '/api/v1/session' ? theirs : mine({ detections: [found] }))))
    render(<Root />)
    expect(await screen.findByText('81%')).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'DESKTOP-BF1QSE1' })).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Sign out' })).toBeTruthy()
    expect(screen.queryByRole('navigation')).toBeNull() // nothing of the console
  })

  it('says so when the server does not answer, and tries again', async () => {
    const fetchMock = vi.fn().mockRejectedValue(new TypeError('Failed to fetch'))
    vi.stubGlobal('fetch', fetchMock)
    render(<Root />)
    expect((await screen.findByRole('alert')).textContent).toContain('Failed to fetch')
    fetchMock.mockResolvedValue(reply(200, session()))
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeTruthy()
  })
})

describe('the page of a PC’s own user', () => {
  const open = (data: MyEndpoint) => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(reply(200, data)))
    render(<EndpointHome session={theirs} onSignOut={vi.fn()} />)
  }

  it('says what it means when the PC is disconnected', async () => {
    open(mine({ endpoint: { ...pc, status: 'disconnected', disconnected_at: new Date().toISOString() } }))
    expect((await screen.findByRole('note')).textContent).toMatch(/not protected, and its files are no longer backed up/)
    expect(screen.getByText('Stopped')).toBeTruthy() // the backup
  })

  it('says when nothing has happened instead of showing empty tables', async () => {
    open(mine())
    expect(await screen.findByText('Nothing has been found on this PC.')).toBeTruthy()
    expect(screen.getByText('No file has needed restoring.')).toBeTruthy()
    expect(screen.getByText('There has been none on this PC.')).toBeTruthy()
  })

  it('explains one of its own incidents, never through the admin’s route', async () => {
    const answer = {
      incident_id: 7, available: true, answer: 'Your files were encrypted, the program was stopped and every file was restored.',
      reason: '', model: 'llama3.2:3b', disclaimer: 'It cannot take any action.', context: {},
    }
    const incidents = [{ id: 7, severity: 'critical', state: 'resolved', title: 'ransomware on DESKTOP-BF1QSE1', opened_at: new Date().toISOString(), resolved_at: null }]
    const fetchMock = vi.fn(async (path: string) => reply(200, path === '/api/v1/my/assistant/incidents/7/explain' ? answer : mine({ incidents })))
    vi.stubGlobal('fetch', fetchMock)
    render(<EndpointHome session={theirs} onSignOut={vi.fn()} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Explain incident 7' }))
    fireEvent.click(screen.getByTestId('explain-button'))
    expect((await screen.findByTestId('assistant-answer')).textContent).toMatch(/every file was restored/)
    expect(screen.getByTestId('ai-badge').textContent).toBe('Written by AI')
    const paths = fetchMock.mock.calls.map(([path]) => path)
    expect(paths).toContain('/api/v1/my/assistant/incidents/7/explain')
    expect(paths.some((path) => path.startsWith('/api/v1/assistant/'))).toBe(false)
  })
})

describe('sign-ins for the people at the PCs', () => {
  const options = () => Array.from((screen.getByLabelText('PC') as HTMLSelectElement).options)
  const none = () => vi.stubGlobal('fetch', vi.fn().mockResolvedValue(reply(200, [])))

  it('are made for the PC that was chosen', async () => {
    const made = { id: 5, username: 'pc01', endpoint_id: 1, hostname: pc.hostname, client_cn: null, created_at: new Date().toISOString() }
    const fetchMock = vi.fn(async (_path: string, init?: RequestInit) => (init?.method === 'POST' ? reply(201, made) : reply(200, [])))
    vi.stubGlobal('fetch', fetchMock)
    show(<Accounts />, { endpoints: [pc] })
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'pc01' } })
    fireEvent.change(screen.getByLabelText(/^Password/), { target: { value: 'correct horse' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create the sign-in' }))
    expect(await screen.findByText(/pc01 can now see DESKTOP-BF1QSE1/)).toBeTruthy()
    const post = fetchMock.mock.calls.find(([, init]) => init?.method === 'POST')!
    expect(JSON.parse(post[1]!.body as string)).toEqual({ username: 'pc01', password: 'correct horse', endpoint_id: 1 })
  })

  it('name the PCs as they were named at set-up, without the disconnected ones', async () => {
    none()
    const { again } = show(<Accounts />, {
      endpoints: [
        { ...pc, id: 6, client_cn: 'kimoo' },
        { ...pc, id: 3, hostname: 'YOUSSEF', client_cn: 'Youssef' }, // the same name: shown once
        { ...pc, id: 7, client_cn: 'old', status: 'disconnected', disconnected_at: new Date().toISOString() },
      ],
    })
    expect(options().map((o) => [o.value, o.textContent])).toEqual([['6', 'kimoo (DESKTOP-BF1QSE1)'], ['3', 'YOUSSEF']])
    again({ endpoints: [{ ...pc, disconnected_at: new Date().toISOString() }] })
    expect(screen.getByText('Every PC is disconnected. Connect one first.')).toBeTruthy()
    await screen.findByText('There is no such sign-in yet.')
  })

  it('can be made only on the management server', async () => {
    none()
    show(<Accounts />, { endpoints: [pc], session: anySession({ from_host: false }) })
    expect(screen.getByRole('note').textContent).toMatch(/only on the management server itself/)
    expect(screen.queryByLabelText('Username')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Create the sign-in' })).toBeNull()
    await screen.findByText('There is no such sign-in yet.')
  })
})
