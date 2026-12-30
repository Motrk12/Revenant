/** Signing in. Two ways:
 *  - The network admin: the operator token, then the whole console.
 *  - The person at a PC: a username and password the admin made, then that one PC's page.
 * It sets an HttpOnly session cookie; nothing secret is stored by the page.
 */
import { useEffect, useState, type FormEvent } from 'react'
import { auth, type EnrollInfo, type SessionInfo } from '../api'
import { LogoMark } from './Logo'
import { PasswordInput } from './PasswordInput'
import { ThemeToggle } from './ThemeToggle'
import { Answer } from './ui'

type As = 'admin' | 'endpoint'

export function Login({ onSignedIn }: { onSignedIn: (session: SessionInfo) => void }) {
  const [as, setAs] = useState<As>('admin')
  const [token, setToken] = useState('')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState<string | null>(null)
  const [enrollInfo, setEnrollInfo] = useState<EnrollInfo | null>(null)
  useEffect(() => {
    document.title = 'Sign in - Revenant'
    auth.enrollInfo().then(setEnrollInfo).catch(() => setEnrollInfo(null))
  }, [])

  const choose = (next: As) => {
    setAs(next)
    setFailed(null)
  }
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setFailed(null)
    try {
      onSignedIn(as === 'admin' ? await auth.signInAdmin(token) : await auth.signInEndpoint(username.trim(), password))
    } catch (err) {
      setFailed((err as Error).message)
      setToken('')
      // The password is kept, so a wrong one can be checked with Show rather than typed again blind.
    } finally {
      setBusy(false)
    }
  }
  const ready = as === 'admin' ? token.trim() !== '' : username.trim() !== '' && password !== ''

  return (
    <main className="screen">
      <div className="card">
        <div className="brand">
          <LogoMark size={28} />
          Revenant
          <ThemeToggle />
        </div>
        <h1>Sign in</h1>
        <div className="tabs" role="tablist" aria-label="Sign in as">
          <button type="button" className="btn" role="tab" aria-selected={as === 'admin'} onClick={() => choose('admin')}>
            Network admin
          </button>
          <button type="button" className="btn" role="tab" aria-selected={as === 'endpoint'} onClick={() => choose('endpoint')}>
            This PC's user
          </button>
        </div>
        <form onSubmit={submit}>
          {as === 'admin' ? (
            <label>
              Operator token
              <input className="field" type="password" autoComplete="current-password" value={token} onChange={(e) => setToken(e.target.value)} autoFocus />
            </label>
          ) : (
            <>
              <p className="soft">Shows how your own PC is doing. Your network admin makes the sign-in for you.</p>
              <label>
                Username
                <input
                  className="field"
                  autoComplete="username"
                  autoCapitalize="off"
                  spellCheck={false}
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoFocus
                />
              </label>
              <label>
                Password
                <PasswordInput value={password} onChange={setPassword} autoComplete="current-password" />
              </label>
            </>
          )}
          {failed && <Answer failed>{failed}</Answer>}
          <button className="btn go" type="submit" disabled={!ready || busy}>
            Sign in
          </button>
        </form>
        {enrollInfo?.download_available && (
          <div className="card-foot">
            <h2>Protect this PC</h2>
            <p className="soft">Extract the download, open RevenantAgent.exe and type the code your network admin gives you.</p>
            <a className="btn" href={enrollInfo.download_url ?? '#'} download>
              Download the agent
            </a>
          </div>
        )}
      </div>
    </main>
  )
}
