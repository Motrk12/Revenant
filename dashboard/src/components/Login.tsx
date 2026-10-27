/** The sign-in screen. Two ways in:
 *  - Network admin: the operator token, then the whole console.
 *  - Endpoint: a username and password the admin created, then that one endpoint's status.
 * A successful sign-in sets an HttpOnly session cookie; nothing secret is stored by the page.
 */
import { useEffect, useState, type FormEvent } from 'react'
import { auth, type EnrollInfo, type SessionInfo } from '../api'
import { LogoMark } from './Logo'
import { PasswordInput } from './PasswordInput'
import { ThemeToggle } from './ThemeToggle'

type As = 'admin' | 'endpoint'

export function Login({ onSignedIn }: { onSignedIn: (session: SessionInfo) => void }) {
  const [as, setAs] = useState<As>('admin')
  const [token, setToken] = useState('')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const choose = (next: As) => {
    setAs(next)
    setError(null)
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      onSignedIn(as === 'admin' ? await auth.signInAdmin(token) : await auth.signInEndpoint(username.trim(), password))
    } catch (err) {
      setError((err as Error).message)
      setToken('')
      // Kept, so a wrong one can be checked with Show rather than retyped blind into a lockout.
    } finally {
      setBusy(false)
    }
  }

  const ready = as === 'admin' ? token.trim() !== '' : username.trim() !== '' && password !== ''
  const [enrollInfo, setEnrollInfo] = useState<EnrollInfo | null>(null)
  useEffect(() => {
    auth.enrollInfo().then(setEnrollInfo).catch(() => setEnrollInfo(null))
  }, [])

  return (
    <main className="au-screen">
      <div className="au-card">
        <div className="au-brand">
          <span className="au-mark" aria-hidden="true">
            <LogoMark size={36} />
          </span>
          <span>
            <b>REVENANT</b>
            <small>Security Appliance</small>
          </span>
          <ThemeToggle className="fx-icon-btn au-theme" />
        </div>
        <h1 className="au-title">Sign in</h1>
        <div className="au-tabs" role="tablist" aria-label="Sign in as">
          <button type="button" role="tab" aria-selected={as === 'admin'} onClick={() => choose('admin')}>
            Network admin
          </button>
          <button type="button" role="tab" aria-selected={as === 'endpoint'} onClick={() => choose('endpoint')}>
            Endpoint
          </button>
        </div>
        <form className="au-form" onSubmit={submit}>
          {as === 'admin' ? (
            <>
              <p className="au-hint">Every endpoint, incident and setting on the network.</p>
              <label>
                Operator token
                <input
                  type="password"
                  autoComplete="current-password"
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  autoFocus
                />
              </label>
            </>
          ) : (
            <>
              <p className="au-hint">
                This endpoint's own status. Your network admin creates the account; the username is not
                case-sensitive, the password is.
              </p>
              <label>
                Username
                <input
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
          {error && (
            <p className="au-error" role="alert">
              {error}
            </p>
          )}
          <button className="ap-btn ap-btn-primary au-submit" type="submit" disabled={!ready || busy}>
            {busy ? 'Signing in…' : 'Sign in'}
          </button>
        </form>
        {enrollInfo?.download_available && (
          <div className="au-enroll">
            <span className="au-enroll-head">Setting up a protected PC?</span>
            <a className="ap-btn au-download" href={enrollInfo.download_url ?? '#'} download>
              Download the agent
            </a>
            <p className="au-hint">
              Extract it on that PC, open RevenantAgent.exe and type the code your network admin gives
              you. The agent gets its own certificate; nothing secret is downloaded here.
            </p>
          </div>
        )}
      </div>
    </main>
  )
}
