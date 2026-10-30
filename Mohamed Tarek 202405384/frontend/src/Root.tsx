/** Decides what this browser sees: the sign-in screen, the admin console, or an endpoint's page.
 *
 * The backend says who the session cookie belongs to (GET /api/v1/session). Any 401 later on means
 * the session ended (expired, signed out elsewhere, account deleted), so it asks again.
 */
import { useCallback, useEffect, useState } from 'react'
import App from './App'
import { SIGNED_OUT_EVENT, auth, type SessionInfo } from './api'
import { EndpointHome } from './components/EndpointHome'
import { Login } from './components/Login'

export default function Root() {
  const [session, setSession] = useState<SessionInfo | null>(null)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    try {
      setSession(await auth.session())
      setError(null)
    } catch (e) {
      setError((e as Error).message)
    }
  }, [])

  useEffect(() => {
    load()
    window.addEventListener(SIGNED_OUT_EVENT, load)
    return () => window.removeEventListener(SIGNED_OUT_EVENT, load)
  }, [load])

  const signOut = useCallback(async () => {
    try {
      await auth.signOut()
    } finally {
      await load()
    }
  }, [load])

  if (error) {
    return (
      <main className="au-screen">
        <div className="au-card">
          <h1 className="au-title">The console cannot reach the backend</h1>
          <p className="au-error" role="alert">
            {error}
          </p>
          <button className="ap-btn ap-btn-primary au-submit" onClick={load}>
            Try again
          </button>
        </div>
      </main>
    )
  }
  if (!session) return <main className="au-screen" aria-busy="true" />
  if (session.role === 'admin') return <App session={session} onSignOut={signOut} />
  if (session.role === 'endpoint') return <EndpointHome session={session} onSignOut={signOut} />
  return <Login onSignedIn={setSession} />
}
