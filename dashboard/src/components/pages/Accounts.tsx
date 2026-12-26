/** System → Endpoints: sign-ins that show one endpoint its own status page.
 *
 * Only the network admin can see this page, and creating or deleting an account works only from
 * the management server itself (the backend refuses it from anywhere else). Passwords are stored as scrypt
 * hashes and are never shown again after creation.
 */
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { auth, endpointLabel, isConnected, type Endpoint, type EndpointAccount } from '../../api'
import { Empty, Panel, when } from '../Appliance'
import { PasswordInput } from '../PasswordInput'

export function Accounts({ endpoints, fromHost, tick }: { endpoints: Endpoint[]; fromHost: boolean; tick: number }) {
  const [accounts, setAccounts] = useState<EndpointAccount[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [endpointId, setEndpointId] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      setAccounts(await auth.accounts())
    } catch (e) {
      setError((e as Error).message)
    }
  }, [])

  useEffect(() => {
    load()
  }, [load, tick])

  // Listed by the name given at enrollment, so the PC is found under the name the admin chose.
  const byName = endpoints.filter(isConnected).sort((a, b) => endpointLabel(a).localeCompare(endpointLabel(b)))
  const chosen = endpointId || (byName[0] ? String(byName[0].id) : '')

  const create = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    setNotice(null)
    try {
      const made = await auth.createAccount(username.trim(), password, Number(chosen))
      setNotice(
        `Created ${made.username} for ${endpointLabel(made)}. Give them the password now: it is not shown again. ` +
          `They sign in at http://${window.location.hostname === 'localhost' ? "<this server's IP>" : window.location.host} ` +
          'on the Endpoint tab.',
      )
      setUsername('')
      setPassword('')
      await load()
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const remove = async (account: EndpointAccount) => {
    if (!window.confirm(`Delete ${account.username}? Anyone signed in with it is signed out at once.`)) return
    setError(null)
    setNotice(null)
    try {
      await auth.deleteAccount(account.id)
      await load()
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const ready = fromHost && username.trim().length >= 3 && password.length >= 8 && chosen !== ''

  return (
    <>
      {!fromHost && (
        <div className="fx-banner-warn" role="note">
          Endpoint accounts can be created and deleted only on the management server itself. Open the dashboard there to
          change them.
        </div>
      )}
      {error && (
        <p className="au-error" role="alert">
          {error}
        </p>
      )}
      {notice && <p className="au-notice">{notice}</p>}
      <Panel
        title="New endpoint account"
        note="The account sees only the endpoint chosen here: its status, detections, incidents and restores."
      >
        {byName.length === 0 ? (
          <Empty>
            {endpoints.length === 0
              ? 'No endpoint has registered yet. Start the agent on a PC first.'
              : 'Every endpoint is disconnected. Connect one first.'}
          </Empty>
        ) : (
          <form className="au-account-form" onSubmit={create}>
            <label>
              Username
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="off"
                disabled={!fromHost}
                pattern="[A-Za-z0-9._\-]{3,64}"
                title="3 to 64 letters, digits, dots, dashes or underscores"
              />
            </label>
            <label>
              Password (8 or more characters)
              <PasswordInput value={password} onChange={setPassword} autoComplete="new-password" disabled={!fromHost} />
            </label>
            <label>
              Endpoint
              <select value={chosen} onChange={(e) => setEndpointId(e.target.value)} disabled={!fromHost}>
                {byName.map((ep) => (
                  <option key={ep.id} value={ep.id}>
                    {endpointLabel(ep)}
                  </option>
                ))}
              </select>
            </label>
            <button className="ap-btn ap-btn-primary" type="submit" disabled={!ready || busy}>
              {busy ? 'Creating…' : 'Create account'}
            </button>
          </form>
        )}
      </Panel>
      <Panel title="Endpoint accounts" sub={accounts ? `${accounts.length}` : undefined}>
        {!accounts || accounts.length === 0 ? (
          <Empty>{accounts ? 'No endpoint account yet.' : 'Loading…'}</Empty>
        ) : (
          <table className="ap-table">
            <thead>
              <tr>
                <th>Username</th>
                <th>Endpoint</th>
                <th>Created</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {accounts.map((a) => (
                <tr key={a.id}>
                  <td className="mono">{a.username}</td>
                  <td className="mono">{endpointLabel(a)}</td>
                  <td className="mono">{when(a.created_at)}</td>
                  <td>
                    <button
                      type="button"
                      className="ap-btn ap-btn-danger"
                      onClick={() => remove(a)}
                      disabled={!fromHost}
                    >
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </>
  )
}
