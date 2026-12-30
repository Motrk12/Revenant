/** Sign-ins for the person at a PC: they show that PC's own page and nothing else.
 *
 * Only the network admin sees this, and creating or deleting one works only on the management server
 * itself (the backend refuses it from anywhere else). Passwords are stored as scrypt hashes and are
 * never shown again.
 */
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { auth, endpointLabel, isConnected, type EndpointAccount } from '../../api'
import { useConsole } from '../../console'
import { when } from '../../format'
import { PasswordInput } from '../PasswordInput'
import { Answer, Empty, Pane, Table } from '../ui'

export function Accounts() {
  const { endpoints, session, slowTick } = useConsole()
  const fromHost = session.from_host
  const [accounts, setAccounts] = useState<EndpointAccount[] | null>(null)
  const [answer, setAnswer] = useState<{ text: string; failed: boolean } | null>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [endpointId, setEndpointId] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      setAccounts(await auth.accounts())
    } catch (e) {
      setAnswer({ text: (e as Error).message, failed: true })
    }
  }, [])
  useEffect(() => {
    void load()
  }, [load, slowTick])

  // Listed by the name given at set-up, so the PC is found under the name the admin chose.
  const byName = endpoints.filter(isConnected).sort((a, b) => endpointLabel(a).localeCompare(endpointLabel(b)))
  const chosen = endpointId || (byName[0] ? String(byName[0].id) : '')

  const create = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setAnswer(null)
    try {
      const made = await auth.createAccount(username.trim(), password, Number(chosen))
      const here = window.location.hostname === 'localhost' ? "<this server's IP>" : window.location.host
      setAnswer({
        text: `${made.username} can now see ${endpointLabel(made)}. Tell them the password now, it is not shown again. They sign in at http://${here}, under “This PC's user”.`,
        failed: false,
      })
      setUsername('')
      setPassword('')
      await load()
    } catch (err) {
      setAnswer({ text: (err as Error).message, failed: true })
    } finally {
      setBusy(false)
    }
  }

  const remove = async (account: EndpointAccount) => {
    if (!window.confirm(`Delete ${account.username}? Whoever is signed in with it is signed out at once.`)) return
    setAnswer(null)
    try {
      await auth.deleteAccount(account.id)
      await load()
    } catch (err) {
      setAnswer({ text: (err as Error).message, failed: true })
    }
  }

  const ready = fromHost && username.trim().length >= 3 && password.length >= 8 && chosen !== ''
  return (
    <Pane title="Sign-ins for the people at the PCs" under="Each one shows a single PC: its state, attacks and restored files. It cannot change anything.">
      {answer && <Answer failed={answer.failed}>{answer.text}</Answer>}
      {!fromHost ? (
        <p className="banner" role="note">
          Sign-ins can be created and deleted only on the management server itself. Open this page there.
        </p>
      ) : byName.length === 0 ? (
        <Empty>{endpoints.length === 0 ? 'No PC has been connected yet.' : 'Every PC is disconnected. Connect one first.'}</Empty>
      ) : (
        <form className="form" onSubmit={create}>
          <label>
            Username
            <input
              className="field"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="off"
              pattern="[A-Za-z0-9._\-]{3,64}"
              title="3 to 64 letters, digits, dots, dashes or underscores"
            />
          </label>
          <label>
            Password (8 or more characters)
            <PasswordInput value={password} onChange={setPassword} autoComplete="new-password" />
          </label>
          <label>
            PC
            <select className="field" value={chosen} onChange={(e) => setEndpointId(e.target.value)}>
              {byName.map((ep) => (
                <option key={ep.id} value={ep.id}>
                  {endpointLabel(ep)}
                </option>
              ))}
            </select>
          </label>
          <button className="btn go" type="submit" disabled={!ready || busy}>
            Create the sign-in
          </button>
        </form>
      )}
      <div style={{ marginTop: 16 }}>
        {!accounts || accounts.length === 0 ? (
          <Empty>{accounts ? 'There is no such sign-in yet.' : 'Loading'}</Empty>
        ) : (
          <Table heads={[['Username', 26], ['PC', 36], ['Made', 22], ['', 16]]}>
            {accounts.map((a) => (
              <tr key={a.id}>
                <th scope="row">{a.username}</th>
                <td>{endpointLabel(a)}</td>
                <td>{when(a.created_at)}</td>
                <td>
                  {fromHost && (
                    <button type="button" className="btn danger" onClick={() => void remove(a)} aria-label={`Delete ${a.username}`}>
                      Delete
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </Table>
        )}
      </div>
    </Pane>
  )
}
