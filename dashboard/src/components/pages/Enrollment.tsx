/** System → Endpoint accounts: enrolling a new protected PC's agent.
 *
 * The admin creates a one-time code here (on the management server only). The endpoint downloads the agent
 * from the sign-in page, opens RevenantAgent.exe and types the code; the management server then signs that
 * PC's own certificate. No certificate or token is ever downloaded from a page — only in exchange
 * for a valid, short-lived code. See docs/two-machine-setup.md.
 */
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { auth, type EnrollCode, type EnrollCodeRow, type EnrollInfo } from '../../api'
import { Empty, Led, Panel } from '../Appliance'

function expiresIn(seconds: number): string {
  if (seconds <= 0) return 'expired'
  const m = Math.floor(seconds / 60)
  return m > 0 ? `${m} min` : `${seconds} s`
}

export function Enrollment({ fromHost, tick }: { fromHost: boolean; tick: number }) {
  const [info, setInfo] = useState<EnrollInfo | null>(null)
  const [codes, setCodes] = useState<EnrollCodeRow[] | null>(null)
  const [name, setName] = useState('')
  const [label, setLabel] = useState('')
  const [created, setCreated] = useState<EnrollCode | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      setCodes(await auth.enrollCodes())
    } catch (e) {
      setError((e as Error).message)
    }
  }, [])

  useEffect(() => {
    auth.enrollInfo().then(setInfo).catch(() => setInfo(null))
  }, [])
  useEffect(() => {
    load()
  }, [load, tick])

  const create = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      setCreated(await auth.createEnrollCode(name.trim(), label.trim()))
      setName('')
      setLabel('')
      await load()
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const revoke = async (id: string) => {
    setError(null)
    try {
      await auth.revokeEnrollCode(id)
      if (created?.id === id) setCreated(null)
      await load()
    } catch (err) {
      setError((err as Error).message)
    }
  }

  return (
    <>
      {error && (
        <p className="au-error" role="alert">
          {error}
        </p>
      )}
      <Panel
        title="Enroll a new endpoint"
        note={
          info?.download_available
            ? 'Create a code, then type it into the Revenant Agent window on the new PC.'
            : 'Build the downloadable agent first: run “tasks.ps1 agent-download”, then restart Revenant.'
        }
      >
        {!fromHost ? (
          <div className="fx-banner-warn" role="note">
            Enrollment codes can be created only on the management server itself. Open the dashboard there.
          </div>
        ) : (
          <form className="au-account-form" onSubmit={create}>
            <label>
              Name (optional)
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="agent-pc02"
                pattern="[A-Za-z0-9._\-]{3,64}"
                title="3–64 letters, digits, dots, dashes or underscores; blank for an automatic name"
                autoComplete="off"
              />
            </label>
            <label>
              Note (optional)
              <input
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="lab PC by the window"
                maxLength={120}
                autoComplete="off"
              />
            </label>
            <button className="ap-btn ap-btn-primary" type="submit" disabled={busy}>
              {busy ? 'Creating…' : 'Create enrollment code'}
            </button>
          </form>
        )}
        {created && (
          <div className="au-code" role="status">
            <p>
              The code for <b>{created.common_name}</b>. It works once, within{' '}
              {expiresIn(created.expires_in_seconds)}, and is shown only now:
            </p>
            <code className="au-code-big">{created.code}</code>
            <ol className="au-steps">
              <li>
                On the PC, open <b>{created.server_url}</b> in a browser, choose <i>Download the agent</i>{' '}
                and extract the folder (for example to <code>C:\Revenant</code>).
              </li>
              <li>
                Open <b>RevenantAgent.exe</b> in that folder. It finds this server by itself.
              </li>
              <li>
                Type the code above and press <i>Connect and start protection</i>.
              </li>
            </ol>
            <details className="au-hint">
              <summary>Using a terminal instead</summary>
              <code className="au-code-cmd">{created.command}</code>
            </details>
          </div>
        )}
      </Panel>
      <Panel title="Pending codes" sub={codes ? `${codes.length}` : undefined}>
        {!codes || codes.length === 0 ? (
          <Empty>{codes ? 'No enrollment code is active.' : 'Loading…'}</Empty>
        ) : (
          <table className="ap-table">
            <thead>
              <tr>
                <th>Identity</th>
                <th>Note</th>
                <th>State</th>
                <th>Expires in</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {codes.map((c) => (
                <tr key={c.id}>
                  <td className="mono">{c.common_name}</td>
                  <td>{c.label || '—'}</td>
                  <td>
                    <Led level={c.state === 'active' ? 'ok' : c.state === 'used' ? 'info' : 'idle'}>
                      {c.state}
                    </Led>
                  </td>
                  <td className="mono">{c.state === 'active' ? expiresIn(c.expires_in_seconds) : '—'}</td>
                  <td>
                    {c.state === 'active' && (
                      <button
                        type="button"
                        className="ap-btn ap-btn-danger"
                        onClick={() => revoke(c.id)}
                        disabled={!fromHost}
                      >
                        Revoke
                      </button>
                    )}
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
