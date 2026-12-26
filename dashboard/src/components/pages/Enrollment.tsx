/** System → Endpoints: the PCs this server knows, and the one-time codes that connect one.
 *
 * The admin creates a code here (on the management server only). The endpoint downloads the agent
 * from the sign-in page, opens RevenantAgent.exe and types the code; the management server then signs that
 * PC's own certificate. No certificate or key is ever downloaded from a page — only in exchange
 * for a valid, short-lived code. See docs/two-machine-setup.md.
 *
 * A code is for a new PC, or for one in the list: whoever uses that one becomes the listed PC, with
 * its history and backups. A PC that still has its old certificate does not need it, because it
 * proves by itself which one it is.
 */
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import {
  auth,
  endpointLabel,
  isConnected,
  type Endpoint,
  type EnrollCode,
  type EnrollCodeRow,
  type EnrollInfo,
} from '../../api'
import { Empty, Led, Panel } from '../Appliance'
import { KnownPcs } from './KnownPcs'

function expiresIn(seconds: number): string {
  if (seconds <= 0) return 'expired'
  const m = Math.floor(seconds / 60)
  return m > 0 ? `${m} min` : `${seconds} s`
}

export function Enrollment({
  endpoints,
  fromHost,
  tick,
  onChanged,
}: {
  endpoints: Endpoint[]
  fromHost: boolean
  tick: number
  /** Something about the PCs changed: load them again. */
  onChanged: () => void
}) {
  const [info, setInfo] = useState<EnrollInfo | null>(null)
  const [codes, setCodes] = useState<EnrollCodeRow[] | null>(null)
  const [pcId, setPcId] = useState('') // blank: a new PC
  const [name, setName] = useState('')
  const [label, setLabel] = useState('')
  const [created, setCreated] = useState<EnrollCode | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const codeBox = useRef<HTMLDivElement>(null)

  const byName = [...endpoints].sort((a, b) => endpointLabel(a).localeCompare(endpointLabel(b)))
  const pc = endpoints.find((ep) => String(ep.id) === pcId)
  const again = created && endpoints.find((ep) => ep.id === created.endpoint_id)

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

  // "Connect again" is pressed in the list above, so the code may appear outside the window.
  useEffect(() => {
    if (created) codeBox.current?.scrollIntoView?.({ block: 'nearest' })
  }, [created])

  const create = async (known?: Endpoint) => {
    setBusy(true)
    setError(null)
    try {
      setCreated(
        known
          ? await auth.createReconnectCode(known.id, label.trim())
          : await auth.createEnrollCode(name.trim(), label.trim()),
      )
      setPcId('')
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
      <KnownPcs endpoints={endpoints} fromHost={fromHost} onConnectAgain={create} onChanged={onChanged} />
      <Panel
        title="Enroll an endpoint"
        note={
          info?.download_available
            ? 'Create a code, then type it into the Revenant Agent window on the PC.'
            : 'Build the downloadable agent first: run “tasks.ps1 agent-download”, then restart Revenant.'
        }
      >
        {!fromHost ? (
          <div className="fx-banner-warn" role="note">
            Enrollment codes can be created only on the management server itself. Open the dashboard there.
          </div>
        ) : (
          <form
            className="au-account-form"
            onSubmit={(e: FormEvent) => {
              e.preventDefault()
              create(pc)
            }}
          >
            {endpoints.length > 0 && (
              <label>
                This code is for
                <select value={pc ? pcId : ''} onChange={(e) => setPcId(e.target.value)}>
                  <option value="">A new PC</option>
                  {byName.map((ep) => (
                    <option key={ep.id} value={ep.id}>
                      {endpointLabel(ep) + (isConnected(ep) ? '' : ', disconnected')}
                    </option>
                  ))}
                </select>
              </label>
            )}
            {!pc && (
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
            )}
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
            {endpoints.length > 0 && (
              <p className="au-hint au-form-note">
                {pc
                  ? `The PC that uses this code becomes ${endpointLabel(pc)} and keeps its history and backups. ` +
                    'If that PC is still connected, its present connection ends then.'
                  : 'A PC that was connected before is recognized by itself and keeps its history and backups. ' +
                    'Choose it here only if Windows was installed anew or the agent’s folder is gone.'}
              </p>
            )}
          </form>
        )}
        {created && (
          <div className="au-code" role="status" ref={codeBox}>
            <p>
              The code {again ? 'to connect' : 'for'} <b>{again ? endpointLabel(again) : created.common_name}</b>
              {again && ' again'}. It works once, within {expiresIn(created.expires_in_seconds)}, and is shown only now:
            </p>
            <code className="au-code-big">{created.code}</code>
            <ol className="au-steps">
              <li>
                On the PC, open <b>{created.server_url}</b> in a browser, choose <i>Download the agent</i>{' '}
                and extract the folder (for example to <code>C:\Revenant</code>).
                {again && ' Skip this when the agent is still on the PC.'}
              </li>
              <li>
                Open <b>RevenantAgent.exe</b> in that folder. It finds this server by itself.
                {again && (
                  <>
                    {' '}
                    If it shows the status instead of asking for a code, press <i>Connect again</i>, or{' '}
                    <i>Connect to a different server</i> while that button is not there.
                  </>
                )}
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
          <div className="au-scroll">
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
                    <td className="mono">
                      {c.common_name}
                      {c.endpoint_id !== null && <div className="fx-widget-sub">connects it again</div>}
                    </td>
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
          </div>
        )}
      </Panel>
    </>
  )
}
