/** The one-time codes that connect a PC.
 *
 * The admin creates a code here (on the management server only). The PC downloads the agent from the
 * sign-in page, opens RevenantAgent.exe and types the code; the server then signs that PC's own
 * certificate. No certificate or key is ever downloaded from a page, only in exchange for a valid,
 * short-lived code. See docs/two-machine-setup.md.
 *
 * A code is for a new PC, or for one in the list: whoever uses that one becomes the listed PC, with
 * its history and backups. A PC that still has its old certificate does not need it, because it
 * proves by itself which one it is.
 */
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { auth, endpointLabel, isConnected, type Endpoint, type EnrollCode, type EnrollCodeRow, type EnrollInfo } from '../../api'
import { useConsole } from '../../console'
import { Answer, Pane, Table, Word } from '../ui'

export interface Codes {
  codes: EnrollCodeRow[] | null
  created: EnrollCode | null
  failed: string | null
  busy: boolean
  create: (known?: Endpoint, name?: string, note?: string) => Promise<boolean>
  revoke: (id: string) => Promise<void>
}

export function useCodes(): Codes {
  const { tick } = useConsole()
  const [codes, setCodes] = useState<EnrollCodeRow[] | null>(null)
  const [created, setCreated] = useState<EnrollCode | null>(null)
  const [failed, setFailed] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      setCodes(await auth.enrollCodes())
    } catch (e) {
      setFailed((e as Error).message)
    }
  }, [])
  useEffect(() => {
    void load()
  }, [load, tick])

  const create = async (known?: Endpoint, name = '', note = '') => {
    setBusy(true)
    setFailed(null)
    try {
      setCreated(known ? await auth.createReconnectCode(known.id, note) : await auth.createEnrollCode(name, note))
      await load()
      return true
    } catch (e) {
      setFailed((e as Error).message)
      return false
    } finally {
      setBusy(false)
    }
  }
  const revoke = async (id: string) => {
    setFailed(null)
    try {
      await auth.revokeEnrollCode(id)
      if (created?.id === id) setCreated(null)
      await load()
    } catch (e) {
      setFailed((e as Error).message)
    }
  }
  return { codes, created, failed, busy, create, revoke }
}

const minutes = (seconds: number) => (seconds >= 60 ? `${Math.floor(seconds / 60)} min` : `${Math.max(0, seconds)} s`)

export function AddPc({ codes: { codes, created, failed, busy, create, revoke } }: { codes: Codes }) {
  const { endpoints, session } = useConsole()
  const [info, setInfo] = useState<EnrollInfo | null>(null)
  const [pcId, setPcId] = useState('') // blank: a new PC
  const [name, setName] = useState('')
  const [note, setNote] = useState('')
  const byName = [...endpoints].sort((a, b) => endpointLabel(a).localeCompare(endpointLabel(b)))
  const pc = endpoints.find((ep) => String(ep.id) === pcId)
  useEffect(() => {
    auth.enrollInfo().then(setInfo).catch(() => setInfo(null))
  }, [])

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!(await create(pc, name.trim(), note.trim()))) return
    setPcId('')
    setName('')
    setNote('')
  }

  return (
    <>
      <Pane
        title="Add a PC"
        span={12}
        under={
          info && !info.download_available
            ? 'Build the downloadable agent first: run “tasks.ps1 agent-download”, then restart Revenant.'
            : 'Create a code, then type it into RevenantAgent.exe on that PC.'
        }
        side={
          info?.download_available && (
            <a href={info.download_url ?? '#'} download>
              Download the agent
            </a>
          )
        }
      >
        {!session.from_host ? (
          <p className="banner" role="note">
            Codes can be created only on the management server itself. Open this page there.
          </p>
        ) : (
          <form className="form" onSubmit={submit}>
            {endpoints.length > 0 && (
              <label>
                This code is for
                <select className="field" value={pc ? pcId : ''} onChange={(e) => setPcId(e.target.value)}>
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
                  className="field"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="agent-pc02"
                  pattern="[A-Za-z0-9._\-]{3,64}"
                  title="3 to 64 letters, digits, dots, dashes or underscores; blank for an automatic name"
                  autoComplete="off"
                />
              </label>
            )}
            <label>
              Note (optional)
              <input className="field" value={note} onChange={(e) => setNote(e.target.value)} placeholder="lab PC by the window" maxLength={120} autoComplete="off" />
            </label>
            <button className="btn go" type="submit" disabled={busy}>
              Create a code
            </button>
            {endpoints.length > 0 && (
              <p className="soft">
                {pc
                  ? `The PC that uses this code becomes ${endpointLabel(pc)} and keeps its history and backups. ` +
                    'If that PC is still connected, its present connection ends then.'
                  : 'A PC that was connected before is recognized by itself and keeps its history and backups. ' +
                    'Choose it here only if Windows was installed anew or the agent’s folder is gone.'}
              </p>
            )}
          </form>
        )}
        {failed && <Answer failed>{failed}</Answer>}
        {created && <NewCode code={created} again={endpoints.find((ep) => ep.id === created.endpoint_id)} />}
      </Pane>
      {codes && codes.length > 0 && (
        <Pane title="Codes made lately">
          <Table heads={['For', 'Note', 'State', 'Good for', '']}>
            {codes.map((c) => (
              <tr key={c.id}>
                <th scope="row">
                  {c.common_name}
                  {c.endpoint_id !== null && <span className="soft">, connects it again</span>}
                </th>
                <td>{c.label}</td>
                <td>
                  <Word of={{ active: { tone: 'good', text: 'Not used yet' } as const, used: { tone: 'soft', text: 'Used' } as const, expired: { tone: 'soft', text: 'Expired' } as const }[c.state]} />
                </td>
                <td>{c.state === 'active' ? minutes(c.expires_in_seconds) : ''}</td>
                <td>
                  {c.state === 'active' && session.from_host && (
                    <button type="button" className="btn danger" onClick={() => void revoke(c.id)} aria-label={`Revoke the code for ${c.common_name}`}>
                      Revoke
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </Table>
        </Pane>
      )}
    </>
  )
}

function NewCode({ code, again }: { code: EnrollCode; again?: Endpoint }) {
  const box = useRef<HTMLDivElement>(null)
  // It may have been asked for further up, so the code can appear outside the window.
  useEffect(() => box.current?.scrollIntoView?.({ block: 'nearest' }), [code])
  return (
    <div className="code-box" role="status" ref={box}>
      <p>
        The code {again ? 'to connect' : 'for'} <b>{again ? endpointLabel(again) : code.common_name}</b>
        {again && ' again'}. It works once, within {minutes(code.expires_in_seconds)}, and is shown only now:
      </p>
      <code className="code-big">{code.code}</code>
      <ol className="steps">
        <li>
          On the PC, open <b>{code.server_url}</b> in a browser, choose <i>Download the agent</i> and extract the folder (for example to{' '}
          <code>C:\Revenant</code>).{again && ' Skip this when the agent is still on the PC.'}
        </li>
        <li>
          Open <b>RevenantAgent.exe</b> in that folder. It finds this server by itself.
          {again && (
            <>
              {' '}
              If it shows the status instead of asking for a code, press <i>Connect again</i>, or <i>Connect to a different server</i> while that button is
              not there.
            </>
          )}
        </li>
        <li>
          Type the code above and press <i>Connect and start protection</i>.
        </li>
      </ol>
      <details>
        <summary>With a terminal instead</summary>
        <code>{code.command}</code>
      </details>
    </div>
  )
}
