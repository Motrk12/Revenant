/** The first page: what needs a decision, what happens today, and whether everything is protected. */
import { api, isConnected } from '../../api'
import { useApi, useConsole } from '../../console'
import { ago, bytes, lasting, longDate, many, n, percent } from '../../format'
import { nameOf, pcName, reports } from '../../pcs'
import { address } from '../../routes'
import { MODES, situation } from '../../words'
import { Coverage, needFirst } from '../Coverage'
import { IncidentTable } from '../IncidentTable'
import { Needs } from '../Needs'
import { Page } from '../Shell'
import { Today } from '../Today'
import { Trend } from '../Trend'
import { Empty, Facts, Meter, Pane, Word } from '../ui'

const FEW = 6

export function useHeld() {
  const { slowTick } = useConsole()
  return useApi(() => api.vaultInventory({ limit: 1 }), [slowTick])
}

export function Overview() {
  const { endpoints, incidents, warnings, mode, config, metrics, vault, slowTick } = useConsole()
  const { data: held } = useHeld()
  const { data: server } = useApi(() => api.systemStatus(), [slowTick])
  const connected = endpoints.filter(isConnected)
  const newest = held?.by_pc.map((pc) => pc.last_ts ?? '').sort().at(-1)
  const blocked = new Set(incidents.filter((i) => i.steps.block_ip?.ok).map((i) => i.source_ip))
  const cutOff = endpoints.filter((pc) => pc.status === 'quarantined')
  const waiting = incidents.reduce((sum, i) => sum + i.actions_awaiting_approval, 0)
  const total = vault?.disk_total_bytes
  const free = vault?.disk_free_bytes
  const chain = metrics?.integrity
  const models = config?.system.models_loaded.length ?? 0

  return (
    <Page
      title="Overview"
      under={
        <>
          {longDate()}. <Word of={situation(incidents, warnings, connected.filter((pc) => reports(pc)).length, (id) => nameOf(id, endpoints))} />
        </>
      }
      needsListed
      extra={
        <a className="btn" href={address('wall')}>
          Wall view
        </a>
      }
    >
      <div className="grid">
        <Pane title="Needs you">
          <Needs />
        </Pane>
        <Pane title="Today" side={<span className="soft">Files changed on each PC. Press a mark to read about it.</span>}>
          <Today />
        </Pane>
        <Pane title="Protection" span={8} side={<a href={address('pcs')}>All PCs</a>}>
          <Coverage pcs={needFirst(connected).slice(0, FEW)} held={held?.by_pc} />
          {connected.length > FEW && <p className="soft">{connected.length - FEW} more PCs, none of them more urgent than these.</p>}
        </Pane>
        <Pane title="Recovery" span={4} side={<a href={address('files')}>Files and backups</a>}>
          <p className="big">{held ? `${many(held.files, 'file')} can be restored` : 'Loading'}</p>
          <div className="stack" style={{ marginTop: 12 }}>
            <Facts
              rows={[
                ['Last backup', newest ? ago(newest) : 'None yet'],
                ['Versions kept', held ? n(held.versions) : 'Loading'],
                ['Restored and compared', metrics ? `${n(metrics.recovery.files_hash_verified)} of ${n(metrics.recovery.files_total)}` : 'Not known'],
                ['Space for backups', free === undefined ? 'Not known' : `${bytes(free)} free`],
              ]}
            />
            {total && free !== undefined ? <Meter share={(total - free) / total} /> : null}
          </div>
        </Pane>
        <Pane title="Latest incidents" span={8} side={<a href={address('incidents')}>All incidents</a>}>
          {incidents.length === 0 ? <Empty>There has been none.</Empty> : <IncidentTable incidents={incidents.slice(0, 5)} />}
        </Pane>
        <Pane title="Last 14 days" span={4} side={<a href={address('attack-types')}>Attack types</a>}>
          <Trend />
        </Pane>
        <Pane title="Response" span={4} side={<a href={address('rules')}>Rules</a>}>
          <Facts
            rows={[
              ['Mode', MODES[mode]?.name ?? mode],
              ['Steps that wait for you', waiting ? <span className="warn">{n(waiting)}</span> : 'None'],
              ['Blocked addresses', blocked.size || 'None'],
              ['PCs cut off', cutOff.length ? cutOff.map((pc) => pcName(pc, endpoints)).join(', ') : 'None'],
              ['Done without asking', metrics && metrics.response.actions_total ? percent(metrics.response.autonomy_rate) : 'Nothing yet'],
            ]}
          />
        </Pane>
        <Pane title="Records" span={4} side={<a href={address('log')}>Log</a>}>
          <Facts
            rows={[
              ['Entries', chain ? n(chain.audit_entries) : 'Not known'],
              ['Chain', chain ? <Word of={chain.audit_chain_verified ? { tone: 'good', text: 'Unbroken' } : { tone: 'bad', text: 'Broken' }} /> : 'Not known'],
              ['Checked', metrics ? ago(metrics.generated_at) : 'Not yet'],
            ]}
          />
        </Pane>
        <Pane title="Server" span={4} side={<a href={address('server')}>Server</a>}>
          <Facts
            rows={[
              ['Models', models ? `${models} loaded` : <span className="bad">None loaded</span>],
              ['Processor', server?.cpu_percent == null ? 'Not known' : `${Math.round(server.cpu_percent)}%`],
              ['Memory', server?.memory ? `${Math.round(server.memory.percent)}%` : 'Not known'],
              ['Running for', server ? lasting(server.uptime_seconds) : 'Not known'],
            ]}
          />
        </Pane>
      </div>
    </Page>
  )
}
