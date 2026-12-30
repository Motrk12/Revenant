/** What a person has to decide or look at, most urgent first. Everything else runs by itself. */
import { isConnected, type AppConfig, type Endpoint, type Incident, type OperationalMetrics, type VaultStatus } from './api'
import { ago, bytes, lasting, many, when } from './format'
import { nameOf, pcName, sameComputerName, seesIncoming, silentFor } from './pcs'
import { incidentName, waitingSteps } from './words'

export interface Need {
  id: string
  tone: 'bad' | 'warn'
  title: string
  text: string
  /** Where to go for it: a page address. */
  to?: string
  toLabel?: string
  /** Incidents that wait for a yes or a no. More than one: they are the same thing on the same PC. */
  incidents?: Incident[]
}

export interface Known {
  incidents: Incident[]
  endpoints: Endpoint[]
  config: AppConfig | null
  metrics: OperationalMetrics | null
  vault: VaultStatus | null
}

/** A PC that is switched off for the night is no news. After this long it is worth a look. */
const SILENT_NEWS = 60 * 60
const WARN_BYTES = 2 * 1024 ** 3

/** What is wrong with the vault, or null. Backups stop without a sound when it is down or full. */
export function vaultProblem(v: VaultStatus | null): Need | null {
  if (!v) return null
  const problem = (tone: Need['tone'], title: string, text: string): Need => ({ id: 'vault', tone, title, text, to: '#/files', toLabel: 'Files and backups' })
  if (!v.available) {
    const reason = v.reason ?? 'no answer'
    return problem('bad', 'The vault is not available', `${reason.charAt(0).toUpperCase()}${reason.slice(1)}. Until it is back, nothing is backed up and nothing can be restored.`)
  }
  const free = v.disk_free_bytes
  if (free === undefined) return null
  const reserve = v.min_free_bytes ?? 0
  if (free < reserve) {
    return problem('bad', "The vault's disk is full", `${bytes(free)} free, so new backups are refused. Free up space on the management server, or move the data to a larger disk (Revenant.exe --move-data).`)
  }
  if (free < reserve + WARN_BYTES) {
    return problem('warn', "The vault's disk is nearly full", `${bytes(free)} free. New backups stop at ${bytes(reserve)}.`)
  }
  return null
}

function serverNeeds({ config, metrics, vault }: Known): Need[] {
  const found: Need[] = []
  const add = (id: string, tone: Need['tone'], title: string, text: string, to = '#/server', toLabel = 'Look at the server') => found.push({ id, tone, title, text, to, toLabel })
  const system = config?.system
  if (metrics?.integrity && !metrics.integrity.audit_chain_verified) {
    add('chain', 'bad', 'The log was changed', 'An entry no longer matches the fingerprint in the next one. Somebody edited or deleted a step in the database.', '#/log', 'Open the log')
  }
  if (system) {
    if (!system.database_ok) add('database', 'bad', 'The database does not answer', 'Reports from the PCs cannot be stored.')
    if (system.models_loaded.length === 0) add('models', 'bad', 'No model is loaded', 'Without the models only two simple rules look for attacks.')
    if (!system.signing_key_loaded) add('key', 'bad', 'The signing key is missing', 'Revenant can see attacks, but the PCs accept no command from it.')
    if (!system.mtls_enforced) add('mtls', 'bad', 'PCs are not asked for their certificate', 'Anyone who reaches this server can claim to be a PC (REVENANT_DEV_TRUST_CN_HEADER). Switch it off outside of development.')
    if (!system.operator_auth_enabled) add('open', 'warn', 'This console is open to everybody', 'Anyone on the network can change the mode. Set an operator token.')
  }
  const vaultNeed = vaultProblem(vault)
  if (vaultNeed) found.push(vaultNeed)
  return found
}

function decisions({ incidents, endpoints }: Known): Need[] {
  const groups = new Map<string, Incident[]>()
  for (const i of incidents.filter((one) => one.actions_awaiting_approval > 0)) {
    const key = `${i.endpoint_id}/${incidentName(i)}`
    groups.set(key, [...(groups.get(key) ?? []), i])
  }
  return [...groups.entries()].map(([key, group]) => {
    const [newest] = group
    const oldest = group[group.length - 1]
    const what = incidentName(newest)
    const pc = nameOf(newest.endpoint_id, endpoints)
    return {
      id: `decide/${key}`,
      tone: 'warn',
      title: group.length === 1 ? `${what} on ${pc}: may Revenant act?` : `${many(group.length, 'incident')} wait for you: ${what.toLowerCase()} on ${pc}`,
      text:
        group.length === 1
          ? `Noticed ${ago(newest.opened_at)}. With your yes: ${waitingSteps(newest).join(', ').toLowerCase()}.`
          : `The first is from ${when(oldest.opened_at)}, the last from ${when(newest.opened_at)}. They can be closed together.`,
      to: group.length === 1 ? `#/incident/${newest.id}` : '#/incidents',
      toLabel: group.length === 1 ? 'See the incident' : 'Look at them',
      incidents: group,
    }
  })
}

function pcNeeds({ endpoints }: Known, now: number): Need[] {
  const found: Need[] = []
  const twins = sameComputerName(endpoints)
  const old = new Set<number>()
  for (const group of twins) {
    // Reported last: the entry in use. The others are left from an earlier set-up.
    const [inUse, ...rest] = [...group].sort((a, b) => (b.last_seen ?? '').localeCompare(a.last_seen ?? ''))
    const left = rest.filter((pc) => silentFor(pc, now) !== null)
    if (left.length === 0) continue
    left.forEach((pc) => old.add(pc.id))
    found.push({
      id: `twice/${inUse.hostname}`, tone: 'warn',
      title: `${inUse.hostname} is in the list ${group.length === 2 ? 'twice' : `${group.length} times`}`,
      text: `If that is one PC that was connected more than once, disconnect ${left.map((pc) => pc.client_cn ?? pc.hostname).join(', ')}. ${left.length === 1 ? 'It was' : 'They were'} last heard from ${ago(left[0].last_seen, now)}.`,
      to: `#/pcs/${left[0].id}`, toLabel: 'Look at the PC',
    })
  }
  for (const pc of endpoints) {
    if (!isConnected(pc) || old.has(pc.id)) continue
    const name = pcName(pc, endpoints)
    const need = (id: string, tone: Need['tone'], title: string, text: string, toLabel = 'Look at the PC') => found.push({ id: `${id}/${pc.id}`, tone, title, text, to: `#/pcs/${pc.id}`, toLabel })
    const silent = silentFor(pc, now)
    if (silent !== null && silent > SILENT_NEWS) {
      need('silent', 'bad', silent === Infinity ? `${name} has never reported` : `${name} has been silent for ${lasting(silent)}`,
        silent === Infinity ? 'It was connected, but its agent sent nothing.' : `Nothing on it is watched or backed up since ${when(pc.last_seen)}.`)
      continue // the rest is about an agent that runs
    }
    if (pc.backup?.problem) need('backup', 'bad', `Backups of ${name} are stuck`, `${pc.backup.problem.charAt(0).toUpperCase()}${pc.backup.problem.slice(1)}.`)
    if (pc.agent_version && !seesIncoming(pc)) {
      need('agent', 'warn', `${name} cannot see attacks coming in`, `Its agent is ${pc.agent_version}. From 0.3.1 on it sees traffic in both directions.`, 'How to update')
    } else if (!pc.own_vault_key && pc.agent_version) {
      need('vault-key', 'warn', `${name} still uses the old backup key`, 'All PCs shared it in earlier versions. Update the agent there, and the PC gets a key of its own.', 'How to update')
    }
  }
  return found
}

export function needsYou(known: Known, now: number = Date.now()): Need[] {
  const all = [...serverNeeds(known), ...decisions(known), ...pcNeeds(known, now)]
  // Decisions first: something waits. Then what is broken, then what could be better.
  const rank = (need: Need) => (need.incidents ? 0 : need.tone === 'bad' ? 1 : 2)
  return all.sort((a, b) => rank(a) - rank(b))
}
