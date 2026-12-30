/** What surrounds every page: the menu at the side, and the title with the search at the top. */
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { isConnected, type Endpoint } from '../api'
import { useConsole } from '../console'
import { day, n } from '../format'
import { needsYou, vaultProblem } from '../needs'
import { nameOf, pcName, reports } from '../pcs'
import { MENU, address } from '../routes'
import { MODES, incidentName } from '../words'
import { Icon } from './Icons'
import { LogoMark } from './Logo'
import { ThemeToggle } from './ThemeToggle'

function protecting(pcs: Endpoint[]): string {
  const connected = pcs.filter(isConnected)
  const heard = connected.filter((pc) => reports(pc)).length
  if (connected.length === 0) return 'No PC is connected'
  if (connected.length === 1) return heard ? `Protecting ${connected[0].hostname}` : `${connected[0].hostname} is silent`
  return heard === connected.length ? `Protecting ${heard} PCs` : `Protecting ${heard} of ${connected.length} PCs`
}

export function SideMenu({ page }: { page: string }) {
  const { endpoints, incidents, config, metrics, vault, session, signOut } = useConsole()
  const [open, setOpen] = useState(false)
  useEffect(() => setOpen(false), [page])
  const counts: Record<string, number> = {
    incidents: incidents.filter((i) => i.actions_awaiting_approval > 0).length,
    pcs: needsYou({ endpoints, incidents: [], config: null, metrics: null, vault: null }).length,
    files: vaultProblem(vault) ? 1 : 0,
    log: metrics?.integrity && !metrics.integrity.audit_chain_verified ? 1 : 0,
  }
  const cls = open ? ' open' : ''
  const on = page === 'incident' ? 'incidents' : page
  return (
    <div className="side">
      <div className="brand">
        <LogoMark size={26} eyes="var(--bg)" />
        Revenant
        <button type="button" className="btn" aria-expanded={open} onClick={() => setOpen(!open)}>
          Menu
        </button>
      </div>
      <nav className={`menu${cls}`} aria-label="Main">
        {MENU.map(({ group, items }) => [
          group && <p key={group}>{group}</p>,
          ...items.map((item) => (
            <a key={item.page} href={address(item.page)} aria-current={on === item.page ? 'page' : undefined}>
              <Icon name={item.icon} />
              {item.name}
              {counts[item.page] ? (
                <span className="count" aria-label={`${counts[item.page]} to look at`}>
                  {n(counts[item.page])}
                </span>
              ) : null}
            </a>
          )),
        ])}
      </nav>
      <div className={`menu-foot stack small${cls}`}>
        <p className="soft">
          {config && protecting(endpoints)}
          {config && (
            <>
              <br />
              Version {config.system.version}
            </>
          )}
        </p>
        {session.auth_required && (
          <button type="button" className="btn" onClick={signOut}>
            Sign out
          </button>
        )}
      </div>
    </div>
  )
}

interface Hit {
  to: string
  text: string
  kind: string
}

/** Finds pages, PCs and incidents at once, and hands the rest to the pages that can look it up. */
function Search() {
  const { endpoints, incidents } = useConsole()
  const [typed, setTyped] = useState('')
  const box = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const outside = (e: Event) => {
      if (!box.current?.contains(e.target as Node)) setTyped('')
    }
    document.addEventListener('mousedown', outside)
    document.addEventListener('focusin', outside)
    return () => {
      document.removeEventListener('mousedown', outside)
      document.removeEventListener('focusin', outside)
    }
  }, [])

  const hits = useMemo<Hit[]>(() => {
    const words = typed.trim()
    const q = words.toLowerCase()
    if (!q) return []
    const has = (...texts: (string | null | undefined)[]) => texts.some((t) => t?.toLowerCase().includes(q))
    return [
      ...MENU.flatMap((g) => g.items)
        .filter((i) => has(i.name))
        .map((i) => ({ to: address(i.page), text: i.name, kind: 'Page' })),
      ...endpoints
        .filter((pc) => has(pc.hostname, pc.client_cn))
        .slice(0, 4)
        .map((pc) => ({ to: address(`pcs/${pc.id}`), text: pcName(pc, endpoints), kind: 'PC' })),
      ...incidents
        .filter((i) => has(incidentName(i), i.source_ip, i.program, `incident ${i.id}`))
        .slice(0, 4)
        .map((i) => ({ to: address(`incident/${i.id}`), text: `${incidentName(i)} on ${nameOf(i.endpoint_id, endpoints)}, ${day(i.opened_at)}`, kind: 'Incident' })),
      { to: address('files', words), text: `Files with “${words}” in the name`, kind: 'Backups' },
      { to: address('log', words), text: `Log entries with “${words}”`, kind: 'Log' },
    ]
  }, [typed, endpoints, incidents])

  return (
    <div className="search" role="search" ref={box} onKeyDown={(e) => e.key === 'Escape' && setTyped('')}>
      <label>
        <Icon name="search" size={18} />
        <input
          type="text"
          aria-label="Search"
          placeholder="PC, incident, file, address"
          autoComplete="off"
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && hits[0]) {
              location.hash = hits[0].to
              setTyped('')
            }
          }}
        />
      </label>
      {hits.length > 0 && (
        <div className="found">
          {hits.map((hit) => (
            <a key={hit.to + hit.kind} href={hit.to} onClick={() => setTyped('')}>
              <span className="soft small">{hit.kind}</span> {hit.text}
            </a>
          ))}
        </div>
      )}
    </div>
  )
}

export function Page({
  title,
  under,
  extra,
  needsListed = false,
  children,
}: {
  title: string
  under?: ReactNode
  extra?: ReactNode
  /** This page lists what needs attention itself, so the vault gets no banner on top of it. */
  needsListed?: boolean
  children: ReactNode
}) {
  const { mode, config, offline, outdated, vault } = useConsole()
  useEffect(() => {
    document.title = title === 'Revenant' ? title : `${title} - Revenant`
  }, [title])
  const vaultNeed = offline || needsListed ? null : vaultProblem(vault)
  return (
    <main className="main">
      <header className="top">
        <div className="top-title">
          <h1>{title}</h1>
          {under && <p className="soft">{under}</p>}
        </div>
        {extra}
        <Search />
        {config && (
          <a className="btn" href={address('rules')} aria-label={`Mode: ${MODES[mode]?.name ?? mode}`}>
            {MODES[mode]?.name ?? mode}
          </a>
        )}
        <ThemeToggle />
      </header>
      {offline && (
        <p className="banner bad-banner" role="alert">
          The server does not answer. What you see is the last it said. Check that Revenant is running on the management server.
        </p>
      )}
      {outdated && !offline && (
        <p className="banner row no-print" role="status">
          <span className="grow">There is a newer version of this console.</span>
          <button type="button" className="btn" onClick={() => location.reload()}>
            Load it
          </button>
        </p>
      )}
      {vaultNeed && (
        <p className={vaultNeed.tone === 'bad' ? 'banner bad-banner' : 'banner'} role="alert">
          <b>{vaultNeed.title}.</b> {vaultNeed.text}
        </p>
      )}
      {children}
    </main>
  )
}
