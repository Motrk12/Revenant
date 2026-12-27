/** Console chrome in the style of a firewall appliance: a dark, collapsible navigation tree on the
 *  left and a top bar with the breadcrumb, a menu search, the notification bell, the response mode,
 *  the link state and the administrator menu. */
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import type { Alert, Incident, Mode } from '../api'
import { Icon } from './Icons'
import { Led, severityLevel } from './Appliance'
import { LogoMark } from './Logo'
import { ThemeToggle } from './ThemeToggle'
import { ago } from './Widget'

export type Page =
  | 'dash-status'
  | 'dash-security'
  | 'dash-telemetry'
  | 'tv-threats'
  | 'tv-endpoints'
  | 'incidents'
  | 'history'
  | 'policy-mode'
  | 'policy-table'
  | 'firewall'
  | 'recovery-jobs'
  | 'vault'
  | 'log-detections'
  | 'log-events'
  | 'log-commands'
  | 'log-audit'
  | 'sys-status'
  | 'sys-diagnostics'
  | 'sys-accounts'

export interface NavGroup {
  id: string
  label: string
  icon: () => ReactNode
  items: { id: Page; label: string }[]
}

export const NAV: NavGroup[] = [
  {
    id: 'dashboard',
    label: 'Dashboard',
    icon: Icon.dashboard,
    items: [
      { id: 'dash-status', label: 'Status' },
      { id: 'dash-security', label: 'Security' },
      { id: 'dash-telemetry', label: 'Telemetry' },
    ],
  },
  {
    id: 'threatview',
    label: 'Threat View',
    icon: Icon.threat,
    items: [
      { id: 'tv-threats', label: 'Top threats' },
      { id: 'tv-endpoints', label: 'Top endpoints' },
    ],
  },
  {
    id: 'incidents',
    label: 'Incidents',
    icon: Icon.incident,
    items: [
      { id: 'incidents', label: 'Active' },
      { id: 'history', label: 'History' },
    ],
  },
  {
    id: 'policy',
    label: 'Policy & Objects',
    icon: Icon.policy,
    items: [
      { id: 'policy-mode', label: 'Response policy' },
      { id: 'policy-table', label: 'Policy table' },
    ],
  },
  {
    id: 'firewall',
    label: 'Firewall',
    icon: Icon.firewall,
    items: [{ id: 'firewall', label: 'Blocked sources' }],
  },
  {
    id: 'recovery',
    label: 'Recovery',
    icon: Icon.recovery,
    items: [
      { id: 'recovery-jobs', label: 'Recovery jobs' },
      { id: 'vault', label: 'Vault inventory' },
    ],
  },
  {
    id: 'log',
    label: 'Log & Report',
    icon: Icon.log,
    items: [
      { id: 'log-detections', label: 'Detections' },
      { id: 'log-events', label: 'Endpoint events' },
      { id: 'log-commands', label: 'Command log' },
      { id: 'log-audit', label: 'Audit trail' },
    ],
  },
  {
    id: 'system',
    label: 'System',
    icon: Icon.system,
    items: [
      { id: 'sys-status', label: 'Status' },
      { id: 'sys-diagnostics', label: 'Diagnostics' },
      { id: 'sys-accounts', label: 'Endpoints' },
    ],
  },
]

export function groupOf(page: Page): NavGroup {
  return NAV.find((g) => g.items.some((i) => i.id === page)) ?? NAV[0]
}
export function labelOf(page: Page): string {
  return groupOf(page).items.find((i) => i.id === page)?.label ?? page
}

export function Sidebar({
  page,
  onNavigate,
  collapsed,
  host,
  version,
}: {
  page: Page
  onNavigate: (p: Page) => void
  collapsed: boolean
  host: string
  version: string
}) {
  const current = groupOf(page).id
  const [open, setOpen] = useState<Record<string, boolean>>({ [current]: true })
  useEffect(() => setOpen((o) => ({ ...o, [current]: true })), [current])

  return (
    <aside className={`fx-side ${collapsed ? 'collapsed' : ''}`} aria-label="Main menu">
      <div className="fx-logo">
        <span className="fx-logo-mark" aria-hidden="true">
          <LogoMark size={30} />
        </span>
        {!collapsed && (
          <span className="fx-logo-text">
            <b>REVENANT</b>
            <small>Security Appliance</small>
          </span>
        )}
      </div>
      {!collapsed && (
        <div className="fx-hostcard">
          <span className="mono">{host || '—'}</span>
          <span className="fx-hostcard-ver">v{version}</span>
        </div>
      )}
      <nav className="fx-tree">
        {NAV.map((g) => {
          const isOpen = !!open[g.id] && !collapsed
          const active = g.id === current
          return (
            <div key={g.id} className={`fx-tree-group ${active ? 'active' : ''}`}>
              <button
                className="fx-tree-head"
                aria-expanded={isOpen}
                title={collapsed ? g.label : undefined}
                onClick={() =>
                  collapsed ? onNavigate(g.items[0].id) : setOpen((o) => ({ ...o, [g.id]: !o[g.id] }))
                }
              >
                <span className="fx-tree-icon">{g.icon()}</span>
                {!collapsed && <span className="fx-tree-label">{g.label}</span>}
                {!collapsed && (
                  <span className={`fx-tree-chev ${isOpen ? 'open' : ''}`}>
                    <Icon.chevron />
                  </span>
                )}
              </button>
              {isOpen && (
                <div className="fx-tree-items">
                  {g.items.map((item) => (
                    <button
                      key={item.id}
                      className={page === item.id ? 'active' : ''}
                      aria-current={page === item.id ? 'page' : undefined}
                      onClick={() => onNavigate(item.id)}
                    >
                      {item.label}
                    </button>
                  ))}
                </div>
              )}
            </div>
          )
        })}
      </nav>
    </aside>
  )
}

const MODE_LABEL: Record<Mode, string> = {
  autonomous: 'Autonomous',
  semi_auto: 'Semi-automatic',
  manual: 'Manual',
}

function useOutside(ref: React.RefObject<HTMLElement | null>, onOutside: () => void) {
  useEffect(() => {
    const h = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) onOutside()
    }
    document.addEventListener('mousedown', h)
    return () => document.removeEventListener('mousedown', h)
  }, [ref, onOutside])
}

export function TopBar({
  page,
  onNavigate,
  onToggleSidebar,
  mode,
  connection,
  pending,
  alerts,
  onSignOut,
  authRequired,
}: {
  page: Page
  onNavigate: (p: Page) => void
  onToggleSidebar: () => void
  mode: Mode
  connection: 'connecting' | 'online' | 'offline'
  pending: Incident[]
  alerts: Alert[]
  onSignOut: () => void
  authRequired: boolean
}) {
  const [query, setQuery] = useState('')
  const [bellOpen, setBellOpen] = useState(false)
  const [userOpen, setUserOpen] = useState(false)
  const bellRef = useRef<HTMLDivElement>(null)
  const userRef = useRef<HTMLDivElement>(null)
  const searchRef = useRef<HTMLDivElement>(null)
  useOutside(bellRef, () => setBellOpen(false))
  useOutside(userRef, () => setUserOpen(false))
  useOutside(searchRef, () => setQuery(''))

  const matches = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return []
    return NAV.flatMap((g) =>
      g.items
        .filter((i) => i.label.toLowerCase().includes(q) || g.label.toLowerCase().includes(q))
        .map((i) => ({ ...i, group: g.label })),
    ).slice(0, 8)
  }, [query])

  // Recent serious alerts: anything high or critical in the last 24 hours that nobody closed.
  const serious = alerts
    .filter((a) => !a.acknowledged && (a.severity === 'critical' || a.severity === 'high') && Date.now() - new Date(a.created_at).getTime() < 86_400_000)
    .slice(0, 6)
  const count = pending.length + serious.length

  const go = (p: Page) => {
    onNavigate(p)
    setQuery('')
    setBellOpen(false)
  }

  return (
    <header className="fx-top">
      <button className="fx-icon-btn fx-top-btn" onClick={onToggleSidebar} aria-label="Toggle menu">
        <Icon.menu />
      </button>
      <div className="fx-crumb" aria-label="Breadcrumb">
        <span>{groupOf(page).label}</span>
        <Icon.chevron />
        <b>{labelOf(page)}</b>
      </div>
      <span className="fx-top-spacer" />

      <div className="fx-search" ref={searchRef}>
        <Icon.search />
        <input
          type="text"
          placeholder="Search menu"
          aria-label="Search menu"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && matches[0]) go(matches[0].id)
            if (e.key === 'Escape') setQuery('')
          }}
        />
        {matches.length > 0 && (
          <ul className="fx-pop fx-search-results" role="listbox">
            {matches.map((m) => (
              <li key={m.id}>
                <button onClick={() => go(m.id)}>
                  <span className="fx-pop-dim">{m.group} ›</span> {m.label}
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>

      <button className="fx-mode-pill" onClick={() => go('policy-mode')} title="Response mode">
        <span className="fx-pop-dim">mode</span> {MODE_LABEL[mode] ?? mode}
      </button>

      <span className="fx-top-item">
        <Led level={connection === 'online' ? 'ok' : connection === 'offline' ? 'bad' : 'warn'}>{connection}</Led>
      </span>

      <ThemeToggle />

      <div className="fx-top-menu" ref={bellRef}>
        <button
          className="fx-icon-btn fx-top-btn"
          aria-label={`Notifications: ${count}`}
          onClick={() => setBellOpen((o) => !o)}
        >
          <Icon.bell />
          {count > 0 && <span className="fx-badge">{count}</span>}
        </button>
        {bellOpen && (
          <div className="fx-pop fx-notifications">
            <div className="fx-pop-head">Notifications</div>
            {count === 0 && <div className="fx-pop-empty">Nothing needs attention.</div>}
            {pending.map((i) => (
              <button key={`p${i.id}`} className="fx-pop-row" onClick={() => go('policy-mode')}>
                <Led level="warn">approval</Led>
                <span>
                  #{i.id} {i.title} — {i.actions_awaiting_approval} held
                </span>
              </button>
            ))}
            {serious.map((a) => (
              <button key={`a${a.id}`} className="fx-pop-row" onClick={() => go('log-detections')}>
                <Led level={severityLevel(a.severity)}>{a.severity}</Led>
                <span>
                  {a.verdict}
                  {a.technique ? ` · ${a.technique}` : ''} — {ago(a.created_at)}
                </span>
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="fx-top-menu" ref={userRef}>
        <button className="fx-user" onClick={() => setUserOpen((o) => !o)} aria-label="Administrator menu">
          <Icon.user />
          <span>admin</span>
        </button>
        {userOpen && <AdminMenu authRequired={authRequired} onSignOut={onSignOut} onClose={() => setUserOpen(false)} />}
      </div>
    </header>
  )
}

function AdminMenu({
  authRequired,
  onSignOut,
  onClose,
}: {
  authRequired: boolean
  onSignOut: () => void
  onClose: () => void
}) {
  return (
    <div className="fx-pop fx-admin">
      <div className="fx-pop-head">Network admin</div>
      <div className="fx-admin-row">
        <span className="fx-pop-dim">sign-in</span>
        <span>{authRequired ? 'operator token' : 'off (no operator token set)'}</span>
      </div>
      {authRequired && (
        <button
          className="ap-btn"
          onClick={() => {
            onClose()
            onSignOut()
          }}
        >
          Sign out
        </button>
      )}
      <p className="fx-pop-note">Endpoint accounts: System → Endpoints, on the management server itself.</p>
    </div>
  )
}
