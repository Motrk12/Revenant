/** The console's addresses: `#/incident/46`, `#/files?q=budget`. */
import type { IconName } from './components/Icons'

export interface MenuItem {
  page: string
  name: string
  icon: IconName
}

export const MENU: { group: string; items: MenuItem[] }[] = [
  { group: '', items: [{ page: 'overview', name: 'Overview', icon: 'home' }] },
  {
    group: 'Attacks',
    items: [
      { page: 'incidents', name: 'Incidents', icon: 'incident' },
      { page: 'attack-types', name: 'Attack types', icon: 'target' },
    ],
  },
  {
    group: 'Protection',
    items: [
      { page: 'pcs', name: 'PCs', icon: 'pc' },
      { page: 'files', name: 'Files and backups', icon: 'file' },
      { page: 'network', name: 'Network', icon: 'network' },
    ],
  },
  {
    group: 'Response',
    items: [
      { page: 'rules', name: 'Rules', icon: 'rules' },
      { page: 'programs', name: 'Programs', icon: 'program' },
    ],
  },
  {
    group: 'Records',
    items: [
      { page: 'log', name: 'Log', icon: 'log' },
      { page: 'reports', name: 'Reports', icon: 'report' },
    ],
  },
  {
    group: 'System',
    items: [
      { page: 'server', name: 'Server', icon: 'server' },
      { page: 'settings', name: 'Settings', icon: 'settings' },
    ],
  },
]

const PAGES = new Set([...MENU.flatMap((g) => g.items.map((i) => i.page)), 'incident', 'wall'])

/** The addresses of the console before this one, for bookmarks. */
const MOVED: Record<string, string> = {
  'dash-status': 'overview',
  'dash-security': 'attack-types',
  'dash-telemetry': 'overview',
  'tv-threats': 'attack-types',
  'tv-endpoints': 'pcs',
  history: 'incidents',
  'policy-mode': 'rules',
  'policy-table': 'rules',
  firewall: 'network',
  'recovery-jobs': 'files',
  vault: 'files',
  'log-detections': 'log/detections',
  'log-events': 'log/reports',
  'log-commands': 'log/commands',
  'log-audit': 'log',
  'sys-status': 'server',
  'sys-diagnostics': 'server',
  'sys-accounts': 'pcs',
}

export interface Route {
  page: string
  /** What follows the page: the number of an incident or a PC, or a tab. */
  part: string
  search: string
  /** The number of the PC a list is about. */
  pc: string
}

export function readRoute(hash: string): Route {
  const [path, query = ''] = hash.replace(/^#\/?/, '').split('?')
  const [page, part = ''] = (MOVED[path] ?? path).split('/')
  if (!PAGES.has(page)) return { page: 'overview', part: '', search: '', pc: '' }
  const asked = new URLSearchParams(query)
  return { page, part, search: asked.get('q') ?? '', pc: asked.get('pc') ?? '' }
}

export const address = (path: string, q = ''): string => `#/${path}${q ? `?q=${encodeURIComponent(q)}` : ''}`
