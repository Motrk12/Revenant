/** The menu's line icons. They only decorate: the word next to each carries the meaning. */
const PATHS = {
  home: 'M3 11 12 4l9 7v9h-6v-6H9v6H3z',
  incident: 'M12 3 2.5 20h19zM12 10v4M12 17v.5',
  target: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z',
  pc: 'M3 4h18v12H3zM9 20h6M12 16v4',
  file: 'M6 3h8l4 4v14H6zM14 3v4h4',
  network: 'M12 5v5M5 19v-4h14v4M12 10v5M10 2h4v3h-4zM3 19h4v3H3zM17 19h4v3h-4z',
  rules: 'M4 7h9M17 7h3M4 17h3M11 17h9M15 4v6M9 14v6',
  program: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
  log: 'M5 4h14v16H5zM8 9h8M8 13h8M8 17h5',
  report: 'M6 3h12v18H6zM9 8h6M9 12h6M9 16h3',
  server: 'M4 4h16v7H4zM4 13h16v7H4zM7.5 7.5v.1M7.5 16.5v.1',
  settings:
    'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M18.4 5.6l-2.1 2.1M7.7 16.3l-2.1 2.1',
  search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM16 16l5 5',
} as const

export type IconName = keyof typeof PATHS

export function Icon({ name, size = 20 }: { name: IconName; size?: number }) {
  return (
    <svg
      viewBox="0 0 24 24"
      width={size}
      height={size}
      fill="none"
      stroke="currentColor"
      strokeWidth={1.7}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
      style={{ flex: 'none' }}
    >
      <path d={PATHS[name]} />
    </svg>
  )
}
