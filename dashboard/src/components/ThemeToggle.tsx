/** Sun / moon button that switches between the light and dark console themes. */
import { setTheme, useTheme } from '../theme'
import { Icon } from './Icons'

export function ThemeToggle({ className = 'fx-icon-btn fx-top-btn' }: { className?: string }) {
  const theme = useTheme()
  const next = theme === 'dark' ? 'light' : 'dark'
  return (
    <button
      type="button"
      className={className}
      onClick={() => setTheme(next)}
      title={`Switch to ${next} mode`}
      aria-label={`Switch to ${next} mode`}
    >
      {theme === 'dark' ? <Icon.sun /> : <Icon.moon />}
    </button>
  )
}
