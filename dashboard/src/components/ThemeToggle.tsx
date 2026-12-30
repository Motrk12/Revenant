/** Switches between the light and the dark look. */
import { setTheme, useTheme } from '../theme'

export function ThemeToggle() {
  const next = useTheme() === 'dark' ? 'light' : 'dark'
  return (
    <button type="button" className="btn" onClick={() => setTheme(next)} aria-label={`Switch to the ${next} look`}>
      {next === 'light' ? 'Light' : 'Dark'}
    </button>
  )
}
