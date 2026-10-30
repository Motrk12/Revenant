/** Light / dark theme.
 *
 * Until the user picks one, the console follows the operating system. Picking one is remembered in
 * this browser. The resolved theme is written to `<html data-theme="light|dark">`, which the
 * stylesheets key their colours on; index.html applies it before the first paint so there is no flash.
 */
import { useEffect, useState } from 'react'

export type Theme = 'light' | 'dark'
const KEY = 'revenant-theme'
const CHANGED = 'revenant:theme'
const darkQuery = () =>
  typeof window !== 'undefined' && typeof window.matchMedia === 'function'
    ? window.matchMedia('(prefers-color-scheme: dark)')
    : null

function stored(): Theme | null {
  try {
    const v = localStorage.getItem(KEY)
    return v === 'light' || v === 'dark' ? v : null
  } catch {
    return null
  }
}

export function currentTheme(): Theme {
  return stored() ?? (darkQuery()?.matches ? 'dark' : 'light')
}

function apply() {
  document.documentElement.dataset.theme = currentTheme()
  window.dispatchEvent(new Event(CHANGED))
}

export function setTheme(theme: Theme) {
  try {
    localStorage.setItem(KEY, theme)
  } catch {
    // storage blocked: the choice still applies until the page reloads
    document.documentElement.dataset.theme = theme
    window.dispatchEvent(new Event(CHANGED))
    return
  }
  apply()
}

/** Apply the theme now and keep following the OS while the user has not picked one. */
export function initTheme() {
  apply()
  darkQuery()?.addEventListener('change', () => {
    if (!stored()) apply()
  })
}

/** The active theme; re-renders the caller when it changes. */
export function useTheme(): Theme {
  const [theme, set] = useState<Theme>(() =>
    document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light',
  )
  useEffect(() => {
    const on = () => set(document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light')
    window.addEventListener(CHANGED, on)
    on()
    return () => window.removeEventListener(CHANGED, on)
  }, [])
  return theme
}
