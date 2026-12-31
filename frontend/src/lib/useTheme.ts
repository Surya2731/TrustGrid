import { useCallback, useSyncExternalStore } from 'react'
import { prefs } from './prefs'
import type { Theme } from './prefs'

// The page itself holds the theme: index.html sets it before the first paint.
const current = (): Theme => (document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light')

const users = new Set<() => void>()
const show = (theme: Theme) => {
  if (theme === 'dark') document.documentElement.dataset.theme = 'dark'
  else delete document.documentElement.dataset.theme
  users.forEach((tell) => tell())
}

/** The system can change while the page is open, at sunset for example. What a person chose here
 *  counts for more. */
const subscribe = (tell: () => void) => {
  const system = window.matchMedia('(prefers-color-scheme: dark)')
  const follow = () => {
    if (prefs.theme() === null) show(system.matches ? 'dark' : 'light')
  }
  users.add(tell)
  system.addEventListener('change', follow)
  return () => {
    users.delete(tell)
    system.removeEventListener('change', follow)
  }
}

export function useTheme() {
  const theme = useSyncExternalStore(subscribe, current)
  const toggle = useCallback(() => {
    const next: Theme = current() === 'dark' ? 'light' : 'dark'
    prefs.setTheme(next)
    show(next)
  }, [])
  return { theme, toggle }
}
