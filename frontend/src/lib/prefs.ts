// The only place that touches browser storage. It holds preferences (theme, the organization a
// staff member is looking at), never a token: tokens live in memory (see api/client.ts). And, for
// this tab only, the page that someone was on the way to when single sign-on took them away.
const get = (key: string): string | null => {
  try {
    return localStorage.getItem(key)
  } catch {
    return null
  }
}
const set = (key: string, value: string | null): void => {
  try {
    if (value === null) localStorage.removeItem(key)
    else localStorage.setItem(key, value)
  } catch {
    /* storage may be blocked; the preference just is not remembered */
  }
}

const RETURN = 'tg.return'
const SECRET = /^(code|state|.*token)$/i

/** A page of this app to go to after signing in, or null. Checked by the browser's own reading of
 *  an address, not by its first letters: it drops tabs and reads a backslash as "/". */
export const pageInside = (path: string | null | undefined): string | null => {
  if (!path || !/^\/(?![/\\])/.test(path)) return null
  try {
    const url = new URL(path, window.location.origin)
    const page = decodeURIComponent(url.pathname)
    const elsewhere = url.origin !== window.location.origin || /^\/[/\\]/.test(page)
    if (elsewhere || /^\/(login|sso)(\/|$)/i.test(page)) return null
    return (
      url.pathname + ([...url.searchParams.keys()].some((k) => SECRET.test(k)) ? '' : url.search)
    )
  } catch {
    return null
  }
}

export type Theme = 'light' | 'dark'

export const prefs = {
  theme: (): Theme | null => {
    const value = get('tg.theme')
    return value === 'light' || value === 'dark' ? value : null
  },
  setTheme: (theme: Theme): void => set('tg.theme', theme),
  organization: (): string | null => get('tg.org'),
  setOrganization: (id: string | null): void => set('tg.org', id),
  /** Kept until it is read once. Anything that is not a page of this app only forgets the last. */
  keepReturnTo: (path: string | null | undefined): void => {
    const page = pageInside(path)
    try {
      if (page === null) sessionStorage.removeItem(RETURN)
      else sessionStorage.setItem(RETURN, page)
    } catch {
      /* storage may be blocked: they land on the start page instead */
    }
  },
  takeReturnTo: (): string | null => {
    try {
      const page = sessionStorage.getItem(RETURN)
      sessionStorage.removeItem(RETURN)
      return pageInside(page)
    } catch {
      return null
    }
  },
}
