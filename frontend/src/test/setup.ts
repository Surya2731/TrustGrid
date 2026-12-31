import '@testing-library/jest-dom/vitest'
import { cleanup, configure } from '@testing-library/react'
import { afterEach, beforeAll, afterAll, expect } from 'vitest'
import * as axeMatchers from 'vitest-axe/matchers'
import { server } from './server'

expect.extend(axeMatchers)

// The default wait is 1 s. A page that makes ten requests can miss it on a busy machine, and the
// first render of a file is the slowest. Passing tests do not wait longer than they need to.
configure({ asyncUtilTimeout: 5000 })

beforeAll(() => server.listen({ onUnhandledFrame: 'error' }))
afterEach(() => {
  cleanup()
  server.resetHandlers()
  localStorage.clear()
  sessionStorage.clear()
})
afterAll(() => server.close())

// jsdom lacks these; components rely on them.
window.matchMedia ??= ((query: string) => ({
  matches: false,
  media: query,
  addEventListener: () => {},
  removeEventListener: () => {},
  addListener: () => {},
  removeListener: () => {},
  onchange: null,
  dispatchEvent: () => false,
})) as typeof window.matchMedia
window.HTMLElement.prototype.scrollIntoView ??= () => {}
class RO {
  observe() {}
  unobserve() {}
  disconnect() {}
}
globalThis.ResizeObserver ??= RO as unknown as typeof ResizeObserver
