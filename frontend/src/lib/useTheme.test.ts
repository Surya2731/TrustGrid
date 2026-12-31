import { act, renderHook } from '@testing-library/react'
import { useTheme } from './useTheme'

/** The system's own setting, which a test can change. */
const system = (dark: boolean) => {
  const listeners = new Set<() => void>()
  const media = {
    matches: dark,
    addEventListener: (_: string, listener: () => void) => listeners.add(listener),
    removeEventListener: (_: string, listener: () => void) => listeners.delete(listener),
  }
  vi.spyOn(window, 'matchMedia').mockReturnValue(media as unknown as MediaQueryList)
  return {
    listeners,
    turn: (to: boolean) =>
      act(() => {
        media.matches = to
        listeners.forEach((listener) => listener())
      }),
  }
}
const page = () => document.documentElement.dataset.theme ?? 'light'

afterEach(() => {
  vi.restoreAllMocks()
  delete document.documentElement.dataset.theme
})

describe('the theme', () => {
  it('follows the system while the page is open', () => {
    const { turn } = system(false)
    const { result } = renderHook(() => useTheme())
    turn(true)
    expect(page()).toBe('dark')
    expect(result.current.theme).toBe('dark')
    turn(false)
    expect(page()).toBe('light')
    expect(result.current.theme).toBe('light')
  })

  it('stays with what the person chose', () => {
    const { turn } = system(false)
    const { result } = renderHook(() => useTheme())
    act(() => result.current.toggle())
    expect(result.current.theme).toBe('dark')
    turn(true)
    turn(false)
    expect(page()).toBe('dark')
    expect(result.current.theme).toBe('dark')
  })

  it('is the same everywhere it is asked for, and stops listening at the end', () => {
    const { listeners, turn } = system(false)
    const one = renderHook(() => useTheme())
    const two = renderHook(() => useTheme())
    act(() => one.result.current.toggle())
    expect(two.result.current.theme).toBe('dark')
    turn(true)
    one.unmount()
    two.unmount()
    expect(listeners.size).toBe(0)
  })
})
