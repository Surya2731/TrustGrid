import { readFileSync } from 'node:fs'
import { LEVEL_COLOURS, OTHER, STRENGTH_COLOURS } from './colours'

const css = readFileSync('src/styles.css', 'utf8')
/** The variables of a theme, as styles.css sets them. */
const theme = (selector: string): Record<string, string> => {
  const block = css.slice(css.indexOf(`${selector} {`)).split('}')[0]!
  return Object.fromEntries(
    [...block.matchAll(/(--[\w-]+):\s*(#[0-9a-f]{6})/gi)].map((m) => [m[1], m[2]]),
  )
}
const light = theme(':root')
const THEMES = { light, dark: { ...light, ...theme("[data-theme='dark']") } }

const luminance = (hex: string): number => {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const part = parseInt(hex.slice(i, i + 2), 16) / 255
    return part <= 0.03928 ? part / 12.92 : ((part + 0.055) / 1.055) ** 2.4
  })
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!
}
const contrast = (a: string, b: string): number => {
  const [low, high] = [luminance(a), luminance(b)].sort((x, y) => x - y)
  return (high! + 0.05) / (low! + 0.05)
}

describe.each(['light', 'dark'] as const)('the charts in the %s theme', (name) => {
  const vars = THEMES[name]
  const colourOf = (value: string) => vars[/^var\((--[\w-]+)\)$/.exec(value)?.[1] ?? '']!

  it.each(Object.entries({ ...STRENGTH_COLOURS, ...LEVEL_COLOURS, other: OTHER }))(
    'draws "%s" at 3:1 or more',
    (_, value) => {
      expect(colourOf(value)).toMatch(/^#/) // a variable that this theme sets
      expect(contrast(colourOf(value), vars['--surface']!)).toBeGreaterThanOrEqual(3)
    },
  )

  it('writes figures at 4.5:1 or more', () => {
    expect(contrast(vars['--text']!, vars['--surface']!)).toBeGreaterThanOrEqual(4.5)
    expect(contrast(vars['--muted']!, vars['--surface']!)).toBeGreaterThanOrEqual(4.5)
  })

  it('gives each level a colour of its own', () => {
    const used = Object.values(LEVEL_COLOURS).map(colourOf)
    expect(new Set(used).size).toBe(used.length)
  })
})
