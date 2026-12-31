import { act, render, screen } from '@testing-library/react'
import { axe } from 'vitest-axe'
import { Table, Td, Th } from './Table'

let resized: () => void
const sizes = (scroll: number, client: number) => {
  vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockReturnValue(scroll)
  vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(client)
}
beforeEach(() =>
  vi.stubGlobal(
    'ResizeObserver',
    class {
      constructor(callback: () => void) {
        resized = callback
      }
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  ),
)
afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

const table = (
  <Table label="Accounts">
    <thead>
      <tr>
        <Th>Name</Th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <Td>Ana</Td>
      </tr>
    </tbody>
  </Table>
)

describe('a table', () => {
  it('can be reached by keyboard, with a name, when it scrolls sideways', async () => {
    sizes(640, 320)
    const { container } = render(table)
    const box = screen.getByRole('region', { name: 'Accounts, scrolls sideways' })
    expect(box).toHaveAttribute('tabindex', '0')
    expect(box).toContainElement(screen.getByRole('table', { name: 'Accounts' }))
    expect(await axe(container)).toHaveNoViolations()
  })

  it('is no stop for the keyboard when it fits', () => {
    sizes(640, 640)
    render(table)
    expect(screen.queryByRole('region')).not.toBeInTheDocument()
    expect(document.querySelector('[tabindex]')).toBeNull()
  })

  it('notices when the window gets narrower or wider', () => {
    sizes(640, 640)
    render(table)
    sizes(640, 320)
    act(() => resized())
    expect(screen.getByRole('region')).toBeVisible()
    sizes(640, 640)
    act(() => resized())
    expect(screen.queryByRole('region')).not.toBeInTheDocument()
  })
})
