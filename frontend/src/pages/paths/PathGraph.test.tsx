import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { RENDER_LIMIT, type GraphEdge, type GraphNode } from './graph'
import { PathGraph } from './PathGraph'

const n = (type: GraphNode['type'], ref: string, label: string): GraphNode => ({
  key: `${type}:${ref}`,
  type,
  label,
  target: type === 'admin',
})

describe('UI-04 the graph picture', () => {
  it('UI-04-T03 a graph of 5,000 nodes is limited, with a notice, instead of freezing the page', () => {
    const nodes: GraphNode[] = [n('admin', '*', 'Administrator access')]
    const edges: GraphEdge[] = []
    for (let i = 0; i < 4_999; i++) {
      nodes.push(n('identity', `u${i}`, `User ${i}`))
      edges.push({ source: `identity:u${i}`, target: 'admin:*', kind: 'has_role' })
    }
    render(<PathGraph nodes={nodes} edges={edges} highlight={null} onSelect={() => {}} />)
    expect(
      screen.getByText(
        `Showing ${RENDER_LIMIT} of 5,000 nodes. Narrow the list to one identity to see the rest.`,
      ),
    ).toBeInTheDocument()
    expect(screen.getAllByTestId('graph-node').length).toBeLessThanOrEqual(RENDER_LIMIT)
    // an edge to a node that is not drawn is not drawn either
    const drawn = new Set(
      screen.getAllByTestId('graph-node').map((e) => e.getAttribute('data-key')),
    )
    for (const e of screen.getAllByTestId('graph-edge')) {
      expect(drawn.has(e.getAttribute('data-source')!)).toBe(true)
      expect(drawn.has(e.getAttribute('data-target')!)).toBe(true)
    }
  })

  it('draws a name as text, never as markup, and shortens a very long one', () => {
    const nasty = '<img src=x onerror=alert(1)>'
    const long = 'g'.repeat(200)
    const nodes = [
      n('group', 'a', nasty),
      n('group', 'b', long),
      n('admin', '*', 'Administrator access'),
    ]
    const { container } = render(
      <PathGraph
        nodes={nodes}
        edges={[{ source: 'group:a', target: 'group:b', kind: 'member_of' }]}
        highlight={null}
        onSelect={() => {}}
      />,
    )
    expect(container.querySelector('img')).toBeNull()
    expect(screen.getByText(nasty)).toBeInTheDocument()
    const drawn = [...container.querySelectorAll('text')].map((e) => e.textContent ?? '')
    expect(drawn.every((t) => t.length < 120)).toBe(true) // 200 characters are cut
    expect(screen.getByText(long)).toBeInTheDocument() // the full name is still there, as the tooltip
  })

  it('puts the same data in the same place every time', () => {
    const nodes = [n('identity', 'b', 'Bea'), n('identity', 'a', 'Abe'), n('admin', '*', 'Admin')]
    const first = render(
      <PathGraph nodes={nodes} edges={[]} highlight={null} onSelect={() => {}} />,
    )
    const a = first.container.innerHTML
    first.unmount()
    const second = render(
      <PathGraph nodes={[...nodes].reverse()} edges={[]} highlight={null} onSelect={() => {}} />,
    )
    expect(second.container.innerHTML).toBe(a)
  })

  it('a person can be chosen with the keyboard', async () => {
    const picked: string[] = []
    const nodes = [n('identity', 'u1', 'Una'), n('admin', '*', 'Admin')]
    render(<PathGraph nodes={nodes} edges={[]} highlight={null} onSelect={(k) => picked.push(k)} />)
    const user = userEvent.setup()
    const una = within(screen.getByRole('group', { name: /Privilege graph/ })).getByRole('button', {
      name: 'Una',
    })
    una.focus()
    await user.keyboard('{Enter}')
    expect(picked).toEqual(['identity:u1'])
  })

  it('names every kind of node in a legend, so colour is never the only clue', () => {
    render(
      <PathGraph
        nodes={[n('admin', '*', 'Admin')]}
        edges={[]}
        highlight={null}
        onSelect={() => {}}
      />,
    )
    const legend = screen.getByRole('list', { name: 'Kinds of node' })
    for (const word of ['Identity', 'Group', 'Role', 'Permission', 'Administrator access']) {
      expect(within(legend).getByText(word)).toBeInTheDocument()
    }
  })

  it('downloads a picture that stands alone, with the name as text and no script', async () => {
    const saved: Blob[] = []
    URL.createObjectURL = (blob: Blob | MediaSource) => {
      saved.push(blob as Blob)
      return 'blob:test'
    }
    URL.revokeObjectURL = () => {}
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    render(
      <PathGraph
        nodes={[n('identity', 'u', 'Una'), n('admin', '*', 'Admin')]}
        edges={[{ source: 'identity:u', target: 'admin:*', kind: 'has_role' }]}
        highlight={null}
        onSelect={() => {}}
      />,
    )
    await userEvent.setup().click(screen.getByRole('button', { name: 'Download SVG' }))
    expect(click).toHaveBeenCalled()
    const text = await saved[0]!.text()
    expect(text).toContain('<svg')
    expect(text).toContain('Una')
    expect(text).not.toMatch(/<script|onclick|class=/)
    click.mockRestore()
  })
})
