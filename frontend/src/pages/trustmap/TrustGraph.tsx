import { useMemo } from 'react'
import { pluralize } from '@/lib/format'
import { edgeKey, isOrphan, labelOf, ownershipWords, type MapEdge, type MapNode } from './graph'

const COLUMN: Record<MapNode['type'], number> = { owner: 0, integration: 1, data: 2 }
const KIND_LABEL: Record<MapNode['type'], string> = {
  owner: 'Owner',
  integration: 'Integration',
  data: 'Data reached',
}
const COLUMN_WIDTH = 290
const ROW_HEIGHT = 48
const NODE_WIDTH = 200
const NODE_HEIGHT = 32
const MARGIN = 20
const MAX_LABEL = 28
const WIDTH_OF = { read: 1, write: 2.5, admin: 4 } as const

const shorten = (text: string) =>
  text.length > MAX_LABEL ? `${text.slice(0, MAX_LABEL - 1)}…` : text

/** One shape per kind of node, so colour is never the only way to tell them apart. A node with no
 *  owner, or whose owner left, has a dashed red outline. */
function Shape({
  type,
  orphan,
  w,
  h,
}: {
  type: MapNode['type']
  orphan: boolean
  w: number
  h: number
}) {
  const stroke = orphan ? 'stroke-danger' : 'stroke-text'
  const common = {
    className: `${orphan ? 'fill-danger-soft' : 'fill-surface'} ${stroke}`,
    strokeWidth: orphan ? 2.5 : 1.5,
    strokeDasharray: orphan ? '6 3' : undefined,
  }
  if (type === 'owner') return <rect {...common} x={0} y={0} width={w} height={h} rx={h / 2} />
  if (type === 'integration') return <rect {...common} x={0} y={0} width={w} height={h} rx={3} />
  return <polygon {...common} points={`${h / 2},0 ${w},0 ${w - h / 2},${h} 0,${h}`} />
}

function Legend() {
  return (
    <ul
      aria-label="Kinds of node"
      className="mt-3 flex flex-wrap gap-x-5 gap-y-2 text-xs text-muted"
    >
      {(['owner', 'integration', 'data'] as const).map((type) => (
        <li key={type} className="flex items-center gap-2">
          <svg width={34} height={18} viewBox="0 0 34 18" aria-hidden>
            <Shape type={type} orphan={false} w={34} h={18} />
          </svg>
          <span>{KIND_LABEL[type]}</span>
        </li>
      ))}
      <li className="flex items-center gap-2">
        <svg width={34} height={18} viewBox="0 0 34 18" aria-hidden>
          <Shape type="integration" orphan w={34} h={18} />
        </svg>
        <span>No owner, or the owner has left</span>
      </li>
      <li className="flex items-center gap-2">
        <svg width={34} height={10} viewBox="0 0 34 10" aria-hidden>
          <line x1={0} y1={5} x2={34} y2={5} className="stroke-muted" strokeWidth={4} />
        </svg>
        <span>Thicker line: more access (read, change, full control)</span>
      </li>
      <li className="flex items-center gap-2">
        <svg width={34} height={10} viewBox="0 0 34 10" aria-hidden>
          <line
            x1={0}
            y1={5}
            x2={34}
            y2={5}
            className="stroke-muted"
            strokeWidth={1.5}
            strokeDasharray="6 3"
          />
        </svg>
        <span>Can create</span>
      </li>
    </ul>
  )
}

export function TrustGraph({
  nodes,
  edges,
  selected,
  onSelect,
}: {
  nodes: MapNode[]
  edges: MapEdge[]
  selected: string | null
  onSelect: (integrationId: string) => void
}) {
  const several = useMemo(() => new Set(nodes.map((n) => n.organization)).size > 1, [nodes])
  const layout = useMemo(() => {
    // Everything is sorted before anything is placed, so the same data is drawn the same way.
    const ordered = [...nodes].sort(
      (a, b) =>
        COLUMN[a.type] - COLUMN[b.type] ||
        a.label.localeCompare(b.label) ||
        (a.key < b.key ? -1 : a.key > b.key ? 1 : 0),
    )
    const rows = new Map<number, number>()
    const placed = new Map<string, { node: MapNode; x: number; y: number }>()
    for (const node of ordered) {
      const column = COLUMN[node.type]
      const row = rows.get(column) ?? 0
      rows.set(column, row + 1)
      placed.set(node.key, {
        node,
        x: MARGIN + column * COLUMN_WIDTH,
        y: MARGIN + row * ROW_HEIGHT,
      })
    }
    return {
      placed: [...placed.values()],
      byKey: placed,
      width: MARGIN * 2 + 2 * COLUMN_WIDTH + NODE_WIDTH,
      height: MARGIN * 2 + Math.max(1, ...rows.values()) * ROW_HEIGHT,
    }
  }, [nodes])

  const selectedKey = selected ? `i:${selected}` : null
  const touching = (e: MapEdge) =>
    selectedKey !== null && (e.source === selectedKey || e.target === selectedKey)

  return (
    <div>
      <div
        className="max-h-[560px] overflow-auto rounded-lg border border-border bg-surface"
        tabIndex={0}
        role="region"
        aria-label="Trust map, scrollable"
      >
        <svg
          role="group"
          aria-label={`Trust map: ${pluralize(nodes.length, 'node')} and ${pluralize(edges.length, 'link')}. The same integrations are listed in the table.`}
          width={layout.width}
          height={layout.height}
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          className="block"
        >
          <g>
            {[...edges]
              .sort((a, b) => (edgeKey(a) < edgeKey(b) ? -1 : 1))
              .map((e) => {
                const a = layout.byKey.get(e.source)
                const b = layout.byKey.get(e.target)
                if (!a || !b) return null
                const sameColumn = a.x === b.x
                const x1 = a.x + NODE_WIDTH
                const y1 = a.y + NODE_HEIGHT / 2
                const x2 = sameColumn ? b.x + NODE_WIDTH : b.x
                const y2 = b.y + NODE_HEIGHT / 2
                const bend = sameColumn ? 60 : (x2 - x1) / 2
                const d = `M${x1},${y1} C${x1 + bend},${y1} ${sameColumn ? x2 + bend : x2 - bend},${y2} ${x2},${y2}`
                const on = touching(e)
                return (
                  <path
                    key={edgeKey(e)}
                    d={d}
                    fill="none"
                    data-testid="trust-edge"
                    data-edge={e.kind}
                    data-access={e.access ?? undefined}
                    className={on ? 'stroke-accent' : 'stroke-muted'}
                    strokeWidth={
                      e.kind === 'reaches'
                        ? WIDTH_OF[e.access ?? 'read'] + (on ? 1 : 0)
                        : on
                          ? 2.5
                          : 1.2
                    }
                    strokeDasharray={e.kind === 'creates' ? '6 3' : undefined}
                    opacity={selectedKey && !on ? 0.2 : 0.9}
                  />
                )
              })}
          </g>
          <g>
            {layout.placed.map(({ node, x, y }) => {
              const orphan = isOrphan(node)
              const on = node.integration_id !== null && node.integration_id === selected
              const text = shorten(labelOf(node, several))
              const note = ownershipWords(node)
              const content = (
                <>
                  <Shape type={node.type} orphan={orphan} w={NODE_WIDTH} h={NODE_HEIGHT} />
                  <text
                    x={NODE_WIDTH / 2}
                    y={NODE_HEIGHT / 2 + (note ? 0 : 4)}
                    textAnchor="middle"
                    fontSize={12}
                    className="fill-text"
                    fontWeight={on ? 700 : 400}
                  >
                    {text}
                  </text>
                  {note && (
                    <text
                      x={NODE_WIDTH / 2}
                      y={NODE_HEIGHT / 2 + 11}
                      textAnchor="middle"
                      fontSize={10}
                      className="fill-danger"
                    >
                      {note}
                    </text>
                  )}
                  {text !== labelOf(node, several) && <title>{labelOf(node, several)}</title>}
                </>
              )
              const common = {
                transform: `translate(${x},${y})`,
                'data-node': node.type,
                'data-orphan': orphan,
                'data-testid': 'trust-node',
                'data-key': node.key,
              }
              return node.integration_id ? (
                <g
                  key={node.key}
                  {...common}
                  role="button"
                  tabIndex={0}
                  aria-pressed={on}
                  className="cursor-pointer focus:outline-none focus-visible:[&>g>*:first-child]:stroke-focus"
                  onClick={() => onSelect(node.integration_id ?? '')}
                  onKeyDown={(event) => {
                    if (event.key === 'Enter' || event.key === ' ') {
                      event.preventDefault()
                      onSelect(node.integration_id ?? '')
                    }
                  }}
                >
                  {/* The name of the button, in full: what is drawn may be cut short. */}
                  <title>{`${labelOf(node, several)}${note ? `, ${note.toLowerCase()}` : ''}`}</title>
                  <g aria-hidden="true">{content}</g>
                </g>
              ) : (
                <g key={node.key} {...common}>
                  {content}
                </g>
              )
            })}
          </g>
        </svg>
      </div>
      <Legend />
    </div>
  )
}
