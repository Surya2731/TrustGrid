import { Download } from 'lucide-react'
import { useMemo, useRef } from 'react'
import { Button } from '@/components/ui/Button'
import { pluralize } from '@/lib/format'
import {
  edgeId,
  RENDER_LIMIT,
  standaloneSvg,
  type GraphEdge,
  type GraphNode,
  type Highlight,
} from './graph'

const MAX_LABEL = 30
const COLUMN: Record<GraphNode['type'], number> = {
  identity: 0,
  group: 1,
  role: 2,
  permission: 3,
  admin: 4,
}
const KIND_LABEL: Record<GraphNode['type'], string> = {
  identity: 'Identity',
  group: 'Group',
  role: 'Role',
  permission: 'Permission',
  admin: 'Administrator access',
}
const COLUMN_WIDTH = 230
const ROW_HEIGHT = 44
const NODE_WIDTH = 170
const NODE_HEIGHT = 30
const MARGIN = 20

const shorten = (text: string) =>
  text.length > MAX_LABEL ? `${text.slice(0, MAX_LABEL - 1)}…` : text

/** One shape per kind of node, so that colour is never the only way to tell them apart. */
function Shape({ type, w, h }: { type: GraphNode['type']; w: number; h: number }) {
  const common = { className: 'fill-surface stroke-text', strokeWidth: 1.5 }
  switch (type) {
    case 'identity':
      return <rect {...common} x={0} y={0} width={w} height={h} rx={h / 2} />
    case 'group':
      return <rect {...common} x={0} y={0} width={w} height={h} rx={3} />
    case 'role':
      return (
        <polygon
          {...common}
          points={`${h / 2},0 ${w - h / 2},0 ${w},${h / 2} ${w - h / 2},${h} ${h / 2},${h} 0,${h / 2}`}
        />
      )
    case 'permission':
      return <polygon {...common} points={`${h / 2},0 ${w},0 ${w - h / 2},${h} 0,${h}`} />
    case 'admin':
      return (
        <>
          <rect
            className="fill-danger-soft stroke-danger"
            strokeWidth={2.5}
            x={0}
            y={0}
            width={w}
            height={h}
            rx={4}
          />
          <rect
            className="fill-none stroke-danger"
            strokeWidth={1}
            x={4}
            y={4}
            width={w - 8}
            height={h - 8}
            rx={2}
          />
        </>
      )
  }
}

function Legend() {
  return (
    <ul
      aria-label="Kinds of node"
      className="mt-3 flex flex-wrap gap-x-5 gap-y-2 text-xs text-muted"
    >
      {(Object.keys(KIND_LABEL) as GraphNode['type'][]).map((type) => (
        <li key={type} className="flex items-center gap-2">
          <svg width={34} height={18} viewBox="0 0 34 18" aria-hidden>
            <Shape type={type} w={34} h={18} />
          </svg>
          <span>{KIND_LABEL[type]}</span>
        </li>
      ))}
    </ul>
  )
}

function download(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = name
  link.click()
  URL.revokeObjectURL(url)
}

export function PathGraph({
  nodes,
  edges,
  highlight,
  onSelect,
}: {
  nodes: GraphNode[]
  edges: GraphEdge[]
  highlight: Highlight | null
  onSelect: (key: string) => void
}) {
  const svgRef = useRef<SVGSVGElement>(null)

  const layout = useMemo(() => {
    // The same data is always drawn the same way: everything is sorted before anything is placed.
    const ordered = [...nodes].sort(
      (a, b) =>
        COLUMN[a.type] - COLUMN[b.type] ||
        a.label.localeCompare(b.label) ||
        (a.key < b.key ? -1 : a.key > b.key ? 1 : 0),
    )
    const wanted = (n: GraphNode) => n.target || (highlight?.nodes.has(n.key) ?? false)
    const kept =
      ordered.length <= RENDER_LIMIT
        ? ordered
        : [...ordered.filter(wanted), ...ordered.filter((n) => !wanted(n))]
            .slice(0, RENDER_LIMIT)
            .sort((a, b) => ordered.indexOf(a) - ordered.indexOf(b))
    const rows = new Map<number, number>()
    const placed = new Map<string, { node: GraphNode; x: number; y: number }>()
    for (const node of kept) {
      const column = COLUMN[node.type]
      const row = rows.get(column) ?? 0
      rows.set(column, row + 1)
      placed.set(node.key, {
        node,
        x: MARGIN + column * COLUMN_WIDTH,
        y: MARGIN + row * ROW_HEIGHT,
      })
    }
    const drawnEdges = edges
      .filter((e) => placed.has(e.source) && placed.has(e.target))
      .sort((a, b) => (edgeId(a) < edgeId(b) ? -1 : edgeId(a) > edgeId(b) ? 1 : 0))
    return {
      placed: [...placed.values()],
      byKey: placed,
      edges: drawnEdges,
      width: MARGIN * 2 + 4 * COLUMN_WIDTH + NODE_WIDTH,
      height: MARGIN * 2 + Math.max(1, ...rows.values()) * ROW_HEIGHT,
      limited: ordered.length > RENDER_LIMIT,
    }
  }, [nodes, edges, highlight])

  const exportPng = () => {
    const svg = svgRef.current
    if (!svg) return
    const image = new Image()
    image.onload = () => {
      const canvas = document.createElement('canvas')
      canvas.width = layout.width * 2
      canvas.height = layout.height * 2
      const context = canvas.getContext('2d')
      if (!context) return
      context.scale(2, 2)
      context.drawImage(image, 0, 0)
      canvas.toBlob((blob) => blob && download(blob, 'privilege-graph.png'))
    }
    image.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(standaloneSvg(svg))}`
  }
  const exportSvg = () => {
    if (svgRef.current)
      download(
        new Blob([standaloneSvg(svgRef.current)], { type: 'image/svg+xml' }),
        'privilege-graph.svg',
      )
  }

  return (
    <div>
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-muted">
          {layout.limited
            ? `Showing ${RENDER_LIMIT} of ${nodes.length.toLocaleString()} nodes. Narrow the list to one identity to see the rest.`
            : `${pluralize(nodes.length, 'node')}, ${pluralize(edges.length, 'link')}`}
        </p>
        <div className="flex gap-2">
          <Button onClick={exportSvg}>
            <Download size={14} aria-hidden /> Download SVG
          </Button>
          <Button onClick={exportPng}>
            <Download size={14} aria-hidden /> Download PNG
          </Button>
        </div>
      </div>
      <div
        className="max-h-[520px] overflow-auto rounded-lg border border-border bg-surface"
        tabIndex={0}
        role="region"
        aria-label="Privilege graph, scrollable"
      >
        <svg
          ref={svgRef}
          role="group"
          aria-label={`Privilege graph: ${pluralize(nodes.length, 'node')} and ${pluralize(edges.length, 'link')}. The same paths are listed in the table.`}
          width={layout.width}
          height={layout.height}
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          className="block"
        >
          <g>
            {layout.edges.map((e) => {
              const a = layout.byKey.get(e.source)
              const b = layout.byKey.get(e.target)
              if (!a || !b) return null
              const on = highlight?.edges.has(edgeId(e)) ?? false
              const sameColumn = a.x === b.x
              const x1 = sameColumn ? a.x + NODE_WIDTH : a.x + NODE_WIDTH
              const y1 = a.y + NODE_HEIGHT / 2
              const x2 = sameColumn ? b.x + NODE_WIDTH : b.x
              const y2 = b.y + NODE_HEIGHT / 2
              const bend = sameColumn ? 50 : (x2 - x1) / 2
              const d = `M${x1},${y1} C${x1 + bend},${y1} ${sameColumn ? x2 + bend : x2 - bend},${y2} ${x2},${y2}`
              return (
                <path
                  key={edgeId(e)}
                  d={d}
                  fill="none"
                  data-edge={e.kind}
                  data-testid="graph-edge"
                  data-source={e.source}
                  data-target={e.target}
                  data-highlight={on}
                  className={on ? 'stroke-danger' : 'stroke-muted'}
                  strokeWidth={on ? 3.5 : 1}
                  strokeDasharray={e.kind === 'escalates' ? '6 3' : undefined}
                  opacity={highlight && !on ? 0.3 : 1}
                />
              )
            })}
          </g>
          <g>
            {layout.placed.map(({ node, x, y }) => {
              const on = highlight?.nodes.has(node.key) ?? false
              const pickable = node.type === 'identity'
              const text = shorten(node.label)
              const content = (
                <>
                  <Shape type={node.type} w={NODE_WIDTH} h={NODE_HEIGHT} />
                  <text
                    x={NODE_WIDTH / 2}
                    y={NODE_HEIGHT / 2 + 4}
                    textAnchor="middle"
                    fontSize={12}
                    className="fill-text"
                    fontWeight={on ? 700 : 400}
                  >
                    {text}
                  </text>
                  {text !== node.label && <title>{node.label}</title>}
                </>
              )
              const common = {
                transform: `translate(${x},${y})`,
                'data-node': node.type,
                'data-testid': 'graph-node',
                'data-key': node.key,
                'data-highlight': on,
                opacity: highlight && !on ? 0.45 : 1,
              }
              return pickable ? (
                <g
                  key={node.key}
                  {...common}
                  role="button"
                  tabIndex={0}
                  aria-label={node.label}
                  aria-pressed={on}
                  className="cursor-pointer focus:outline-none focus-visible:[&>rect]:stroke-focus"
                  onClick={() => onSelect(node.key)}
                  onKeyDown={(event) => {
                    if (event.key === 'Enter' || event.key === ' ') {
                      event.preventDefault()
                      onSelect(node.key)
                    }
                  }}
                >
                  {content}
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
