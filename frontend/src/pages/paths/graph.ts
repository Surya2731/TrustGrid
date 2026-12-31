import type { PrivilegeGraphData } from '@/api/types'

export type GraphNode = PrivilegeGraphData['nodes'][number]
export type GraphEdge = PrivilegeGraphData['edges'][number]
export interface Highlight {
  nodes: ReadonlySet<string>
  edges: ReadonlySet<string> // "source>target"
}

/** More than this is not drawn: a browser draws a few hundred labelled nodes comfortably. */
export const RENDER_LIMIT = 400

export const edgeId = (e: Pick<GraphEdge, 'source' | 'target'>) => `${e.source}>${e.target}`

/** A copy of the picture that stands alone: the colours it shows now are written into it. */
export function standaloneSvg(svg: SVGSVGElement): string {
  const copy = svg.cloneNode(true) as SVGSVGElement
  const from = [svg, ...svg.querySelectorAll('*')]
  const to = [copy, ...copy.querySelectorAll('*')]
  from.forEach((el, i) => {
    const style = getComputedStyle(el)
    const target = to[i]
    if (!target) return
    for (const name of [
      'fill',
      'stroke',
      'stroke-width',
      'stroke-dasharray',
      'opacity',
      'font-size',
    ]) {
      const value = style.getPropertyValue(name)
      if (value) target.setAttribute(name, value)
    }
    target.removeAttribute('class')
  })
  copy.setAttribute('xmlns', 'http://www.w3.org/2000/svg')
  copy.setAttribute('font-family', 'sans-serif')
  const background = document.createElementNS('http://www.w3.org/2000/svg', 'rect')
  background.setAttribute('width', '100%')
  background.setAttribute('height', '100%')
  background.setAttribute('fill', getComputedStyle(document.body).backgroundColor || '#ffffff')
  copy.insertBefore(background, copy.firstChild)
  return new XMLSerializer().serializeToString(copy)
}
