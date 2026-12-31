import type { TrustMapData } from '@/api/types'

export type MapNode = TrustMapData['nodes'][number]
export type MapEdge = TrustMapData['edges'][number]

export const ACCESS_WORD: Record<string, string> = {
  read: 'reads',
  write: 'reads and changes',
  admin: 'has full control of',
}

/** Words for an ownership state, or null when there is nothing to say. */
export function ownershipWords(node: Pick<MapNode, 'type' | 'ownership'>): string | null {
  if (node.ownership === 'none') return 'No owner'
  if (node.ownership === 'departed') return node.type === 'owner' ? 'Has left' : 'Owner has left'
  return null
}

/** Without an owner or with one who left: drawn differently, so it cannot be missed. */
export const isOrphan = (node: Pick<MapNode, 'ownership'>) =>
  node.ownership === 'none' || node.ownership === 'departed'

/** A label that names the organization only when the map holds more than one. */
export function labelOf(node: MapNode, several: boolean): string {
  return several ? `${node.label} (${node.organization})` : node.label
}

export const edgeKey = (e: Pick<MapEdge, 'source' | 'target' | 'kind'>) =>
  `${e.source}>${e.target}>${e.kind}`
