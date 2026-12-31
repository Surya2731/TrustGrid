import type { InfraAsset } from '@/api/exposure'

export const KIND: Record<InfraAsset['kind'], string> = {
  hypervisor: 'Hypervisor',
  vpn: 'VPN',
  firewall: 'Firewall',
  edge: 'Edge device',
  management: 'Management system',
  other: 'Other',
}
export const KINDS = Object.keys(KIND) as InfraAsset['kind'][]

/** "+50", or "−10, lowers it": the sign alone is easy to miss. */
export const pointsText = (points: number): string =>
  points < 0 ? `−${Math.abs(points)}, lowers it` : `+${points}`
