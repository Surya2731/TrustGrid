import type { LiveConnection, LiveConnectionList } from '@/api/live'
import { uid } from './incidents'

export const makeConnection = (n: number, extra: Partial<LiveConnection> = {}): LiveConnection => ({
  id: uid(700 + n),
  organization_id: 'org-a',
  kind: 'entra',
  name: `Test tenant ${n}`,
  enabled: false,
  settings: { tenant: 'tenant-1', client_id: 'client-1' },
  checked_at: '2026-11-10T09:00:00Z',
  problem: null,
  created_by: 'admin@demo.test',
  created_at: '2026-11-09T09:00:00Z',
  ...extra,
})

export const makeConnections = (
  items: LiveConnection[] = [],
  extra: Partial<LiveConnectionList> = {},
): LiveConnectionList => ({ items, allowed: true, how_to_enable: null, ...extra })
