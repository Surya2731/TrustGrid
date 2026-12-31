import {
  Bell,
  KeyRound,
  Zap,
  Crosshair,
  IdCard,
  ServerCog,
  History,
  Package,
  ScrollText,
  SearchCheck,
  Siren,
  Building2,
  Cable,
  Gauge,
  Network,
  Merge,
  Plug,
  Radar,
  Waypoints,
  Database,
  LayoutDashboard,
  ShieldAlert,
  Upload,
  UserCog,
  Users,
  ClipboardCheck,
  PlayCircle,
  Settings2,
  Unplug,
} from 'lucide-react'
import type { ComponentType } from 'react'
import type { PermissionName } from '@/auth/permissions'

interface NavItem {
  to: string
  label: string
  icon: ComponentType<{ size?: number; 'aria-hidden'?: boolean }>
  permission: PermissionName
  end?: boolean
}

// The menu is built from what the server says the user may do (/users/me), never from the role name.
export const NAV: NavItem[] = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, permission: 'identities.read', end: true },
  { to: '/incidents', label: 'Incidents', icon: Siren, permission: 'incidents.read' },
  { to: '/alerts', label: 'Alerts', icon: Bell, permission: 'incidents.read' },
  { to: '/timeline', label: 'Timeline', icon: History, permission: 'timeline.read' },
  { to: '/response', label: 'Response', icon: Zap, permission: 'response.read' },
  {
    to: '/access-requests',
    label: 'Access requests',
    icon: KeyRound,
    permission: 'response.read',
  },
  { to: '/detection', label: 'Detection', icon: Crosshair, permission: 'rules.read' },
  { to: '/coverage', label: 'Problem coverage', icon: ClipboardCheck, permission: 'coverage.read' },
  { to: '/demo', label: 'Guided demo', icon: PlayCircle, permission: 'demo.run' },
  { to: '/identities', label: 'Identities', icon: Users, permission: 'identities.read' },
  { to: '/findings', label: 'Risk findings', icon: ShieldAlert, permission: 'identities.read' },
  { to: '/correlation', label: 'Correlation', icon: Merge, permission: 'identities.read' },
  { to: '/paths', label: 'Privilege paths', icon: Network, permission: 'identities.read' },
  { to: '/integrations', label: 'Integrations', icon: Plug, permission: 'identities.read' },
  { to: '/trust-map', label: 'Trust map', icon: Waypoints, permission: 'identities.read' },
  { to: '/blast-radius', label: 'Blast radius', icon: Radar, permission: 'identities.read' },
  { to: '/affected', label: 'Are we affected?', icon: SearchCheck, permission: 'supply.read' },
  { to: '/supply-chain', label: 'Supply chain', icon: Package, permission: 'supply.read' },
  { to: '/exposure', label: 'Tools and devices', icon: ServerCog, permission: 'supply.read' },
  { to: '/people-risk', label: 'Contractor risk', icon: IdCard, permission: 'people.read' },
  {
    to: '/collectors',
    label: 'Collectors',
    icon: Cable,
    permission: 'collectors.read',
  },
  { to: '/import', label: 'Import data', icon: Upload, permission: 'imports.write' },
  { to: '/datasets', label: 'Datasets', icon: Database, permission: 'datasets.read' },
  {
    to: '/platform',
    label: 'Platform console',
    icon: Gauge,
    permission: 'organizations.manage',
  },
  {
    to: '/organizations',
    label: 'Organizations',
    icon: Building2,
    permission: 'organizations.read',
  },
  { to: '/users', label: 'Users and roles', icon: UserCog, permission: 'users.read' },
  { to: '/live-connections', label: 'Live connections', icon: Unplug, permission: 'response.read' },
  { to: '/settings', label: 'Settings', icon: Settings2, permission: 'rules.read' },
  { to: '/audit', label: 'Audit log', icon: ScrollText, permission: 'audit.read' },
]
