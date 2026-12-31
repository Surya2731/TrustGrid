// The server decides what a role may do and says so in /users/me. These names are the server's.
export type PermissionName =
  | 'identities.read'
  | 'identities.classify'
  | 'datasets.read'
  | 'datasets.purge'
  | 'imports.read'
  | 'imports.write'
  | 'events.read'
  | 'events.write'
  | 'rules.read'
  | 'rules.manage'
  | 'timeline.read'
  | 'incidents.read'
  | 'incidents.manage'
  | 'supply.read'
  | 'lists.manage'
  | 'people.read'
  | 'people.review'
  | 'response.read'
  | 'response.run'
  | 'response.approve'
  | 'collectors.read'
  | 'collectors.manage'
  | 'live.manage'
  | 'reports.export'
  | 'demo.run'
  | 'settings.manage'
  | 'coverage.read'
  | 'audit.read'
  | 'organizations.read'
  | 'organizations.manage'
  | 'users.read'
  | 'users.manage'

export const ROLE_LABEL: Record<string, string> = {
  admin: 'Administrator',
  analyst: 'Analyst',
  viewer: 'Viewer',
  auditor: 'Auditor',
  enterprise: 'Enterprise administrator',
  customer: 'Customer',
}

/** Accounts of an outside organization: they have one, and never see another. */
export const ORGANIZATION_ROLES: readonly string[] = ['enterprise', 'customer']

export type Portal = 'admin' | 'enterprise' | 'customer'

export const PORTALS: Record<Portal, { label: string; title: string; about: string }> = {
  admin: {
    label: 'Admin',
    title: 'Admin sign in',
    about: 'For the platform team: administrators, analysts, viewers and auditors.',
  },
  enterprise: {
    label: 'Enterprise',
    title: 'Enterprise sign in',
    about: 'Run your organization: its people, data and log collectors.',
  },
  customer: {
    label: 'Customer',
    title: 'Customer sign in',
    about: 'See the state of your own organization, read-only.',
  },
}

export const isPortal = (value: unknown): value is Portal =>
  typeof value === 'string' && Object.hasOwn(PORTALS, value)
