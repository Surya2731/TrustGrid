export const TYPES = ['identity', 'user', 'device', 'ip'] as const

export const TYPE_LABEL: Record<string, string> = {
  identity: 'Identity',
  user: 'Login',
  device: 'Device',
  ip: 'Address',
}

const SOURCE: Record<string, string> = {
  idp: 'Sign-in provider',
  cloud_audit: 'Cloud audit',
  saas_audit: 'SaaS audit',
  endpoint: 'Endpoint',
  proxy: 'Web proxy',
  hypervisor: 'Hypervisor',
  ai_platform: 'AI platform',
  build: 'Build system',
  hr: 'HR',
  helpdesk: 'Helpdesk',
}
export const sourceText = (type: string): string => SOURCE[type] ?? type.replaceAll('_', ' ')

/** "Oslo, Norway" from whatever the event recorded. */
export const placeText = (geo: Record<string, unknown> | null): string =>
  [geo?.city, geo?.country].filter((part) => typeof part === 'string' && part).join(', ')
