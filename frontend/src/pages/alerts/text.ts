import type { StoredAlert } from '@/api/incidents'

const words = (value: unknown): string =>
  typeof value === 'object' && value !== null
    ? Array.isArray(value) && value.every((v) => typeof v !== 'object')
      ? value.join(', ')
      : JSON.stringify(value, null, 1)
    : String(value)

/** What the rule measured, as name and text. What it did not measure is left out, and so is
 *  "who", which is shown as what the alert is about. */
export const evidenceRows = (evidence: Record<string, unknown>): [string, string][] =>
  Object.entries(evidence)
    .filter(([name, value]) => name !== 'who' && value !== null && value !== undefined)
    .filter(([, value]) => value !== '')
    .map(([name, value]) => [name.replaceAll('_', ' '), words(value)])

/** Who or what it is about, as a person would say it: the login behind an opaque id or a session
 *  when the server found one. */
export const labelOf = (alert: StoredAlert): string => {
  const { who } = alert.evidence
  return typeof who === 'string' && who ? who : alert.entity
}

/** Rules that group on a session. The API does not say what a rule groups on, and this is the only
 *  built-in one. */
const SESSION_RULES = new Set(['DR-003'])

const firstOf = (list: unknown): string | null => {
  const value: unknown = Array.isArray(list) ? list[0] : null
  return typeof value === 'string' && value ? value : null
}

/** What to open the timeline on. It cannot look up a session, so for one that several people used
 *  it is the device or the address the session was seen on. Null: about everyone at once. */
export const timelineTarget = (alert: StoredAlert): { entity: string; type?: string } | null => {
  if (alert.identity_id) return { entity: alert.identity_id, type: 'identity' }
  if (alert.entity === '*') return null
  const label = labelOf(alert)
  if (label !== alert.entity || !SESSION_RULES.has(alert.rule_id)) return { entity: label }
  const device = firstOf(alert.evidence.devices)
  if (device) return { entity: device, type: 'device' }
  const address = firstOf(alert.evidence.addresses)
  return address ? { entity: address, type: 'ip' } : { entity: label }
}
