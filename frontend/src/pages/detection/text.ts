import type {
  AttackTechnique,
  ReferenceEntry,
  ReferenceList,
  TechniqueStatus,
} from '@/api/detection'
import type { Tone } from '@/components/ui/Badge'

export const STATUSES: TechniqueStatus[] = ['covered', 'no_data', 'off', 'gap']

export const STATUS: Record<TechniqueStatus, { label: string; tone: Tone; meaning: string }> = {
  covered: {
    label: 'Covered',
    tone: 'ok',
    meaning: 'A rule is on and its logs arrive.',
  },
  no_data: {
    label: 'No logs',
    tone: 'warn',
    meaning: 'Rules are on, but none of the logs they read has arrived in the last 30 days.',
  },
  off: { label: 'Switched off', tone: 'neutral', meaning: 'Every rule for it is switched off.' },
  gap: { label: 'No rule', tone: 'danger', meaning: 'No rule looks for it.' },
}

// The order in which an attack goes through them.
const TACTICS = [
  'reconnaissance',
  'resource development',
  'initial access',
  'execution',
  'persistence',
  'privilege escalation',
  'defense evasion',
  'credential access',
  'discovery',
  'lateral movement',
  'collection',
  'command and control',
  'exfiltration',
  'impact',
]
const tacticPlace = (tactic: string) => {
  const at = TACTICS.indexOf(tactic.toLowerCase().replaceAll(/[-_]/g, ' '))
  return at < 0 ? TACTICS.length : at
}

/** Tactics in the order of an attack; in each, the techniques the threat report names come first. */
export const byTactic = (
  techniques: AttackTechnique[],
): { tactic: string; techniques: AttackTechnique[] }[] => {
  const groups = new Map<string, AttackTechnique[]>()
  for (const technique of techniques) {
    const group = groups.get(technique.tactic)
    if (group) group.push(technique)
    else groups.set(technique.tactic, [technique])
  }
  return [...groups]
    .sort(([a], [b]) => tacticPlace(a) - tacticPlace(b))
    .map(([tactic, items]) => ({
      tactic,
      techniques: items.sort((a, b) => Number(b.top) - Number(a.top) || a.id.localeCompare(b.id)),
    }))
}

/** Which surface each kind of log shows. Mail and browser have none yet. */
export const SURFACE_SOURCES: Record<string, string[]> = {
  identity: ['idp'],
  cloud: ['cloud_audit'],
  saas: ['saas_audit'],
  endpoint: ['endpoint'],
  network: ['proxy'],
  hypervisor: ['hypervisor'],
  ai: ['ai_platform'],
  build: ['build'],
  human: ['hr', 'helpdesk'],
}

/** A share as a percentage, cut off and never rounded up: 100% has to mean all of them. Null has
 *  its own words, because nothing to measure is not a zero. */
export const shareText = (share: number | null, none: string): string => {
  if (share === null) return none
  // The small addition undoes floating point: 0.29 * 1000 is a hair under 290.
  return `${Math.floor(share * 1000 + 1e-6) / 10}%`
}

/** 12.5, not 12.533333. */
export const minutesText = (minutes: number): string =>
  minutes.toLocaleString('en-GB', { maximumFractionDigits: 1 })

const STEPS = [1, 2, 5, 10, 15, 30, 60, 120, 240, 480, 720]

/** An axis in minutes with round steps, at most five ticks (a phone has no room for more). Some
 *  scenarios take an hour and some take months. */
export const scaleFor = (minutes: number[]): { min: number; max: number; ticks: number[] } => {
  const from = Math.min(0, ...minutes)
  const to = Math.max(0, ...minutes)
  const parts = (step: number) => Math.ceil(to / step) - Math.floor(from / step)
  let step = STEPS.find((s) => parts(s) <= 4)
  for (let days = 1; !step; days *= 2) if (parts(days * 1440) <= 4) step = days * 1440
  const first = Math.floor(from / step)
  const count = Math.max(1, parts(step))
  const ticks = Array.from({ length: count + 1 }, (_, i) => (first + i) * step)
  return { min: ticks[0]!, max: ticks[count]!, ticks }
}

export const entryState = (
  { starts_at, ends_at }: Pick<ReferenceEntry, 'starts_at' | 'ends_at'>,
  now: number,
): 'active' | 'expired' | 'waiting' => {
  if (ends_at && Date.parse(ends_at) <= now) return 'expired'
  if (starts_at && Date.parse(starts_at) > now) return 'waiting'
  return 'active'
}

export const ENTRY_STATE = {
  active: { label: 'In use', tone: 'ok' },
  waiting: { label: 'Not started', tone: 'info' },
  expired: { label: 'Expired', tone: 'neutral' },
} satisfies Record<string, { label: string; tone: Tone }>

/** What the value of an entry is, for each list. */
export const VALUE_LABEL: Record<ReferenceList['name'], string> = {
  approved_remote_tools: 'Tool name',
  trusted_domains: 'Domain',
  breached_accounts: 'Account',
  approved_changes: 'Account',
  maintenance_windows: 'Account or device',
  approved_registries: 'Registry',
}

/** How a value is compared, so that nobody approves more, or less, than they meant to. */
export const matchText = (list: ReferenceList['name'], value: string): string => {
  if (list === 'trusted_domains' || list === 'approved_registries')
    return 'Write it as vendor.example. Hosts below it are covered too, so it takes no *.'
  return value === '*'
    ? 'A * alone matches every value, so the rules will treat them all alike.'
    : 'Capital letters make no difference. A * at the end matches any ending.'
}
