import type { IntegrationItem } from '@/api/types'
import { formatDate } from '@/lib/format'

/** Three different facts: a time, "never used" (the source reports use and there was none), and
 *  "not reported" (the source does not say). The last two are never shown as the same thing. */
export function lastUsedText(item: Pick<IntegrationItem, 'last_used' | 'usage_known'>): string {
  if (item.last_used) return formatDate(item.last_used)
  return item.usage_known ? 'Never used' : 'Not reported'
}

export const RULE_TITLES: Record<string, string> = {
  'integration.no_owner': 'No owner',
  'integration.owner_departed': 'Owner has left',
  'integration.dormant': 'Dormant',
  'integration.high_risk_scope': 'High-risk scope',
  'integration.over_scoped': 'More access than used',
}

const ACCESS_WORDS: Record<string, string> = {
  read: 'read',
  write: 'read and change',
  admin: 'full control of',
}

/** "mail: read and change" for the data a blast radius reaches. */
export const dataText = (category: string, access: string) =>
  `${category.replace('_', ' ')}: ${ACCESS_WORDS[access] ?? access}`
