// Wording about people. A signal is a reason to look, not a judgement: nothing here says or
// hints that someone did something wrong.
import type { PersonRisk } from '@/api/exposure'
import type { Tone } from '@/components/ui/Badge'

export const KIND: Record<PersonRisk['kind'], string> = {
  candidate: 'Candidate',
  contractor: 'Contractor',
  employee: 'Employee',
}

export const LEVELS = ['high', 'medium', 'low'] as const
export const LEVEL: Record<PersonRisk['level'], { label: string; tone: Tone }> = {
  high: { label: 'Look at first', tone: 'warn' },
  medium: { label: 'Look at', tone: 'info' },
  low: { label: 'Low', tone: 'neutral' },
}

type Decision = Exclude<PersonRisk['review'], 'none'>
export const DECISIONS: { value: Decision; label: string; about: string }[] = [
  { value: 'checking', label: 'Checking', about: 'Someone is finding out more.' },
  { value: 'cleared', label: 'Cleared', about: 'There is an ordinary explanation.' },
  { value: 'confirmed', label: 'Confirmed', about: 'A person checked, and the concern stands.' },
]
export const decisionText = (review: PersonRisk['review']): string =>
  DECISIONS.find((d) => d.value === review)?.label ?? 'Nobody has looked yet'
