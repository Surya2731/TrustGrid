import { CircleAlert, CircleCheck, CircleX } from 'lucide-react'
import type { ReplayAlert, ReplayResult } from '@/api/detection'
import { pluralize } from '@/lib/format'
import { AlertAxis } from './AlertAxis'
import { Figure } from './parts'
import { shareText } from './text'

const verdict = (result: ReplayResult, benign: boolean): string => {
  if (benign)
    return result.passed
      ? `Nothing high or critical fired on ordinary work, which is what this one is for.${
          result.alerts.length > 0 ? ' Some lower alerts did fire.' : ''
        }`
      : 'Something high or critical fired on ordinary work: a false alarm.'
  if (result.passed) return 'The rules saw this attack.'
  return result.missed_rules.length > 0
    ? 'Rules that should have seen the attack did not. One may be switched off, or its settings too strict.'
    : 'The rules did not do what this scenario expects.'
}

/** The name of a rule that fired. The lists hold the rule of the plan (DR-016), the alerts the one
 *  that raised them, which can be a variant of it (DR-016B). */
const seenAs = (id: string, alerts: ReplayAlert[]): string => {
  const own = alerts.find((a) => a.rule_id === id)
  if (own) return own.rule_name
  const variant = alerts.find(
    (a) => a.rule_id.startsWith(id) && /^[a-z]$/i.test(a.rule_id.slice(id.length)),
  )
  return variant ? `as ${variant.rule_id}, ${variant.rule_name}` : ''
}

/** What a replay gave: the verdict, the score, each rule, and when the alerts came. */
export function Replay({ result, benign }: { result: ReplayResult; benign: boolean }) {
  const missed = new Set(result.missed_rules)
  const expected = result.expected_rules.length
  const Verdict = result.passed ? CircleCheck : CircleX
  const rules = [
    ...result.expected_rules.map((id) => ({ id, state: missed.has(id) ? 'Missed' : 'Fired' })),
    ...result.unexpected_rules.map((id) => ({ id, state: 'Not expected' })),
  ]
  return (
    <div className="space-y-4 border-t border-border pt-4 text-sm">
      <div>
        <h3 className="flex items-center gap-2 text-base font-semibold">
          <Verdict size={18} aria-hidden className={result.passed ? 'text-ok' : 'text-danger'} />
          {result.passed ? 'Passed' : 'Failed'}
        </h3>
        <p>
          {verdict(result, benign)}{' '}
          <span className="text-muted">
            {pluralize(result.events, 'event')} replayed in memory; nothing was stored.
          </span>
        </p>
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <Figure label="Precision" value={shareText(result.precision, 'Nothing fired')}>
          {result.precision !== null &&
            `${result.true_positives} of ${result.true_positives + result.false_positives} alerts were about the attack`}
        </Figure>
        <Figure label="Recall" value={shareText(result.recall, 'Nothing was expected')}>
          {result.recall !== null &&
            `${expected - missed.size} of ${expected} expected rules saw the attack`}
        </Figure>
      </div>
      {rules.length > 0 && (
        <div>
          <h4 className="mb-1 font-semibold">Rules</h4>
          <ul aria-label="Rules" className="space-y-1">
            {rules.map(({ id, state }) => {
              const Icon =
                state === 'Fired' ? CircleCheck : state === 'Missed' ? CircleX : CircleAlert
              const colour =
                state === 'Fired' ? 'text-ok' : state === 'Missed' ? 'text-danger' : 'text-warn'
              return (
                <li key={id} className="flex items-start gap-2">
                  <Icon size={16} aria-hidden className={`mt-0.5 shrink-0 ${colour}`} />
                  <span className="w-24 shrink-0 font-medium">{state}</span>
                  <span className="wrap-anywhere min-w-0">
                    {id} <span className="text-muted">{seenAs(id, result.alerts)}</span>
                  </span>
                </li>
              )
            })}
          </ul>
        </div>
      )}
      <AlertAxis result={result} />
    </div>
  )
}
