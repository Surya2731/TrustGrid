import type { Timeline } from '@/api/incidents'
import { Badge } from '@/components/ui/Badge'
import { pluralize } from '@/lib/format'
import { TYPE_LABEL } from './text'

/** Who the timeline is about, which logins were looked for, and which were left out and why. */
export function About({
  timeline: t,
  aliases,
  onAliases,
}: {
  timeline: Timeline
  aliases: boolean
  onAliases: (on: boolean) => void
}) {
  const linked = t.aliases.filter((a) => a.via !== 'self')
  return (
    <section aria-label="About" className="space-y-2 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="min-w-0 text-lg font-semibold wrap-anywhere">{t.label}</h2>
        <Badge>{TYPE_LABEL[t.entity_type] ?? t.entity_type}</Badge>
        <span className="text-muted" role="status">
          {pluralize(t.total, 'event')}
        </span>
      </div>
      {t.entity_type === 'identity' && (
        <>
          <p className="wrap-anywhere">
            {t.logins.length > 0 ? (
              <>
                Logins searched: <strong>{t.logins.join(', ')}</strong>
              </>
            ) : (
              'No login belongs to this identity alone, so no events can be shown for it.'
            )}
          </p>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={aliases}
              onChange={(e) => onAliases(e.target.checked)}
            />
            Include the same person&apos;s linked logins
          </label>
          {linked.length > 0 && (
            <div>
              <p className="text-muted">
                Linked accounts, found to be the same person by correlation:
              </p>
              <ul aria-label="Linked accounts" className="mt-1 list-disc pl-5">
                {linked.map((a) => (
                  <li key={a.identity_id} className="wrap-anywhere">
                    {a.login} <span className="text-muted">in {a.source}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
      {t.excluded_logins.length > 0 && (
        <p className="rounded-md bg-warn-soft px-3 py-2 text-warn wrap-anywhere">
          Left out: <strong>{t.excluded_logins.join(', ')}</strong>. Someone else uses{' '}
          {t.excluded_logins.length === 1 ? 'this login' : 'these logins'} too, so the events cannot
          be put down to one person. Search for the login itself to see them.
        </p>
      )}
    </section>
  )
}
