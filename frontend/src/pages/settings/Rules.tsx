import { useId, useRef, useState } from 'react'
import { useChangeRule, useRules } from '@/api/platform'
import type { Rule, RuleList } from '@/api/platform'
import { useAuth } from '@/auth/AuthProvider'
import { Badge, SeverityBadge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { cn } from '@/lib/cn'
import { useFilters } from '../incidents/hooks'
import { Problem, Refused, SearchBox } from '../incidents/parts'

const TYPE: Record<string, string> = {
  threshold: 'Counts events',
  sequence: 'One thing after another',
  baseline: 'More than usual',
  first_seen: 'Never seen before',
  composite: 'Looks at a whole incident',
}

const tunedText = ({ params, defaults }: Rule): string =>
  Object.entries(params)
    .filter(([key, value]) => String(value) !== String(defaults[key]))
    .map(
      ([key, value]) =>
        `${key.replaceAll('_', ' ')} ${String(value)}, as delivered ${String(defaults[key])}`,
    )
    .join('; ')

function RuleRow({ rule: r }: { rule: Rule }) {
  const { can } = useAuth()
  const change = useChangeRule(r.id)
  const [asking, setAsking] = useState(false)
  const title = useId()
  const row = useRef<HTMLElement>(null)
  const mayChange = can('rules.manage')
  const tuned = tunedText(r)
  const switchOver = () => {
    if (change.isPending) return
    change.reset()
    if (r.enabled) setAsking(true)
    else change.mutate({ enabled: true })
  }
  return (
    <article ref={row} aria-labelledby={title} className="space-y-2 px-4 py-3 text-sm">
      <div className="flex items-start gap-4">
        <div className="min-w-0 flex-1 space-y-1">
          <h2 id={title} className="wrap-anywhere font-semibold">
            {r.name}
          </h2>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
            <SeverityBadge severity={r.severity} />
            <span className="wrap-anywhere">{r.id}</span>
            <span className="wrap-anywhere">{r.technique}</span>
            <span>{TYPE[r.type] ?? r.type}</span>
            {r.source !== 'builtin' && <Badge tone="accent">your own</Badge>}
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <span aria-hidden={mayChange} className={cn(!r.enabled && 'text-muted')}>
            {r.enabled ? 'On' : 'Off'}
          </span>
          {mayChange && (
            // Not disabled while it is saved: a disabled switch loses the keyboard's place.
            <button
              type="button"
              role="switch"
              aria-checked={r.enabled}
              aria-labelledby={title}
              aria-disabled={change.isPending}
              onClick={switchOver}
              className={cn(
                'flex h-6 w-11 items-center rounded-full border p-0.5',
                r.enabled ? 'border-accent bg-accent' : 'border-muted bg-surface-2',
                change.isPending && 'opacity-60',
              )}
            >
              <span
                aria-hidden
                className={cn(
                  'size-4 rounded-full transition',
                  r.enabled ? 'translate-x-5 bg-accent-contrast' : 'bg-muted',
                )}
              />
            </button>
          )}
        </div>
      </div>
      <details>
        <summary className="cursor-pointer font-medium text-accent">What it looks for</summary>
        <p className="wrap-anywhere mt-1">{r.description}</p>
      </details>
      {tuned && <p className="wrap-anywhere text-xs">Tuned: {tuned}.</p>}
      {r.problem && (
        <p className="wrap-anywhere text-xs text-warn">A saved change is not in use: {r.problem}</p>
      )}
      {mayChange && (r.tuned || r.enabled !== r.default_enabled) && (
        <Button
          aria-label={`As delivered: ${r.name}`}
          aria-disabled={change.isPending}
          onClick={() => {
            if (change.isPending) return
            change.mutate(
              { reset: true },
              // The button goes away with what it undid.
              {
                onSuccess: () =>
                  row.current?.querySelector<HTMLElement>('[role="switch"]')?.focus(),
              },
            )
          }}
        >
          As delivered
        </Button>
      )}
      {change.isError && !asking && <Refused error={change.error} />}
      <Dialog open={asking} onOpenChange={setAsking} title={`Switch off “${r.name}”?`}>
        <div className="space-y-3 text-sm">
          <p>
            From now on it raises no alerts, in every organization, until somebody switches it on
            again. Alerts it raised before stay.
          </p>
          {change.isError && <Refused error={change.error} />}
          <div className="flex flex-wrap gap-2">
            <Button
              variant="danger"
              disabled={change.isPending}
              onClick={() =>
                change.mutate({ enabled: false }, { onSuccess: () => setAsking(false) })
              }
            >
              {change.isPending ? 'Switching off…' : 'Switch it off'}
            </Button>
            <Button onClick={() => setAsking(false)}>Leave it on</Button>
          </div>
        </div>
      </Dialog>
    </article>
  )
}

function Mistakes({ problems }: { problems: RuleList['problems'] }) {
  const title = useId()
  if (problems.length === 0) return null
  return (
    <section
      aria-labelledby={title}
      className="mb-4 rounded-lg bg-warn-soft px-4 py-3 text-sm text-warn"
    >
      <h2 id={title} className="font-semibold">
        Rule files with a mistake
      </h2>
      <ul className="wrap-anywhere mt-1 space-y-2">
        {problems.map((p) => (
          <li key={`${p.source} ${p.file}`}>
            <strong>{p.file}</strong>:{' '}
            {p.still_using_previous
              ? 'the last good version is still in use.'
              : 'the rule is not in use.'}
            <ul className="list-inside list-disc">
              {p.errors.map((e, i) => (
                <li key={i}>
                  {e.line > 0 && `Line ${e.line}: `}
                  {e.path} {e.message}
                </li>
              ))}
            </ul>
          </li>
        ))}
      </ul>
    </section>
  )
}

export function Rules() {
  const rules = useRules()
  const filters = useFilters()
  if (rules.isPending) return <Skeleton rows={8} label="Loading rules" />
  if (rules.isError) return <Problem error={rules.error} onRetry={() => void rules.refetch()} />
  const { items, problems } = rules.data
  const q = filters.get('q').trim().toLowerCase()
  const onlyOff = filters.get('off') === '1'
  const shown = items.filter(
    (r) =>
      (!onlyOff || !r.enabled) &&
      [r.id, r.name, r.technique, r.description].some((text) => text.toLowerCase().includes(q)),
  )
  const off = items.filter((r) => !r.enabled).length
  return (
    <>
      <Mistakes problems={problems} />
      {items.length === 0 ? (
        <EmptyState title="No rules" />
      ) : (
        <>
          <div className="mb-3 flex flex-wrap items-end gap-x-6 gap-y-3">
            <SearchBox
              label="Search rules"
              value={filters.get('q')}
              placeholder="Name, id or technique"
              maxLength={100}
              onSearch={(text) => filters.set({ q: text || null })}
            />
            <label className="flex min-h-9 items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={onlyOff}
                onChange={(e) => filters.set({ off: e.target.checked ? '1' : null })}
              />
              Only rules that are off
            </label>
            <p role="status" className="min-h-9 content-center text-sm text-muted">
              {items.length - off} of {items.length} rules are on.
              {shown.length < items.length && ` Showing ${shown.length}.`}
            </p>
          </div>
          {shown.length === 0 && <EmptyState title="No rule matches" />}
          <ul
            aria-label="Rules"
            hidden={shown.length === 0}
            className="divide-y divide-border rounded-lg border border-border bg-surface"
          >
            {shown.map((r) => (
              <li key={r.id}>
                <RuleRow rule={r} />
              </li>
            ))}
          </ul>
        </>
      )}
    </>
  )
}
