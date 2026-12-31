import { FileWarning, RotateCcw, TriangleAlert } from 'lucide-react'
import { useId } from 'react'
import { usePlaybooks } from '@/api/response'
import type { ActionMode, Playbook } from '@/api/response'
import { useAuth } from '@/auth/AuthProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { Problem } from '../incidents/parts'
import { actionText } from './text'

const startText = (playbook: Playbook, mode: ActionMode): string => {
  if (playbook.mode === 'manual') return 'Always waits for a person.'
  return mode === 'auto'
    ? 'May start by itself when such an incident opens, inside the guardrails.'
    : 'Could start by itself, but the mode that is on does not allow it.'
}

function PlaybookCard({
  playbook: p,
  mode,
  onUse,
}: {
  playbook: Playbook
  mode: ActionMode
  /** Left out while an organization has to be chosen first. */
  onUse?: () => void
}) {
  const title = useId()
  const { can } = useAuth()
  return (
    <section
      aria-labelledby={title}
      className="space-y-3 rounded-lg border border-border bg-surface p-4 text-sm"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 id={title} className="wrap-anywhere text-base font-semibold">
            {p.name}
          </h2>
          <p className="wrap-anywhere text-xs text-muted">
            {p.id} · version {p.version} ·{' '}
            {p.source === 'yours' ? 'your own file' : 'comes with TRUSTGRID'}
          </p>
        </div>
        {!p.problem && can('response.run') && (
          <Button aria-label={`Use ${p.name}`} disabled={!onUse} onClick={onUse}>
            Use
          </Button>
        )}
      </div>
      {p.problem ? (
        <div className="flex items-start gap-2 rounded-md bg-danger-soft p-3 text-danger">
          <FileWarning size={16} aria-hidden className="mt-0.5 shrink-0" />
          <div className="min-w-0">
            <p className="font-medium">This file could not be read, so it cannot run.</p>
            <p className="wrap-anywhere whitespace-pre-wrap">{p.problem}</p>
          </div>
        </div>
      ) : (
        <>
          <p className="wrap-anywhere">{p.description}</p>
          <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1">
            <dt className="text-muted">Meant for</dt>
            <dd className="wrap-anywhere">{p.trigger}</dd>
            <dt className="text-muted">Start</dt>
            <dd>
              <Badge tone={p.mode === 'auto' ? 'accent' : 'neutral'}>
                {p.mode === 'auto' ? 'automatic' : 'manual'}
              </Badge>{' '}
              {startText(p, mode)}
            </dd>
          </dl>
          <h3 className="font-semibold">Steps</h3>
          <ol aria-label="Steps" className="space-y-2">
            {p.steps.map((step, i) => (
              <li key={i} className="rounded-md border border-border p-3">
                <p className="wrap-anywhere font-medium">
                  {i + 1}. {step.name}
                </p>
                <p className="wrap-anywhere text-muted">
                  {actionText(step.action)} on <code className="text-xs">{step.target}</code>
                </p>
                {step.condition && (
                  <p className="wrap-anywhere text-muted">
                    Only when <code className="text-xs">{step.condition}</code>
                  </p>
                )}
                <p className="text-xs text-muted">
                  Waits at most {step.timeout_seconds} s. If it fails, the run{' '}
                  {step.on_error === 'stop' ? 'stops' : 'goes on'}.
                </p>
                <Reversible yes={step.reversible} />
              </li>
            ))}
          </ol>
        </>
      )}
    </section>
  )
}

export function Reversible({ yes }: { yes: boolean }) {
  const Icon = yes ? RotateCcw : TriangleAlert
  return (
    <p className="mt-1 flex items-center gap-1.5 text-xs font-medium">
      <Icon size={14} aria-hidden className={yes ? 'text-muted' : 'text-warn'} />
      {yes ? 'Can be undone' : 'Cannot be undone'}
    </p>
  )
}

export function Playbooks({ onUse }: { onUse?: (id: string) => void }) {
  const playbooks = usePlaybooks()
  if (playbooks.isPending) return <Skeleton rows={6} label="Loading playbooks" />
  if (playbooks.isError)
    return <Problem error={playbooks.error} onRetry={() => void playbooks.refetch()} />
  const { items, action_mode } = playbooks.data
  if (items.length === 0) return <EmptyState title="No playbooks yet" />
  return (
    <div className="space-y-4">
      {items.map((p) => (
        <PlaybookCard
          key={p.id}
          playbook={p}
          mode={action_mode}
          onUse={onUse && (() => onUse(p.id))}
        />
      ))}
    </div>
  )
}
