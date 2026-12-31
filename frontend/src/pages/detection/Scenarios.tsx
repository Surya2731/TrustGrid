import { useId, useState } from 'react'
import { Link } from 'react-router-dom'
import { usePlay, useReplay, useScenarios } from '@/api/detection'
import type { ScenarioInfo, ScenarioPlay } from '@/api/detection'
import { useAuth } from '@/auth/AuthProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { pluralize } from '@/lib/format'
import { Problem, Refused, Surfaces } from '../incidents/parts'
import { Replay } from './Replay'
import { useTarget } from './hooks'
import { Notice, Values } from './parts'

function Played({ result }: { result: ScenarioPlay }) {
  return (
    <div className="border-t border-border pt-4 text-sm">
      <p>
        Added {pluralize(result.events, 'event')}, which raised{' '}
        {pluralize(result.new_alerts, 'new alert')}.{' '}
        {result.incident_ids.length === 0
          ? 'No incident was opened or extended.'
          : 'Incidents opened or extended, most urgent first:'}
      </p>
      {result.incident_ids.length > 0 && (
        <ul aria-label="Incidents" className="mt-1 flex flex-wrap gap-x-4 gap-y-1">
          {result.incident_ids.map((id, i) => (
            <li key={id}>
              <Link
                to={`/incidents?incident=${encodeURIComponent(id)}`}
                className="text-accent underline underline-offset-2"
              >
                Open incident {i + 1} of {result.incident_ids.length}
              </Link>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

function Scenario({ scenario: s }: { scenario: ScenarioInfo }) {
  const title = useId()
  const { can } = useAuth()
  const { needsOrganization, name } = useTarget()
  const replay = useReplay(s.id)
  const play = usePlay(s.id)
  const [asking, setAsking] = useState(false)
  return (
    <section
      aria-labelledby={title}
      className="space-y-4 rounded-lg border border-border bg-surface p-4"
    >
      <div className="space-y-2 text-sm">
        <h2 id={title} className="wrap-anywhere text-base font-semibold">
          {s.id} {s.name}
        </h2>
        {s.benign && <Badge tone="info">ordinary work, no attack</Badge>}
        <p className="wrap-anywhere">{s.narrative}</p>
        <Surfaces surfaces={s.surfaces} />
        {s.expected_rules.length > 0 && (
          <div className="flex flex-wrap items-baseline gap-2">
            <span className="text-muted">Should fire:</span>
            <Values label="Rules that should fire" values={s.expected_rules} />
          </div>
        )}
        <p className="wrap-anywhere text-muted">Expected: {s.expected_outcome}</p>
        {s.benign && (
          <p className="text-muted">
            It passes when nothing high or critical fires. Here, quiet is the right answer.
          </p>
        )}
      </div>
      <div className="flex flex-wrap gap-2">
        {/* Not disabled while it runs: a disabled button loses the keyboard's place. */}
        <Button
          variant="primary"
          aria-label={`Replay ${s.id}`}
          aria-disabled={replay.isPending}
          onClick={() => !replay.isPending && replay.mutate()}
        >
          {replay.isPending ? 'Replaying…' : 'Replay'}
        </Button>
        {can('events.write') && (
          <Button
            aria-label={`Play into this organization: ${s.id}`}
            disabled={needsOrganization}
            onClick={() => {
              play.reset()
              setAsking(true)
            }}
          >
            Play into this organization
          </Button>
        )}
      </div>
      <div role="status" className="sr-only">
        {replay.isPending && `Replaying ${s.id}`}
        {replay.data &&
          `${s.id} ${replay.data.passed ? 'did what it should' : 'did not do what it should'}`}
      </div>
      {replay.isError && <Refused error={replay.error} />}
      {replay.data && <Replay result={replay.data} benign={s.benign} />}
      {/* When the dialog was closed before the answer came. */}
      {play.isError && !asking && <Refused error={play.error} />}
      {play.data && <Played result={play.data} />}

      <Dialog
        open={asking}
        onOpenChange={setAsking}
        title={`Play ${s.id} into ${name || 'this organization'}?`}
      >
        <div className="space-y-3 text-sm">
          <p>
            This adds made-up events to the logs of{' '}
            <strong className="wrap-anywhere">{name || 'this organization'}</strong> and runs the
            rules on them. They can raise alerts and open incidents that everyone there will see.
          </p>
          <p className="text-muted">
            The events are marked as synthetic. To only test the rules, use Replay: it stores
            nothing.
          </p>
          {play.isError && <Refused error={play.error} />}
          <div className="flex flex-wrap gap-2">
            <Button
              variant="primary"
              disabled={play.isPending}
              onClick={() => play.mutate(undefined, { onSuccess: () => setAsking(false) })}
            >
              {play.isPending ? 'Adding…' : 'Add the events'}
            </Button>
            <Button onClick={() => setAsking(false)}>Cancel</Button>
          </div>
        </div>
      </Dialog>
    </section>
  )
}

export function Scenarios() {
  const scenarios = useScenarios()
  const { can } = useAuth()
  const { needsOrganization } = useTarget()
  if (scenarios.isPending) return <Skeleton rows={8} label="Loading scenarios" />
  if (scenarios.isError)
    return <Problem error={scenarios.error} onRetry={() => void scenarios.refetch()} />
  if (scenarios.data.items.length === 0) return <EmptyState title="No scenarios yet" />
  return (
    <>
      <p className="mb-3 max-w-3xl text-sm text-muted">
        Attacks from the threat report, replayed against your rules. A replay runs in memory and
        shows which rules fire, and when.
      </p>
      {can('events.write') && needsOrganization && (
        <Notice>Choose an organization at the top to play a scenario into it.</Notice>
      )}
      <div className="space-y-4">
        {scenarios.data.items.map((s) => (
          <Scenario key={s.id} scenario={s} />
        ))}
      </div>
    </>
  )
}
