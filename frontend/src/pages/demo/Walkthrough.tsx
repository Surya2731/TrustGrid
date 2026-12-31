import { Pause, Play, RotateCcw, SkipForward, StepForward } from 'lucide-react'
import { useEffect, useId, useMemo, useRef } from 'react'
import { Link } from 'react-router-dom'
import type { ScenarioInfo } from '@/api/detection'
import type { DemoRun } from '@/api/platform'
import { useOrganization } from '@/auth/OrganizationProvider'
import { Badge, SeverityBadge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { cn } from '@/lib/cn'
import { fromDemo } from '../incidents/demoLink'
import { Track } from './Track'
import { beginsText, clockText, doesText, endText, happensText, spokenText, stepsOf } from './story'
import type { Step } from './story'
import { usePlayer } from './usePlayer'

/** The supplier that a scenario is about. Its revocation plan is on “Are we affected?”. */
const SUPPLIER: Record<string, string> = { 'SC-01': 'SalesEngage' }

const SPEEDS = [0.5, 1, 2, 4]

function StepCard({ step, scenario, now }: { step: Step; scenario: ScenarioInfo; now: boolean }) {
  return (
    <div
      className={cn(
        'wrap-anywhere space-y-3 rounded-lg border bg-surface p-4 text-sm',
        now ? 'border-accent' : 'border-border',
      )}
    >
      <p className="font-semibold tabular-nums">{clockText(step.minutes)}</p>
      {step.alerts.length === 0 && (
        <div>
          <h3 className="font-medium">{beginsText(scenario.benign)}</h3>
          <p>{scenario.narrative}</p>
          <p className="mt-1 text-muted">
            TRUSTGRID reads the logs as they come in and compares them with its rules.
          </p>
        </div>
      )}
      {step.alerts.map((alert, i) => (
        <div key={i} className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="font-medium">{alert.rule_name}</h3>
            <SeverityBadge severity={alert.severity} />
            {alert.kind === 'false_alarm' && <Badge tone="warn">False alarm</Badge>}
            {alert.kind === 'unsure' && <Badge>Not expected</Badge>}
            <span className="text-xs text-muted">{alert.rule_id}</span>
          </div>
          <dl className="grid gap-x-4 sm:grid-cols-[11rem_1fr]">
            <dt className="text-muted">What happens</dt>
            <dd>
              {happensText(alert)}
              {scenario.benign
                ? ' It is ordinary work, so nothing has to be done.'
                : alert.kind === 'false_alarm' && ' Here it was ordinary work, and no attack.'}
            </dd>
            <dt className="mt-1 text-muted sm:mt-0">What TRUSTGRID does</dt>
            <dd>{doesText(alert)}</dd>
          </dl>
        </div>
      ))}
    </div>
  )
}

function Ending({ run, scenario }: { run: DemoRun; scenario: ScenarioInfo }) {
  const { organizations, selectedId, select } = useOrganization()
  const { incident_ids: incidents, replay } = run
  const vendor = SUPPLIER[scenario.id]
  const name = organizations.find((o) => o.id === run.organization_id)?.name ?? 'the demo'
  return (
    <div className="wrap-anywhere space-y-2 text-sm">
      <p className="font-medium">{endText(replay.alerts.length, incidents.length)}</p>
      <p>
        <span className="text-muted">What should come of it:</span> {scenario.expected_outcome}
      </p>
      {vendor && (
        <p>
          <Link
            to={`/affected?q=${encodeURIComponent(vendor)}&type=vendor`}
            onClick={() => select(run.organization_id)}
            className="text-accent underline underline-offset-2"
          >
            Open the revocation plan
          </Link>{' '}
          on the page “Are we affected?”: what to switch off, in which order, and who owns it.
        </p>
      )}
      {replay.missed_rules.length > 0 && (
        <p>
          These rules should have fired and stayed quiet: {replay.missed_rules.join(', ')}. They may
          be switched off, or their settings may be too strict.
        </p>
      )}
      {incidents.length > 0 && (
        <>
          <p>
            TRUSTGRID joined the alerts into incidents like any other. The data is made up, so you
            can try everything on them. A link takes you to the organization “{name}”, and the
            incident has a link back.
          </p>
          <ul aria-label="Incidents" className="flex flex-wrap gap-x-4 gap-y-1">
            {incidents.map((id, i) => (
              <li key={id}>
                <Link
                  to={`/incidents?incident=${encodeURIComponent(id)}`}
                  state={fromDemo(selectedId)}
                  onClick={() => select(run.organization_id)}
                  className="text-accent underline underline-offset-2"
                >
                  Open incident {i + 1} of {incidents.length}
                </Link>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  )
}

export function Walkthrough({ run, scenario }: { run: DemoRun; scenario: ScenarioInfo }) {
  const title = useId()
  const steps = useMemo(() => stepsOf(run.replay, scenario.benign), [run, scenario])
  const minutes = useMemo(() => steps.map((s) => s.minutes), [steps])
  const player = usePlayer(minutes)
  const start = useRef<HTMLHeadingElement>(null)
  const ending = useRef<HTMLHeadingElement>(null)
  const skipped = useRef(false)
  const { step, ended } = player
  const shown = steps.slice(0, step + 1)

  // What the button "Start" led to is here, and on a phone below what can be seen.
  useEffect(() => start.current?.focus(), [])
  // Only when the button that was pressed has just gone away. Somebody who is reading stays there.
  useEffect(() => {
    if (ended && skipped.current) ending.current?.focus()
    skipped.current = false
  }, [ended])

  return (
    <section aria-labelledby={title} className="space-y-4">
      <div className="space-y-4 rounded-lg border border-border bg-surface p-4">
        <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
          <h2
            id={title}
            ref={start}
            tabIndex={-1}
            className="wrap-anywhere min-w-0 text-base font-semibold focus:outline-none"
          >
            Walkthrough: {scenario.name}
          </h2>
          <p data-testid="clock" className="text-xl font-semibold tabular-nums">
            {clockText(player.clock)}
          </p>
        </div>
        <Track
          steps={steps}
          shown={step + 1}
          minutes={player.minutes}
          clock={player.clock}
          benign={scenario.benign}
        />
        <div role="group" aria-label="Playback" className="flex flex-wrap items-center gap-2">
          {ended ? (
            <Button onClick={player.again}>
              <RotateCcw size={14} aria-hidden /> Watch again
            </Button>
          ) : (
            <>
              <Button variant="primary" onClick={player.toggle}>
                {player.playing ? <Pause size={14} aria-hidden /> : <Play size={14} aria-hidden />}
                {player.playing ? 'Pause' : 'Play'}
              </Button>
              <Button
                onClick={() => {
                  skipped.current = step + 1 === steps.length - 1
                  player.next()
                }}
              >
                <StepForward size={14} aria-hidden /> Next step
              </Button>
              <Button
                onClick={() => {
                  skipped.current = true
                  player.skip()
                }}
              >
                <SkipForward size={14} aria-hidden /> Skip to the end
              </Button>
            </>
          )}
          <label className="ml-auto flex items-center gap-2 text-sm">
            Speed
            <select
              value={player.speed}
              onChange={(e) => player.setSpeed(Number(e.target.value))}
              className="min-h-9 rounded-md border border-border bg-surface px-2"
            >
              {SPEEDS.map((speed) => (
                <option key={speed} value={speed}>
                  {speed}×
                </option>
              ))}
            </select>
          </label>
        </div>
        <p className="text-xs text-muted">
          Each step stays for a few seconds, so quiet hours pass as fast as minutes.
        </p>
        {/* One thing at a time: the clock and the picture are not read out. */}
        <p data-testid="announcer" aria-live="polite" className="sr-only">
          {ended
            ? `The end. ${endText(run.replay.alerts.length, run.incident_ids.length)}`
            : spokenText(steps[step]!, scenario.benign)}
        </p>
      </div>

      {ended && (
        <div className="rounded-lg border border-accent bg-surface p-4">
          <h2
            ref={ending}
            tabIndex={-1}
            className="mb-2 text-base font-semibold focus:outline-none"
          >
            How it ended
          </h2>
          <Ending run={run} scenario={scenario} />
        </div>
      )}

      <div>
        <h2 className="mb-2 text-sm font-semibold">What happened, newest first</h2>
        <ol reversed aria-label="What happened, newest first" className="space-y-3">
          {shown
            .map((s, i) => (
              <li key={i} aria-current={i === step && !ended ? 'step' : undefined}>
                <StepCard step={s} scenario={scenario} now={i === step && !ended} />
              </li>
            ))
            .reverse()}
        </ol>
      </div>
    </section>
  )
}
