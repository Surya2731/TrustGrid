import { useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { useScenarios } from '@/api/detection'
import type { ScenarioInfo } from '@/api/detection'
import { useDemoState, useResetDemo, useStartDemo } from '@/api/platform'
import type { DemoRun, DemoState } from '@/api/platform'
import { useOrganization } from '@/auth/OrganizationProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { PageHeader } from '@/components/ui/Card'
import { SelectField } from '@/components/ui/Field'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { Reset } from './demo/Reset'
import { Walkthrough } from './demo/Walkthrough'
import { Problem, Refused, Surfaces } from './incidents/parts'

function Demo({ state, scenarios }: { state: DemoState; scenarios: ScenarioInfo[] }) {
  const [chosen, setChosen] = useState(scenarios[0]?.id ?? '')
  // The number makes a second start a new walkthrough, from the beginning.
  const [run, setRun] = useState<{ n: number; data: DemoRun } | null>(null)
  const { selectedId, select } = useOrganization()
  const start = useStartDemo()
  const setup = useRef<HTMLDivElement>(null)
  // Kept with the address and not in this page: when the organization that goes away is the one
  // chosen at the top, the page starts again, and nobody would be told that it worked.
  const navigate = useNavigate()
  const emptied = (useLocation().state as { emptied?: boolean } | null)?.emptied === true
  const sayEmptied = (emptied: boolean) => void navigate('.', { replace: true, state: { emptied } })
  const [asking, setAsking] = useState(false)
  const done = useRef(false)
  const reset = useResetDemo(() => {
    done.current = true
    setAsking(false)
    setRun(null)
    sayEmptied(true)
    if (selectedId === state.organization_id) select(null)
  })
  useEffect(() => {
    if (emptied && document.activeElement === document.body)
      setup.current?.querySelector('select')?.focus()
  }, [emptied])
  const scenario = scenarios.find((s) => s.id === chosen)
  const playing = run && scenarios.find((s) => s.id === run.data.replay.scenario_id)
  if (!scenario) return <EmptyState title="No scenarios to play" />
  return (
    <div className="space-y-6">
      <div ref={setup} className="space-y-4 rounded-lg border border-border bg-surface p-4 text-sm">
        <SelectField label="Scenario" value={chosen} onChange={(e) => setChosen(e.target.value)}>
          {scenarios.map((s) => (
            <option key={s.id} value={s.id}>
              {s.id} {s.name}
            </option>
          ))}
        </SelectField>
        <div className="wrap-anywhere space-y-2">
          {scenario.benign && <Badge tone="info">ordinary work, no attack</Badge>}
          <p>{scenario.narrative}</p>
          <Surfaces surfaces={scenario.surfaces} />
        </div>
        <div className="flex flex-wrap items-center gap-3">
          {/* Not disabled while it runs: a disabled button loses the keyboard's place. */}
          <Button
            variant="primary"
            aria-disabled={start.isPending}
            onClick={() => {
              if (start.isPending) return
              done.current = false
              if (emptied) sayEmptied(false)
              // The browser may remember the demo's organization from before a reset. It comes back
              // now, and being taken there would end the walkthrough before it begins.
              if (selectedId === null) select(null)
              start.mutate(chosen, {
                onSuccess: (data) => setRun({ n: (run?.n ?? 0) + 1, data }),
              })
            }}
          >
            {start.isPending ? 'Preparing…' : 'Start'}
          </Button>
          {(state.organization_id ?? state.played.length > 0) && (
            <Reset
              played={state.played}
              reset={reset}
              asking={asking}
              onAsking={setAsking}
              returnFocus={() => (done.current ? setup.current?.querySelector('select') : null)}
            />
          )}
          <p role="status" className="text-muted">
            {start.isPending
              ? 'Making the events and running the rules on them. This takes a few seconds.'
              : emptied && 'The demo is empty again.'}
          </p>
        </div>
        {state.played.length > 0 && (
          <p className="text-xs text-muted">Played so far: {state.played.join(', ')}</p>
        )}
        {start.isError && <Refused error={start.error} />}
      </div>
      {run && playing && <Walkthrough key={run.n} run={run.data} scenario={playing} />}
    </div>
  )
}

/** The demo can no longer run, but one from before may still be there: it can be removed. */
function Unavailable({ state }: { state: DemoState }) {
  const { selectedId, select } = useOrganization()
  const [asking, setAsking] = useState(false)
  // With the address, as above: the page may start again when the organization goes away.
  const navigate = useNavigate()
  const emptied = (useLocation().state as { emptied?: boolean } | null)?.emptied === true
  const said = useRef<HTMLParagraphElement>(null)
  const done = useRef(false)
  const reset = useResetDemo(() => {
    done.current = true
    setAsking(false)
    void navigate('.', { replace: true, state: { emptied: true } })
    if (selectedId === state.organization_id) select(null)
  })
  useEffect(() => {
    if (emptied) said.current?.focus()
  }, [emptied])
  return (
    <EmptyState title="The demo cannot run here">
      <div className="wrap-anywhere space-y-3">
        <p>{state.reason}</p>
        {state.organization_id && (
          <>
            <p>What an earlier demo made is still here.</p>
            <Reset
              played={state.played}
              reset={reset}
              asking={asking}
              onAsking={setAsking}
              returnFocus={() => (done.current ? said.current : null)}
            />
          </>
        )}
        <p role="status" tabIndex={-1} ref={said} className="focus:outline-none">
          {emptied && 'The demo is empty again.'}
        </p>
      </div>
    </EmptyState>
  )
}

export function DemoPage() {
  const state = useDemoState()
  const scenarios = useScenarios()
  const failed = [state, scenarios].find((query) => query.isError)
  return (
    <>
      <PageHeader
        title="Guided demo"
        description="Watch an attack from the threat report unfold minute by minute, and see what TRUSTGRID does. It runs on made-up data in an organization of its own, apart from everything else."
      />
      {failed ? (
        <Problem
          error={failed.error}
          onRetry={() => {
            void state.refetch()
            void scenarios.refetch()
          }}
        />
      ) : !state.data || !scenarios.data ? (
        <Skeleton rows={6} label="Loading the demo" />
      ) : state.data.available ? (
        <Demo state={state.data} scenarios={scenarios.data.items} />
      ) : (
        <Unavailable state={state.data} />
      )}
    </>
  )
}
