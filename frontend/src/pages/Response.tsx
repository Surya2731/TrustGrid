import { useId, useRef, useState } from 'react'
import { useStop } from '@/api/stop'
import { useAuth } from '@/auth/AuthProvider'
import { Button } from '@/components/ui/Button'
import { PageHeader } from '@/components/ui/Card'
import { Tabs } from '@/components/ui/Tabs'
import { useTarget } from './detection/hooks'
import { Notice } from './detection/parts'
import { useFilters } from './incidents/hooks'
import { Playbooks } from './response/Playbooks'
import { Runs } from './response/Runs'
import { StartRun } from './response/StartRun'
import { StopBanner, StopDialog } from './response/Stop'
import { Systems } from './response/Systems'
import { About } from './response/parts'

const TABS = ['runs', 'playbooks', 'systems'] as const
/** What belongs to one tab only, and goes when it is left. */
const CLEAN = { status: null, incident: null, run: null, kind: null, q: null }

export function ResponsePage() {
  const { can, user } = useAuth()
  const filters = useFilters()
  const { needsOrganization } = useTarget()
  // With an incident in the address its organization is known, and the dialog offers to switch.
  const chooseFirst = needsOrganization && !filters.get('incident')
  const whyOff = useId()
  const { data: stop } = useStop()
  const [stopping, setStopping] = useState<'stop' | 'lift' | null>(null)
  const top = useRef<HTMLDivElement>(null)
  // It is for every organization, so it belongs to those who look after all of them.
  const platform = user?.organization_id === null
  const mayStop = platform && can('response.approve') && stop?.stopped === false
  return (
    <>
      <PageHeader
        title="Response"
        description="Playbooks that contain an attack: what they would do, who approved it, and what was changed."
        actions={
          <div className="flex flex-wrap gap-2">
            {mayStop && (
              <Button variant="danger" onClick={() => setStopping('stop')}>
                Stop all containment
              </Button>
            )}
            {can('response.run') && (
              <Button
                variant="primary"
                disabled={chooseFirst}
                aria-describedby={chooseFirst ? whyOff : undefined}
                onClick={() => filters.set({ start: 'yes' })}
              >
                Respond to an incident
              </Button>
            )}
          </div>
        }
      />
      <div ref={top} tabIndex={-1} className="focus:outline-none">
        <StopBanner
          tellUnknown
          onLift={platform && user.role === 'admin' ? () => setStopping('lift') : undefined}
        />
      </div>
      <About />
      {can('response.run') && chooseFirst && (
        <div className="mb-3">
          <Notice>Choose an organization at the top to respond to one of its incidents.</Notice>
          <div className="flex flex-wrap items-center gap-3 text-sm">
            <p id={whyOff}>
              The button is off because a run belongs to one organization, and you are looking at
              all of them.
            </p>
            <Button onClick={() => filters.set({ start: 'yes' })}>Start from an incident</Button>
          </div>
        </div>
      )}
      <Tabs
        label="Response"
        value={filters.pick('tab', TABS) || 'runs'}
        onValueChange={(tab) => filters.set({ ...CLEAN, tab })}
        tabs={[
          { value: 'runs', label: 'Runs', content: <Runs /> },
          {
            value: 'playbooks',
            label: 'Playbooks',
            content: (
              <Playbooks
                onUse={
                  chooseFirst ? undefined : (playbook) => filters.set({ start: 'yes', playbook })
                }
              />
            ),
          },
          { value: 'systems', label: 'Simulated systems', content: <Systems /> },
        ]}
      />
      {can('response.run') && filters.get('start') === 'yes' && (
        <StartRun
          incidentId={filters.get('incident')}
          playbookId={filters.get('playbook')}
          onIncident={(incident) => filters.set({ incident })}
          onStarted={(run) =>
            filters.set({ ...CLEAN, tab: null, start: null, playbook: null, run: run.id })
          }
          onClose={() => filters.set({ start: null, playbook: null })}
        />
      )}
      {stopping && (
        <StopDialog
          stopped={stopping === 'stop'}
          onClose={() => setStopping(null)}
          // The button that opened it is gone when it worked.
          returnFocus={() => top.current}
        />
      )}
    </>
  )
}
