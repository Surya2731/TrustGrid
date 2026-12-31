import { PageHeader } from '@/components/ui/Card'
import { Tabs } from '@/components/ui/Tabs'
import { Checks } from './access/Checks'
import { Elevations } from './access/Elevations'
import { useFilters } from './incidents/hooks'

export function AccessRequestsPage() {
  const { pick, set } = useFilters()
  return (
    <>
      <PageHeader
        title="Access requests"
        description="Requests that a second person, or a second channel, has to confirm first."
      />
      <Tabs
        label="Access requests"
        value={pick('tab', ['checks']) || 'access'}
        onValueChange={(tab) => set({ tab: tab === 'access' ? null : tab, status: null })}
        tabs={[
          { value: 'access', label: 'Temporary access', content: <Elevations /> },
          { value: 'checks', label: 'Second-channel checks', content: <Checks /> },
        ]}
      />
    </>
  )
}
