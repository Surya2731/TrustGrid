import { PageHeader } from '@/components/ui/Card'
import { Tabs } from '@/components/ui/Tabs'
import { Attack } from './detection/Attack'
import { Lists } from './detection/Lists'
import { Scenarios } from './detection/Scenarios'
import { Surfaces } from './detection/Surfaces'
import { useFilters } from './incidents/hooks'

const TABS = ['attack', 'surfaces', 'scenarios', 'lists'] as const

export function DetectionPage() {
  const filters = useFilters()
  return (
    <>
      <PageHeader
        title="Detection"
        description="What the rules can see, what they cannot, and proof that they work."
      />
      <Tabs
        label="Detection"
        value={filters.pick('tab', TABS) || 'attack'}
        // The other parts of the address belong to the tab being left.
        onValueChange={(tab) => filters.set({ tab, status: null, top: null, technique: null })}
        tabs={[
          { value: 'attack', label: 'ATT&CK coverage', content: <Attack /> },
          { value: 'surfaces', label: 'Attack surfaces', content: <Surfaces /> },
          { value: 'scenarios', label: 'Scenarios', content: <Scenarios /> },
          { value: 'lists', label: 'Lists', content: <Lists /> },
        ]}
      />
    </>
  )
}
