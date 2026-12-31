import { PageHeader } from '@/components/ui/Card'
import { Tabs } from '@/components/ui/Tabs'
import { Infrastructure } from './exposure/Infrastructure'
import { Ranking } from './exposure/Ranking'
import { RemoteTools } from './exposure/RemoteTools'
import { useFilters } from './incidents/hooks'

export function ExposurePage() {
  const { pick, set } = useFilters()
  return (
    <>
      <PageHeader
        title="Tools and devices"
        description="Tools that let someone into a machine from far away, and the devices everything else depends on."
      />
      <Tabs
        label="Tools and devices"
        value={pick('tab', ['infrastructure', 'ranking']) || 'tools'}
        onValueChange={(tab) =>
          set({ tab: tab === 'tools' ? null : tab, days: null, status: null, kind: null })
        }
        tabs={[
          { value: 'tools', label: 'Remote access tools', content: <RemoteTools /> },
          { value: 'infrastructure', label: 'Infrastructure', content: <Infrastructure /> },
          { value: 'ranking', label: 'What to fix first', content: <Ranking /> },
        ]}
      />
    </>
  )
}
