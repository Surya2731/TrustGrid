import { useAuth } from '@/auth/AuthProvider'
import { PageHeader } from '@/components/ui/Card'
import { Tabs } from '@/components/ui/Tabs'
import { useSettings } from '@/api/platform'
import { Lists } from './detection/Lists'
import { useFilters } from './incidents/hooks'
import { LeaveGuard } from './settings/LeaveGuard'
import { Rules } from './settings/Rules'
import { Values } from './settings/Values'
import { changeOf, useDraft } from './settings/draft'

const TABS = ['values', 'rules', 'lists'] as const

export function SettingsPage() {
  const { can } = useAuth()
  const filters = useFilters()
  const [{ draft, seen }, setDraft] = useDraft()
  const mayManage = can('settings.manage')
  // Asked for by those who may change them only: to everybody else the server says no.
  const settings = useSettings(mayManage)
  const dirty = settings.data?.items.some((item) => changeOf(item, draft)) ?? false
  const asked = filters.pick('tab', TABS)
  const tab = mayManage ? asked || 'values' : asked === 'lists' ? 'lists' : 'rules'
  return (
    <>
      <PageHeader
        title="Settings"
        description="When something counts as a finding, which rules run, and what they leave alone."
      />
      {!mayManage && (
        <p className="mb-3 text-sm text-muted">
          Only an administrator can see and change thresholds and names.
        </p>
      )}
      {dirty && <LeaveGuard onLeave={() => setDraft({})} />}
      <Tabs
        label="Settings"
        value={tab}
        // The other parts of the address belong to the tab being left.
        onValueChange={(next) => filters.set({ tab: next, q: null, off: null })}
        tabs={[
          ...(mayManage
            ? [
                {
                  value: 'values',
                  label: 'Thresholds and names',
                  content: <Values draft={draft} seen={seen} onDraft={setDraft} />,
                },
              ]
            : []),
          { value: 'rules', label: 'Rules', content: <Rules /> },
          { value: 'lists', label: 'Allow lists', content: <Lists /> },
        ]}
      />
    </>
  )
}
