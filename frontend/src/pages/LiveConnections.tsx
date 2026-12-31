import { useRef, useState } from 'react'
import { useLiveConnections } from '@/api/live'
import { useAuth } from '@/auth/AuthProvider'
import { useOrganization } from '@/auth/OrganizationProvider'
import { Button } from '@/components/ui/Button'
import { PageHeader } from '@/components/ui/Card'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { useTarget } from './detection/hooks'
import { Problem, ZoneNote } from './incidents/parts'
import { AddConnection } from './live/AddConnection'
import { ConnectionCard } from './live/ConnectionCard'
import { KINDS } from './live/text'

export function LiveConnectionsPage() {
  const { can } = useAuth()
  const { needsOrganization, name } = useTarget()
  const { organizations } = useOrganization()
  const result = useLiveConnections()
  const [adding, setAdding] = useState(false)
  const [message, setMessage] = useState('')
  const box = useRef<HTMLDivElement>(null)
  // Set when the button that was used is gone, so that focus goes to the list instead.
  const gone = useRef(false)
  const done = (text: string, toList = false) => {
    setMessage(text)
    gone.current = toList
    if (toList) box.current?.focus()
  }
  const manage = can('live.manage')
  const list = result.data
  // An organization has at most one of each.
  const free = KINDS.filter((kind) => !list?.items.some((c) => c.kind === kind))
  const mayAdd = manage && list?.allowed === true && !needsOrganization && free.length > 0

  return (
    <>
      <PageHeader
        title="Live connections"
        description="The real systems that approved runs may change. Without one, every run stays on simulated systems."
        actions={
          mayAdd && (
            <Button
              variant="primary"
              onClick={() => {
                setMessage('')
                setAdding(true)
              }}
            >
              Connect a system
            </Button>
          )
        }
      />
      <div ref={box} tabIndex={-1} className="focus:outline-none">
        {list && !list.allowed && (
          <div role="note" className="mb-4 rounded-lg bg-info-soft px-4 py-3 text-sm text-info">
            <p className="font-medium">Live actions are off, so no real system can be reached.</p>
            {list.how_to_enable && <p className="wrap-anywhere mt-1">{list.how_to_enable}</p>}
          </div>
        )}
        {manage && list?.allowed && needsOrganization && (
          <p className="mb-4 rounded-md bg-warn-soft px-3 py-2 text-sm text-warn">
            Choose an organization at the top to connect a system for it.
          </p>
        )}
        <p role="status" className={message ? NOTE : undefined}>
          {message}
        </p>
        {result.isPending ? (
          <Skeleton rows={4} label="Loading connections" />
        ) : !list ? (
          <Problem error={result.error} onRetry={() => void result.refetch()} />
        ) : list.items.length === 0 ? (
          <EmptyState title="No real system is connected">
            Playbooks act on the simulated systems only.
          </EmptyState>
        ) : (
          <>
            <ZoneNote className="mb-2" />
            <div className="grid gap-4 lg:grid-cols-2">
              {list.items.map((c) => (
                <ConnectionCard
                  key={c.id}
                  connection={c}
                  allowed={list.allowed}
                  organization={
                    organizations.find((o) => o.id === c.organization_id)?.name ??
                    (name || 'this organization')
                  }
                  onDone={done}
                />
              ))}
            </div>
          </>
        )}
      </div>
      {mayAdd && (
        <AddConnection
          open={adding}
          kinds={free}
          organization={name}
          returnFocus={() => (gone.current ? box.current : null)}
          onClose={() => setAdding(false)}
          onAdded={(made) => {
            done(`${made.name} is connected, and switched off. Check it before you switch it on.`)
            gone.current = true
            setAdding(false)
          }}
        />
      )}
    </>
  )
}

const NOTE = 'wrap-anywhere mb-4 rounded-md bg-info-soft px-3 py-2 text-sm text-info'
