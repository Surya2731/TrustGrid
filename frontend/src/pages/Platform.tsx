import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import type { FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, messageOf } from '@/api/client'
import { usePlatformOverview } from '@/api/queries'
import type { Onboarded } from '@/api/types'
import { useOrganization } from '@/auth/OrganizationProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { PageHeader } from '@/components/ui/Card'
import { Dialog } from '@/components/ui/Dialog'
import { TextField } from '@/components/ui/Field'
import { ErrorState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { pluralize, timeAgo } from '@/lib/format'
import { OneTimePassword } from './users/OneTimePassword'

function OnboardDialog({
  open,
  onClose,
  onDone,
}: {
  open: boolean
  onClose: () => void
  onDone: (made: Onboarded) => void
}) {
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const onboard = useMutation({
    mutationFn: () =>
      api<Onboarded>('/organizations/onboard', {
        method: 'POST',
        json: { name: name.trim(), admin_email: email.trim() },
      }),
    onSuccess: (made) => {
      setName('')
      setEmail('')
      onDone(made)
    },
  })
  const submit = (event: FormEvent) => {
    event.preventDefault()
    onboard.mutate()
  }
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o) {
          onboard.reset()
          onClose()
        }
      }}
      title="Add an enterprise"
      description="Creates the organization and its first administrator, who then runs it."
    >
      <form onSubmit={submit} className="space-y-3" noValidate>
        <TextField
          label="Organization name"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <TextField
          label="Administrator's email"
          type="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
        />
        {onboard.isError && (
          <p role="alert" className="text-sm text-danger">
            {messageOf(onboard.error)}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button
            type="submit"
            variant="primary"
            disabled={!name.trim() || !email.includes('@') || onboard.isPending}
          >
            Add enterprise
          </Button>
        </div>
      </form>
    </Dialog>
  )
}

function Tile({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-lg border border-border bg-surface px-4 py-3">
      <dt className="text-sm text-muted">{label}</dt>
      <dd className="text-2xl font-semibold">{value.toLocaleString()}</dd>
    </div>
  )
}

export function PlatformPage() {
  const overview = usePlatformOverview()
  const { select } = useOrganization()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [adding, setAdding] = useState(false)
  const [shown, setShown] = useState<{ email: string; password: string } | null>(null)

  const open = (id: string, to: string) => {
    select(id)
    navigate(to)
  }
  const items = overview.data?.items ?? []
  const sum = (pick: (row: (typeof items)[number]) => number) =>
    items.reduce((total, row) => total + pick(row), 0)

  return (
    <>
      <PageHeader
        title="Platform console"
        description="Every organization on this platform: who runs it, what it holds and whether its logs arrive."
        actions={
          <Button variant="primary" onClick={() => setAdding(true)}>
            Add enterprise
          </Button>
        }
      />
      {overview.isPending ? (
        <Skeleton rows={6} label="Loading the platform" />
      ) : overview.isError ? (
        <ErrorState error={overview.error} onRetry={() => void overview.refetch()} />
      ) : (
        <>
          <dl className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-5">
            <Tile label="Organizations" value={items.length} />
            <Tile label="Platform accounts" value={overview.data.staff_users} />
            <Tile
              label="Enterprise and customer accounts"
              value={sum((r) => r.enterprise_users + r.customer_users)}
            />
            <Tile label="Collectors on" value={sum((r) => r.collectors)} />
            <Tile label="Collectors failing" value={sum((r) => r.collectors_failing)} />
          </dl>
          <Table label="Organizations">
            <thead>
              <tr>
                <Th>Organization</Th>
                <Th>Accounts</Th>
                <Th>Identities</Th>
                <Th>Events</Th>
                <Th>Collectors</Th>
                <Th>
                  <span className="sr-only">Actions</span>
                </Th>
              </tr>
            </thead>
            <tbody>
              {items.map((o) => (
                <tr key={o.id}>
                  <Td>
                    <div className="font-medium">{o.name}</div>
                    {!o.active && <Badge>disabled</Badge>}
                  </Td>
                  <Td>
                    <div>{pluralize(o.enterprise_users, 'administrator')}</div>
                    <div className="text-xs text-muted">
                      {pluralize(o.customer_users, 'customer')}
                    </div>
                  </Td>
                  <Td>{o.identities.toLocaleString()}</Td>
                  <Td>
                    <div>{o.events.toLocaleString()}</div>
                    <div className="text-xs text-muted">newest {timeAgo(o.last_event_at)}</div>
                  </Td>
                  <Td>
                    <div>{o.collectors} on</div>
                    {o.collectors_failing > 0 && (
                      <Badge tone="danger">{o.collectors_failing} failing</Badge>
                    )}
                  </Td>
                  <Td>
                    <div className="flex flex-wrap gap-2">
                      <Button aria-label={`Open ${o.name}`} onClick={() => open(o.id, '/')}>
                        Open
                      </Button>
                      <Button
                        aria-label={`Collectors of ${o.name}`}
                        onClick={() => open(o.id, '/collectors')}
                      >
                        Collectors
                      </Button>
                    </div>
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        </>
      )}
      <OnboardDialog
        open={adding}
        onClose={() => setAdding(false)}
        onDone={(made) => {
          setAdding(false)
          setShown({ email: made.admin.email, password: made.temporary_password })
          void queryClient.invalidateQueries({ queryKey: ['platform-overview'] })
          void queryClient.invalidateQueries({ queryKey: ['organizations'] })
        }}
      />
      <OneTimePassword
        email={shown?.email ?? ''}
        password={shown?.password ?? null}
        onClose={() => setShown(null)}
      />
    </>
  )
}
