import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import type { FormEvent } from 'react'
import { api, messageOf } from '@/api/client'
import type { Organization } from '@/api/types'
import { useAuth } from '@/auth/AuthProvider'
import { useOrganization } from '@/auth/OrganizationProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Card, PageHeader } from '@/components/ui/Card'
import { TextField } from '@/components/ui/Field'
import { Table, Td, Th } from '@/components/ui/Table'
import { formatDate } from '@/lib/format'

export function OrganizationsPage() {
  const { can } = useAuth()
  const { organizations, select, selectedId } = useOrganization()
  const queryClient = useQueryClient()
  const [name, setName] = useState('')
  const refresh = () => void queryClient.invalidateQueries({ queryKey: ['organizations'] })
  const create = useMutation({
    mutationFn: () =>
      api<Organization>('/organizations', { method: 'POST', json: { name: name.trim() } }),
    onSuccess: () => {
      setName('')
      refresh()
    },
  })
  const update = useMutation({
    mutationFn: ({ id, body }: { id: string; body: Record<string, unknown> }) =>
      api<Organization>(`/organizations/${id}`, { method: 'PATCH', json: body }),
    onSuccess: refresh,
  })
  const manage = can('organizations.manage')
  const submit = (event: FormEvent) => {
    event.preventDefault()
    if (name.trim()) create.mutate()
  }
  return (
    <>
      <PageHeader
        title="Organizations"
        description="Each organization owns its identities and data. A customer user sees only their own."
      />
      {manage && (
        <Card title="Add an organization" className="mb-4 max-w-xl">
          <form onSubmit={submit} className="flex items-end gap-2">
            <TextField
              className="flex-1"
              label="Name"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
            <Button type="submit" variant="primary" disabled={!name.trim() || create.isPending}>
              Add
            </Button>
          </form>
          {create.isError && (
            <p role="alert" className="mt-2 text-sm text-danger">
              {messageOf(create.error)}
            </p>
          )}
        </Card>
      )}
      <Table label="Organizations">
        <thead>
          <tr>
            <Th>Name</Th>
            <Th>Identities</Th>
            <Th>Status</Th>
            <Th>Created</Th>
            <Th>
              <span className="sr-only">Actions</span>
            </Th>
          </tr>
        </thead>
        <tbody>
          {organizations.map((o) => (
            <tr key={o.id}>
              <Td className="font-medium">{o.name}</Td>
              <Td>{o.identities.toLocaleString()}</Td>
              <Td>
                <Badge tone={o.active ? 'ok' : 'neutral'}>{o.active ? 'active' : 'disabled'}</Badge>
              </Td>
              <Td>{formatDate(o.created_at)}</Td>
              <Td>
                <div className="flex gap-2">
                  <Button disabled={selectedId === o.id} onClick={() => select(o.id)}>
                    {selectedId === o.id ? 'Viewing' : 'View'}
                  </Button>
                  {manage && (
                    <Button
                      onClick={() => update.mutate({ id: o.id, body: { active: !o.active } })}
                    >
                      {o.active ? 'Disable' : 'Enable'}
                    </Button>
                  )}
                </div>
              </Td>
            </tr>
          ))}
        </tbody>
      </Table>
      {update.isError && (
        <p role="alert" className="mt-2 text-sm text-danger">
          {messageOf(update.error)}
        </p>
      )}
    </>
  )
}
