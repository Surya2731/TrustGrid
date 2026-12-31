import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useRef, useState } from 'react'
import type { FormEvent } from 'react'
import { api, ApiError, messageOf } from '@/api/client'
import { useUsers } from '@/api/queries'
import type { Role, TemporaryPassword, UserDetail } from '@/api/types'
import { useAuth } from '@/auth/AuthProvider'
import { useOrganization } from '@/auth/OrganizationProvider'
import { ORGANIZATION_ROLES, ROLE_LABEL } from '@/auth/permissions'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { PageHeader } from '@/components/ui/Card'
import { Dialog } from '@/components/ui/Dialog'
import { SelectField, TextField } from '@/components/ui/Field'
import { Pagination } from '@/components/ui/Pagination'
import { EmptyState, ErrorState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { formatDateTime } from '@/lib/format'
import { temporaryPassword } from '@/lib/password'
import { OneTimePassword } from './users/OneTimePassword'
import { SsoLink } from './users/SsoLink'

const STAFF_ROLES: Role[] = ['admin', 'analyst', 'viewer', 'auditor']
const OUTSIDE_ROLES: Role[] = ['enterprise', 'customer']
const ROLES: Role[] = [...STAFF_ROLES, ...OUTSIDE_ROLES]
const isOutside = (role: string) => ORGANIZATION_ROLES.includes(role)
const PAGE_SIZE = 25

function CreateUserDialog({
  open,
  onClose,
  onCreated,
}: {
  open: boolean
  onClose: () => void
  onCreated: (email: string, password: string) => void
}) {
  const { organizations, isStaff } = useOrganization()
  const first: Role = isStaff ? 'analyst' : 'customer'
  const queryClient = useQueryClient()
  const [email, setEmail] = useState('')
  const [role, setRole] = useState<Role>(first)
  const [organization, setOrganization] = useState('')
  const create = useMutation({
    mutationFn: (password: string) =>
      api<UserDetail>('/users', {
        method: 'POST',
        json: {
          email: email.trim(),
          role,
          password,
          // an enterprise administrator's users always join their own organization
          organization_id: isStaff && isOutside(role) ? organization : null,
          must_change_password: true, // the password was generated here and an administrator has seen it
        },
      }),
    onSuccess: (_user, password) => {
      void queryClient.invalidateQueries({ queryKey: ['users'] })
      onCreated(email.trim(), password)
      setEmail('')
      setRole(first)
      setOrganization('')
    },
  })
  const submit = (event: FormEvent) => {
    event.preventDefault()
    create.mutate(temporaryPassword())
  }
  const ready = email.includes('@') && (!isStaff || !isOutside(role) || organization !== '')
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o) {
          create.reset()
          onClose()
        }
      }}
      title="New user"
      description="A temporary password is made for them and shown once."
    >
      <form onSubmit={submit} className="space-y-3" noValidate>
        <TextField
          label="Email"
          type="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
        />
        <SelectField label="Role" value={role} onChange={(e) => setRole(e.target.value as Role)}>
          {(isStaff ? ROLES : OUTSIDE_ROLES).map((r) => (
            <option key={r} value={r}>
              {ROLE_LABEL[r]}
            </option>
          ))}
        </SelectField>
        {isStaff && isOutside(role) && (
          <SelectField
            label="Organization"
            value={organization}
            onChange={(e) => setOrganization(e.target.value)}
          >
            <option value="">Choose an organization</option>
            {organizations.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}
              </option>
            ))}
          </SelectField>
        )}
        {create.isError && (
          <p role="alert" className="text-sm text-danger">
            {messageOf(create.error)}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={!ready || create.isPending}>
            Create user
          </Button>
        </div>
      </form>
    </Dialog>
  )
}

export function UsersPage() {
  const { can, user: me } = useAuth()
  const { isStaff, organizations, selectedName } = useOrganization()
  const manage = can('users.manage')
  const queryClient = useQueryClient()
  const [page, setPage] = useState(1)
  const [search, setSearch] = useState('')
  const [role, setRole] = useState('')
  const [creating, setCreating] = useState(false)
  const [shown, setShown] = useState<{ email: string; password: string } | null>(null)
  const [message, setMessage] = useState<string | null>(null)
  const [errorText, setErrorText] = useState<string | null>(null)
  const [link, setLink] = useState<{ user: UserDetail; refusal?: string } | null>(null)
  // True once the button that opened the dialog is gone, or no longer the one to go back to.
  const toReset = useRef(false)

  const list = useUsers({
    page,
    page_size: PAGE_SIZE,
    search: search.trim() || undefined,
    role: role || undefined,
  })
  const activeAdmins = useQuery({
    queryKey: ['users', 'active-admins'],
    queryFn: () =>
      api<{ total: number }>('/users', { query: { role: 'admin', active: true, page_size: 1 } }),
  })

  const refresh = () => void queryClient.invalidateQueries({ queryKey: ['users'] })
  const fail = (e: unknown) =>
    setErrorText(e instanceof ApiError && e.status === 409 ? e.message : messageOf(e))

  const update = useMutation({
    mutationFn: ({ id, body }: { id: string; body: Record<string, unknown> }) =>
      api<UserDetail>(`/users/${id}`, { method: 'PATCH', json: body }),
    onSuccess: () => {
      setErrorText(null)
      refresh()
    },
    onError: fail,
  })
  const resetPassword = useMutation({
    mutationFn: (u: UserDetail) =>
      api<TemporaryPassword>(`/users/${u.id}/reset-password`, { method: 'POST' }).then((r) => ({
        email: u.email,
        password: r.temporary_password,
      })),
    onSuccess: (r) => {
      setErrorText(null)
      setShown(r)
      refresh()
    },
    onError: (e, user) => {
      if (e instanceof ApiError && e.code === 'uses_single_sign_on') {
        setErrorText(null)
        setMessage(null)
        setLink({ user, refusal: e.message })
      } else fail(e)
    },
  })
  const resetMfa = useMutation({
    mutationFn: (u: UserDetail) =>
      api<void>(`/users/${u.id}/reset-mfa`, { method: 'POST' }).then(() => u.email),
    onSuccess: (email) => {
      setErrorText(null)
      setMessage(`MFA was reset for ${email}. They set it up again at next sign-in.`)
      refresh()
    },
    onError: fail,
  })

  // The last active administrator cannot be demoted or disabled; the controls say so.
  const onlyAdmin = (u: UserDetail) =>
    u.role === 'admin' && u.active && (activeAdmins.data?.total ?? 2) <= 1

  return (
    <>
      <PageHeader
        title="Users and roles"
        description={
          isStaff
            ? 'Who can sign in to TRUSTGRID and what they may do.'
            : `Who can sign in for ${selectedName} and what they may do.`
        }
        actions={
          manage && (
            <Button variant="primary" onClick={() => setCreating(true)}>
              New user
            </Button>
          )
        }
      />
      <div className="mb-4 grid gap-3 sm:grid-cols-3">
        <TextField
          label="Search"
          type="search"
          maxLength={100}
          placeholder="Email"
          value={search}
          onChange={(e) => {
            setSearch(e.target.value)
            setPage(1)
          }}
        />
        <SelectField
          label="Role"
          value={role}
          onChange={(e) => {
            setRole(e.target.value)
            setPage(1)
          }}
        >
          <option value="">All roles</option>
          {(isStaff ? ROLES : OUTSIDE_ROLES).map((r) => (
            <option key={r} value={r}>
              {ROLE_LABEL[r]}
            </option>
          ))}
        </SelectField>
      </div>
      {message && (
        <p role="status" className="mb-3 rounded-md bg-ok-soft px-3 py-2 text-sm text-ok">
          {message}
        </p>
      )}
      {errorText && (
        <p role="alert" className="mb-3 rounded-md bg-danger-soft px-3 py-2 text-sm text-danger">
          {errorText}
        </p>
      )}
      {list.isPending ? (
        <Skeleton rows={6} label="Loading users" />
      ) : list.isError ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : list.data.items.length === 0 ? (
        <EmptyState title="No users match" />
      ) : (
        <>
          <Table label="Users">
            <thead>
              <tr>
                <Th>User</Th>
                <Th>Role</Th>
                <Th>Status</Th>
                <Th>Last sign-in</Th>
                {manage && <Th>Actions</Th>}
              </tr>
            </thead>
            <tbody>
              {list.data.items.map((u) => {
                const protectedAdmin = onlyAdmin(u)
                const self = u.id === me?.id
                return (
                  <tr key={u.id}>
                    <Td>
                      <div className="font-medium">{u.email}</div>
                      <div className="text-xs text-muted">
                        {u.mfa_enabled ? 'MFA on' : 'MFA off'}
                        {isStaff &&
                          u.organization_id &&
                          ` · ${organizations.find((o) => o.id === u.organization_id)?.name ?? 'an organization'}`}
                      </div>
                    </Td>
                    <Td>
                      {manage ? (
                        <SelectField
                          label={`Role of ${u.email}`}
                          hideLabel
                          value={u.role}
                          disabled={protectedAdmin || self || update.isPending}
                          title={
                            protectedAdmin
                              ? 'The only active administrator cannot be demoted.'
                              : undefined
                          }
                          onChange={(e) =>
                            update.mutate({ id: u.id, body: { role: e.target.value } })
                          }
                        >
                          {/* moving between staff and an organization is not offered: make a new user */}
                          {(isOutside(u.role) ? OUTSIDE_ROLES : STAFF_ROLES).map((r) => (
                            <option key={r} value={r}>
                              {ROLE_LABEL[r]}
                            </option>
                          ))}
                        </SelectField>
                      ) : (
                        ROLE_LABEL[u.role]
                      )}
                      {protectedAdmin && (
                        <div className="mt-1 text-xs text-muted">Only active administrator</div>
                      )}
                    </Td>
                    <Td>
                      <Badge tone={u.active ? 'ok' : 'neutral'}>
                        {u.active ? 'active' : 'disabled'}
                      </Badge>
                      {u.locked && (
                        <span className="ml-1">
                          <Badge tone="warn">locked</Badge>
                        </span>
                      )}
                      {u.must_change_password && (
                        <span className="ml-1">
                          <Badge tone="info">must change password</Badge>
                        </span>
                      )}
                      {u.sso_linked && (
                        <span className="ml-1">
                          <Badge>Single sign-on</Badge>
                        </span>
                      )}
                    </Td>
                    <Td>{formatDateTime(u.last_login_at)}</Td>
                    {manage && (
                      <Td>
                        <div className="flex flex-wrap gap-2">
                          <Button
                            disabled={protectedAdmin || self}
                            title={
                              protectedAdmin
                                ? 'The only active administrator cannot be disabled.'
                                : undefined
                            }
                            onClick={() => update.mutate({ id: u.id, body: { active: !u.active } })}
                          >
                            {u.active ? 'Disable' : 'Enable'}
                          </Button>
                          <Button
                            id={`reset-${u.id}`}
                            disabled={self && !isStaff}
                            onClick={() => resetPassword.mutate(u)}
                          >
                            Reset password
                          </Button>
                          {u.mfa_enabled && (
                            <Button disabled={self && !isStaff} onClick={() => resetMfa.mutate(u)}>
                              Reset MFA
                            </Button>
                          )}
                          {u.sso_linked && (
                            <Button
                              disabled={self}
                              title={self ? 'Another administrator has to do this.' : undefined}
                              onClick={() => {
                                setErrorText(null)
                                setMessage(null)
                                setLink({ user: u })
                              }}
                            >
                              Remove the single sign-on link
                            </Button>
                          )}
                        </div>
                      </Td>
                    )}
                  </tr>
                )
              })}
            </tbody>
          </Table>
          <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onPage={setPage} />
        </>
      )}
      <CreateUserDialog
        open={creating}
        onClose={() => setCreating(false)}
        onCreated={(email, password) => {
          setCreating(false)
          setShown({ email, password })
        }}
      />
      {link && (
        <SsoLink
          user={link.user}
          refusal={link.refusal}
          onClose={() => setLink(null)}
          onRemoved={() => {
            toReset.current = true
            setMessage(
              `The single sign-on link of ${link.user.email} was removed. Reset their password next, so that they can sign in.`,
            )
            setLink(null)
          }}
          returnFocus={() => {
            const next = toReset.current || link.refusal !== undefined
            toReset.current = false
            return next ? document.getElementById(`reset-${link.user.id}`) : null
          }}
        />
      )}
      <OneTimePassword
        email={shown?.email ?? ''}
        password={shown?.password ?? null}
        onClose={() => setShown(null)}
      />
    </>
  )
}
