import { useState } from 'react'
import { useAuth } from '@/auth/AuthProvider'
import { ROLE_LABEL } from '@/auth/permissions'
import { Badge } from '@/components/ui/Badge'
import { Card, PageHeader } from '@/components/ui/Card'
import { ChangePasswordForm } from './account/ChangePasswordForm'
import { MfaSetup } from './account/MfaSetup'
import { Sessions } from './account/Sessions'

export function AccountPage() {
  const { user, reloadUser } = useAuth()
  const [notice, setNotice] = useState<string | null>(null)
  if (!user) return null
  return (
    <>
      <PageHeader
        title="Account and security"
        description="Your sign-in, second step and sessions."
      />
      {notice && (
        <p role="status" className="mb-4 rounded-md bg-ok-soft px-3 py-2 text-sm text-ok">
          {notice}
        </p>
      )}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Profile">
          <dl className="grid grid-cols-[8rem_1fr] gap-y-2 text-sm">
            <dt className="text-muted">Email</dt>
            <dd>{user.email}</dd>
            <dt className="text-muted">Role</dt>
            <dd>{ROLE_LABEL[user.role] ?? user.role}</dd>
            {user.organization_name && (
              <>
                <dt className="text-muted">Organization</dt>
                <dd>{user.organization_name}</dd>
              </>
            )}
          </dl>
        </Card>
        <Card title="Password">
          <ChangePasswordForm
            onDone={() => setNotice('Password changed. Your other sessions were signed out.')}
          />
        </Card>
        <Card
          title="Second step (MFA)"
          action={
            <Badge tone={user.mfa_enabled ? 'ok' : 'warn'}>{user.mfa_enabled ? 'On' : 'Off'}</Badge>
          }
        >
          {user.mfa_enabled ? (
            <p className="text-sm text-muted">
              An authenticator app is required at sign-in. To turn it off or replace it, ask an
              administrator to reset it.
            </p>
          ) : (
            <MfaSetup
              onEnabled={() => {
                setNotice('Authenticator app turned on.')
                void reloadUser()
              }}
            />
          )}
        </Card>
        <Card title="Sessions">
          <Sessions />
        </Card>
      </div>
    </>
  )
}
