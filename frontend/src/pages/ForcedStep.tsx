import { useAuth } from '@/auth/AuthProvider'
import { Card } from '@/components/ui/Card'
import { Button } from '@/components/ui/Button'
import { ChangePasswordForm } from './account/ChangePasswordForm'
import { MfaSetup } from './account/MfaSetup'

/** Shown instead of the app to a user who must choose a new password or turn on MFA first. */
export function ForcedStep({ restriction }: { restriction: 'password_change' | 'mfa_enrolment' }) {
  const { reloadUser, signOut } = useAuth()
  return (
    <main className="mx-auto max-w-xl px-4 py-12">
      <h1 className="mb-1 text-xl font-semibold">
        {restriction === 'password_change'
          ? 'Choose a new password'
          : 'Set up an authenticator app'}
      </h1>
      <p className="mb-4 text-sm text-muted">
        {restriction === 'password_change'
          ? 'Your password was set by an administrator or has expired. Choose your own to continue.'
          : 'Your role requires a second step at sign-in. Set it up to continue.'}
      </p>
      <Card>
        {restriction === 'password_change' ? (
          <ChangePasswordForm onDone={() => void reloadUser()} />
        ) : (
          <MfaSetup onEnabled={() => void reloadUser()} />
        )}
      </Card>
      <Button variant="ghost" className="mt-3" onClick={() => void signOut()}>
        Sign out
      </Button>
    </main>
  )
}
