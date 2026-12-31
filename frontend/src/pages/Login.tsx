import { useState } from 'react'
import type { FormEvent } from 'react'
import { Link, Navigate, useLocation, useParams } from 'react-router-dom'
import { ApiError, messageOf } from '@/api/client'
import { useAuth } from '@/auth/AuthProvider'
import { isPortal, PORTALS } from '@/auth/permissions'
import type { Portal } from '@/auth/permissions'
import { SSO_LOGIN, useSsoInfo } from '@/auth/useSsoInfo'
import { Button } from '@/components/ui/Button'
import { TextField } from '@/components/ui/Field'
import { cn } from '@/lib/cn'
import { prefs } from '@/lib/prefs'

const DOORS: { portal: Portal | undefined; label: string; to: string }[] = [
  { portal: undefined, label: 'Any account', to: '/login' },
  ...(Object.keys(PORTALS) as Portal[]).map((portal) => ({
    portal,
    label: PORTALS[portal].label,
    to: `/login/${portal}`,
  })),
]

/** The portal the server says this account belongs to, when it refused this one. */
const portalNamedBy = (error: unknown): Portal | null => {
  if (!(error instanceof ApiError) || error.code !== 'wrong_portal') return null
  const named = (error.details as { portal?: unknown } | null | undefined)?.portal
  return isPortal(named) ? named : null
}

/** Offered to the platform team only: single sign-on gives staff roles and no others. */
function SingleSignOn({ portal, from }: { portal: Portal | undefined; from: string | undefined }) {
  const sso = useSsoInfo()
  if (!sso?.enabled) return null
  const here = portal === 'admin'
  return (
    <div className="mb-4 space-y-3 text-sm">
      {here && (
        <a
          href={SSO_LOGIN}
          onClick={() => prefs.keepReturnTo(from)}
          className="wrap-anywhere flex min-h-9 w-full items-center justify-center rounded-md bg-accent px-3.5 py-1.5 text-center font-medium text-accent-contrast hover:opacity-90"
        >
          {sso.label}
        </a>
      )}
      {sso.enforced ? (
        <p role="note" className="rounded-md bg-info-soft px-3 py-2 text-info">
          Passwords are switched off here. They work only for emergency accounts.
          {!here && (
            <>
              {' '}
              The platform team signs in on the{' '}
              <Link to="/login/admin" replace state={{ from }} className="font-medium underline">
                admin page
              </Link>
              .
            </>
          )}
        </p>
      ) : (
        here && <p className="text-center text-muted">or with a password</p>
      )}
    </div>
  )
}

export function LoginPage() {
  const params = useParams()
  const portal = isPortal(params.portal) ? params.portal : undefined
  const { state, can, signIn, verifyMfa, secondStepPending, cancelSecondStep } = useAuth()
  const location = useLocation()
  const wanted = (location.state as { from?: string } | null)?.from
  const from = wanted && wanted !== '/' ? wanted : portal === 'admin' ? '/platform' : '/'
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [rightPortal, setRightPortal] = useState<Portal | null>(null)
  const [busy, setBusy] = useState(false)
  const [recovery, setRecovery] = useState(false)

  if (params.portal !== undefined && !portal) return <Navigate to="/login" replace />
  // The console is for administrators; the rest of the platform team starts at the overview.
  const start = from === '/platform' && !can('organizations.manage') ? '/' : from
  if (state.status === 'authenticated') return <Navigate to={start} replace />

  const run = async (action: () => Promise<void>) => {
    setBusy(true)
    setError(null)
    setRightPortal(null)
    try {
      await action()
    } catch (e) {
      setRightPortal(portalNamedBy(e))
      // The same words for every failure: the API never says which of email or password was wrong.
      setError(e instanceof ApiError && e.status === 429 ? e.message : messageOf(e))
    } finally {
      setBusy(false)
    }
  }

  const onPassword = (event: FormEvent) => {
    event.preventDefault()
    void run(async () => {
      try {
        await signIn(email.trim(), password, portal) // signed in: the redirect above takes over
      } finally {
        setPassword('') // never keep a password in the page longer than the attempt
      }
    })
  }
  const onCode = (event: FormEvent) => {
    event.preventDefault()
    void run(async () => {
      await verifyMfa(code.trim())
    })
  }

  return (
    <main className="grid min-h-screen place-items-center bg-bg px-4">
      <div className="w-full max-w-md rounded-lg border border-border bg-surface p-6 shadow-sm">
        <div className="mb-5 flex items-center gap-2">
          <img src="/favicon.svg" alt="" width={28} height={28} />
          <span className="text-lg font-semibold tracking-wide">TRUSTGRID</span>
        </div>
        <h1 className="mb-1 text-xl font-semibold">
          {secondStepPending ? 'Enter your code' : portal ? PORTALS[portal].title : 'Sign in'}
        </h1>
        <p className="mb-4 text-sm text-muted">
          {secondStepPending
            ? recovery
              ? 'Enter one of your recovery codes. Each works once.'
              : 'Enter the 6-digit code from your authenticator app.'
            : portal
              ? PORTALS[portal].about
              : 'Identity, trust and security telemetry on your own machine.'}
        </p>
        {!secondStepPending && (
          <nav
            aria-label="Who is signing in"
            className="mb-4 grid grid-cols-2 gap-1 rounded-md bg-surface-2 p-1 sm:grid-cols-4"
          >
            {DOORS.map((door) => (
              <Link
                key={door.to}
                to={door.to}
                replace
                state={location.state}
                aria-current={door.portal === portal ? 'page' : undefined}
                onClick={() => {
                  setError(null)
                  setRightPortal(null)
                }}
                className={cn(
                  'rounded px-2 py-1.5 text-center text-xs font-medium',
                  door.portal === portal ? 'bg-surface shadow-sm' : 'text-muted hover:text-text',
                )}
              >
                {door.label}
              </Link>
            ))}
          </nav>
        )}
        {state.status === 'anonymous' && state.notice && !error && (
          <p role="status" className="mb-3 rounded-md bg-info-soft px-3 py-2 text-sm text-info">
            {state.notice}
          </p>
        )}
        {error && (
          <p role="alert" className="mb-3 rounded-md bg-danger-soft px-3 py-2 text-sm text-danger">
            {error}
            {rightPortal && (
              <Link
                to={`/login/${rightPortal}`}
                replace
                state={location.state}
                className="mt-1 block font-medium underline"
                onClick={() => {
                  setError(null)
                  setRightPortal(null)
                }}
              >
                Go to the {PORTALS[rightPortal].label.toLowerCase()} sign-in
              </Link>
            )}
          </p>
        )}
        {!secondStepPending && <SingleSignOn portal={portal} from={wanted} />}
        {!secondStepPending ? (
          <form onSubmit={onPassword} className="space-y-3" noValidate>
            <TextField
              label="Email"
              type="email"
              autoComplete="username"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
            <TextField
              label="Password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
            <Button
              type="submit"
              variant="primary"
              className="w-full"
              disabled={busy || !email || !password}
            >
              {busy ? 'Signing in…' : 'Sign in'}
            </Button>
          </form>
        ) : (
          <form onSubmit={onCode} className="space-y-3" noValidate>
            <TextField
              label={recovery ? 'Recovery code' : 'Authentication code'}
              inputMode={recovery ? 'text' : 'numeric'}
              autoComplete="one-time-code"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              required
            />
            <Button type="submit" variant="primary" className="w-full" disabled={busy || !code}>
              {busy ? 'Checking…' : 'Verify'}
            </Button>
            <div className="flex justify-between text-sm">
              <button
                type="button"
                className="text-accent underline"
                onClick={() => {
                  setRecovery(!recovery)
                  setCode('')
                  setError(null)
                }}
              >
                {recovery ? 'Use an authenticator code' : 'Use a recovery code'}
              </button>
              <button type="button" className="text-muted underline" onClick={cancelSecondStep}>
                Start again
              </button>
            </div>
          </form>
        )}
      </div>
    </main>
  )
}
