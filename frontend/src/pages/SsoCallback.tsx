import { useEffect, useRef, useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { messageOf } from '@/api/client'
import { useAuth } from '@/auth/AuthProvider'
import type { SsoAnswer } from '@/auth/AuthProvider'
import { Skeleton } from '@/components/ui/States'
import { prefs } from '@/lib/prefs'

const PART = ['code', 'state', 'error'] as const
/** What the provider put in the address, or null when somebody just opened this page. */
const answerIn = (search: string): SsoAnswer | null => {
  const params = new URLSearchParams(search)
  if (!params.has('code') && !params.has('error')) return null
  return Object.fromEntries(PART.flatMap((p) => (params.has(p) ? [[p, params.get(p)!]] : [])))
}

/** Where the identity provider sends people back to. */
export function SsoCallbackPage() {
  const { state, completeSso } = useAuth()
  const location = useLocation()
  const navigate = useNavigate()
  const [answer] = useState(() => answerIn(location.search))
  const [problem, setProblem] = useState(
    answer ? null : 'This page ends a sign-in, and none was under way. Start on the sign-in page.',
  )

  // The code must not stay in the address bar or the history, where others could read it later.
  useEffect(() => {
    if (location.search || location.hash) void navigate(location.pathname, { replace: true })
  }, [location, navigate])

  // The code works once, and React runs an effect twice in development. It also waits for the look
  // at an older session on page load, which would otherwise end with the new one thrown away.
  const sent = useRef(false)
  const ready = state.status !== 'loading'
  useEffect(() => {
    if (!answer || !ready || sent.current) return
    sent.current = true
    const from = prefs.takeReturnTo() // read once, also when the sign-in is refused below
    completeSso(answer).then(
      // The sign-in page does the rest: the second step if there is one, or the way in.
      () => navigate('/login/admin', { replace: true, state: { from } }),
      (error: unknown) => setProblem(messageOf(error)),
    )
  }, [answer, ready, completeSso, navigate])

  return (
    <main className="grid min-h-screen place-items-center bg-bg px-4">
      <div className="w-full max-w-md rounded-lg border border-border bg-surface p-6 shadow-sm">
        <h1 className="mb-3 text-xl font-semibold">
          {problem ? 'You are not signed in' : 'Signing you in'}
        </h1>
        {problem ? (
          <>
            <p
              role="alert"
              className="wrap-anywhere rounded-md bg-danger-soft px-3 py-2 text-sm text-danger"
            >
              {problem}
            </p>
            <Link
              to="/login/admin"
              replace
              className="mt-4 inline-block text-sm font-medium text-accent underline"
            >
              Back to the sign-in page
            </Link>
          </>
        ) : (
          <Skeleton rows={2} label="Checking with the server" />
        )}
      </div>
    </main>
  )
}
