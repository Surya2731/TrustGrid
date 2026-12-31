import { useQueryClient } from '@tanstack/react-query'
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { api, refreshSession, session } from '@/api/client'
import type { CurrentUser, LoginResponse } from '@/api/types'
import { prefs } from '@/lib/prefs'
import type { PermissionName, Portal } from './permissions'

type State =
  | { status: 'loading' }
  | { status: 'anonymous'; notice?: string }
  | { status: 'authenticated'; user: CurrentUser }

export type SignInResult = 'signed-in' | 'second-step'
/** The three things a provider may put in the address of /sso/callback that the server reads. */
export type SsoAnswer = Partial<Record<'code' | 'state' | 'error', string>>

interface AuthApi {
  state: State
  user: CurrentUser | null
  /** Password step. Resolves 'second-step' when the account has MFA. Throws ApiError. With a
   *  portal, the server refuses an account that belongs to another one. */
  signIn: (email: string, password: string, portal?: Portal) => Promise<SignInResult>
  /** What the identity provider sent back, exchanged for a session. The rest is as for a password. */
  completeSso: (answer: SsoAnswer) => Promise<SignInResult>
  /** Second step: an authenticator code or a recovery code. */
  verifyMfa: (code: string) => Promise<void>
  cancelSecondStep: () => void
  secondStepPending: boolean
  signOut: () => Promise<void>
  reloadUser: () => Promise<void>
  can: (permission: PermissionName) => boolean
}

const AuthContext = createContext<AuthApi | null>(null)

const fetchMe = () => api<CurrentUser>('/users/me')

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient()
  const [state, setState] = useState<State>({ status: 'loading' })
  const challenge = useRef<string | null>(null)
  const [secondStepPending, setSecondStepPending] = useState(false)

  const finish = useCallback(async () => {
    const user = await fetchMe()
    setState({ status: 'authenticated', user })
  }, [])

  const expire = useCallback(
    (notice?: string) => {
      session.setToken(null)
      queryClient.clear()
      setState({ status: 'anonymous', notice })
    },
    [queryClient],
  )

  // On load there is no token in memory: ask for one with the refresh cookie, if there is one.
  useEffect(() => {
    let live = true
    void (async () => {
      if (await refreshSession()) {
        try {
          const user = await fetchMe()
          if (live) setState({ status: 'authenticated', user })
          return
        } catch {
          /* fall through to signed out */
        }
      }
      if (live) setState({ status: 'anonymous' })
    })()
    return () => {
      live = false
    }
  }, [])

  useEffect(() => {
    session.onExpired(() => expire('Your session has ended. Sign in again.'))
    return () => session.onExpired(null)
  }, [expire])

  /** A first step that worked: a session, or the question for the second step. */
  const accept = useCallback(
    async (body: LoginResponse): Promise<SignInResult> => {
      if (body.mfa_required && body.challenge_token) {
        challenge.current = body.challenge_token
        setSecondStepPending(true)
        return 'second-step'
      }
      session.setToken(body.access_token ?? null)
      await finish()
      return 'signed-in'
    },
    [finish],
  )

  const signIn = useCallback<AuthApi['signIn']>(
    async (email, password, portal) => {
      const body = await api<LoginResponse>('/auth/login', {
        method: 'POST',
        json: portal ? { email, password, portal } : { email, password },
        auth: false,
      })
      return accept(body)
    },
    [accept],
  )

  const completeSso = useCallback<AuthApi['completeSso']>(
    async (answer) => {
      const body = await api<LoginResponse>('/auth/sso/callback', { query: answer, auth: false })
      // Someone may still have been signed in here, perhaps as somebody else.
      expire()
      return accept(body)
    },
    [accept, expire],
  )

  const verifyMfa = useCallback<AuthApi['verifyMfa']>(
    async (code) => {
      const body = await api<{ access_token: string }>('/auth/mfa/verify', {
        method: 'POST',
        json: { challenge_token: challenge.current, code },
        auth: false,
      })
      challenge.current = null
      setSecondStepPending(false)
      session.setToken(body.access_token)
      await finish()
    },
    [finish],
  )

  const cancelSecondStep = useCallback(() => {
    challenge.current = null
    setSecondStepPending(false)
  }, [])

  const signOut = useCallback(async () => {
    prefs.takeReturnTo() // the next person here must not be sent to this one's page
    try {
      await api<void>('/auth/logout', { method: 'POST' })
    } catch {
      /* the session may already be gone; leave either way */
    }
    expire()
  }, [expire])

  const user = state.status === 'authenticated' ? state.user : null
  const value = useMemo<AuthApi>(
    () => ({
      state,
      user,
      signIn,
      completeSso,
      verifyMfa,
      cancelSecondStep,
      secondStepPending,
      signOut,
      reloadUser: finish,
      can: (permission) => user?.permissions.includes(permission) ?? false,
    }),
    [
      state,
      user,
      signIn,
      completeSso,
      verifyMfa,
      cancelSecondStep,
      secondStepPending,
      signOut,
      finish,
    ],
  )
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth(): AuthApi {
  const value = useContext(AuthContext)
  if (!value) throw new Error('useAuth must be used inside AuthProvider')
  return value
}
