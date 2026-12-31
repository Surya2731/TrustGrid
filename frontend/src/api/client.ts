// The API client. The access token lives in this module's memory only: it is never written to
// localStorage or sessionStorage. The refresh token is an httpOnly cookie the browser sends on its
// own, so a script (and so an XSS bug) cannot read it. A 401 is answered by one refresh, shared by
// every request that fails at the same moment, then one retry.

export const API_BASE = '/api/v1'

export type QueryValue = string | number | boolean | null | undefined
export type Query = Record<string, QueryValue>

export interface ErrorBody {
  code: string
  message: string
  details?: unknown
  request_id?: string
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details?: unknown,
    readonly requestId?: string,
  ) {
    super(message)
    this.name = 'ApiError'
  }
}

let accessToken: string | null = null
let organization: string | null = null
let expiredHandler: (() => void) | null = null
let inflight: Promise<boolean> | null = null

export const session = {
  setToken: (token: string | null): void => {
    accessToken = token
  },
  hasToken: (): boolean => accessToken !== null,
  setOrganization: (id: string | null): void => {
    organization = id
  },
  onExpired: (handler: (() => void) | null): void => {
    expiredHandler = handler
  },
}

const parseError = async (response: Response): Promise<ApiError> => {
  let body: Partial<ErrorBody> = {}
  try {
    body = (await response.json()) as Partial<ErrorBody>
  } catch {
    /* not JSON: fall back to the status */
  }
  return new ApiError(
    response.status,
    body.code ?? 'http_error',
    body.message ?? `Request failed (${response.status})`,
    body.details,
    body.request_id,
  )
}

/** Exchange the refresh cookie for a new access token. One call at a time: the server treats a
 *  refresh token used twice as theft and ends the session. */
export const refreshSession = (): Promise<boolean> => {
  inflight ??= (async () => {
    try {
      const response = await fetch(`${API_BASE}/auth/refresh`, {
        method: 'POST',
        credentials: 'same-origin',
      })
      if (!response.ok) {
        accessToken = null
        return false
      }
      const body = (await response.json()) as { access_token: string }
      accessToken = body.access_token
      return true
    } catch {
      accessToken = null
      return false
    } finally {
      inflight = null
    }
  })()
  return inflight
}

export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
  query?: Query
  json?: unknown
  body?: Blob | string
  contentType?: string
  signal?: AbortSignal
  /** False for calls made before there is a session (login). */
  auth?: boolean
  /** Act in this organization, whatever the switcher says (staff looking at all of them). */
  organization?: string
}

const buildUrl = (path: string, query?: Query): string => {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(query ?? {})) {
    if (value !== undefined && value !== null && value !== '') params.set(key, String(value))
  }
  const text = params.toString()
  return `${API_BASE}${path}${text ? `?${text}` : ''}`
}

const send = (path: string, options: RequestOptions): Promise<Response> => {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (options.auth !== false && accessToken) headers.Authorization = `Bearer ${accessToken}`
  const inOrganization = options.organization ?? organization
  if (options.auth !== false && inOrganization) headers['X-Organization'] = inOrganization
  let body: BodyInit | undefined
  if (options.json !== undefined) {
    headers['Content-Type'] = 'application/json'
    body = JSON.stringify(options.json)
  } else if (options.body !== undefined) {
    if (options.contentType) headers['Content-Type'] = options.contentType
    body = options.body
  }
  return fetch(buildUrl(path, options.query), {
    method: options.method ?? 'GET',
    headers,
    body,
    signal: options.signal,
    credentials: 'same-origin',
  })
}

const sendSignedIn = async (path: string, options: RequestOptions): Promise<Response> => {
  let response = await send(path, options)
  if (response.status === 401 && options.auth !== false) {
    if (await refreshSession()) {
      response = await send(path, options)
    } else {
      expiredHandler?.()
    }
  }
  if (!response.ok) throw await parseError(response)
  return response
}

export async function api<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const response = await sendSignedIn(path, options)
  if (response.status === 204) return undefined as T
  return (await response.json()) as T
}

/** The same call for an answer that is text, such as a Markdown export. */
export const apiText = async (path: string, options: RequestOptions = {}): Promise<string> =>
  (await sendSignedIn(path, options)).text()

/** The same call for an answer that is a file: the raw response, whose headers carry its name. */
export const apiResponse = (path: string, options: RequestOptions = {}): Promise<Response> =>
  sendSignedIn(path, options)

/** Message safe to show: the API's own, which never carries detail about secrets. */
export const messageOf = (error: unknown): string =>
  error instanceof ApiError ? error.message : 'Something went wrong. Try again.'
