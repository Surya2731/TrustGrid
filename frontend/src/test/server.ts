import { http, HttpResponse } from 'msw'
import { setupServer } from 'msw/node'

export const API = '/api/v1'
export const error = (status: number, code: string, message: string) =>
  HttpResponse.json({ code, message, details: null, request_id: 'req-test' }, { status })

// Nobody is signed in unless a test says so. The emergency stop defaults to off unless mocked.
export const server = setupServer(
  http.post(`${API}/auth/refresh`, () =>
    error(401, 'unauthorized', 'Invalid or expired refresh token'),
  ),
  http.get(`${API}/response/stop`, () =>
    HttpResponse.json({ stopped: false, since: null, by: null, reason: null }),
  ),
)
