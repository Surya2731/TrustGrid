# ADR 0014: Web app and session handling (UI-01, UI-03, UI-10, UI-15, UI-16)

Status: accepted, 2026-11-23

## Context

The first screens needed a way to hold a sign-in in the browser. The API already issues a short-lived access token and a rotating refresh token (FND-04). Where those live decides how much damage a cross-site scripting bug could do, so it was decided before the first page was written (security item X-SEC-07).

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | The access token lives in a JavaScript variable only. It is never written to localStorage, sessionStorage or a readable cookie | A script injected into the page cannot read what is not in storage. A reload loses it, and the cookie below gets a new one |
| 2 | The refresh token is an httpOnly, SameSite=Strict cookie named `tg_refresh`, path `/api/v1/auth`, Secure in production | A script cannot read it, another site cannot send it, and it is sent only to the auth routes |
| 3 | `POST /auth/refresh` accepts the cookie or the old body field; a failed refresh clears the cookie | The body still works for scripts and tests; the browser never has to handle the token |
| 4 | Refresh-token reuse revokes the session (FND-04), so the UI refreshes through one shared request. Two tabs or React StrictMode firing twice share one call | Without this a harmless double call would sign the user out |
| 5 | On a 401 the client refreshes once and retries; if that fails it ends the session and shows "Your session has ended" on the login page | The user is never left on a page that quietly shows nothing |
| 6 | In development the Vite server proxies `/api` to the backend, so the browser sees one origin and the API needs no CORS setting | Fewer settings that can be wrong; the cookie is first-party |
| 7 | `GET /users/me` returns the permission list, the organization name, whether MFA is on, and any restriction (`password_change`, `mfa_enrolment`) | The menu and every page follow what the server says the user may do. The browser never infers rights from a role name |
| 8 | The menu hides what a role cannot use, and a direct URL shows a not-allowed page. The server still enforces every permission | Hiding is for the user's comfort, not for security |
| 9 | A restricted account sees only the forced screen (choose a password, or enrol MFA) until it is done | Matches the API, which answers 403 `password_change_required` or `mfa_enrolment_required` for everything else |
| 10 | The create-user form sends `must_change_password: true`, because an administrator saw the temporary password | A password someone else has seen must not stay |
| 11 | Types for the API are generated from its OpenAPI file (`frontend/openapi.json`) | A renamed field breaks the build instead of the screen |
| 12 | Stack: React 19, TypeScript strict, Vite, Tailwind with colour tokens (light and dark), TanStack Query, React Router, Radix for dialogs, menus and tabs, Recharts, Vitest with Testing Library and MSW, vitest-axe, Playwright | Common, well supported, and testable without a server |
| 13 | Text from the data (names, reasons) is always rendered as text. No raw HTML is injected anywhere | A hostile account name cannot run script |

## Consequences

- A hard reload does one extra request to get a new access token. It is invisible to the user.
- A cookie means the auth routes need protection against cross-site requests. SameSite=Strict covers it today; if a cross-site embedding is ever needed, add a token check first.
- Organization choice and theme are kept in browser storage (preferences only, in one module). A lint rule forbids storage use anywhere else.

## Known limits

- Sorting in the identity explorer covers the loaded page only, until the risk score (IDN-11) allows a server-side order.
- The accessibility scan covers the Overview and Risk findings pages; the others are not scanned yet (UI-13 is in progress).
- Single sign-on (FND-16) is not built; the login page is password and optional code only.
