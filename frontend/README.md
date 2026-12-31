# TRUSTGRID web app

React + TypeScript + Vite. Decisions are in `docs/adr/0014-web-app-and-session-handling.md`.

## Run it

From the project root:

```bash
make run DEMO=1   # loads the demo the first time, starts the API and the app, Ctrl-C stops both
```

The demo accounts are in the [README of the project](../README.md#sign-in). `make api` and `make dev-ui` start the two parts on their own; `make api` needs `TRUSTGRID_JWT_SECRET`.

## Checks

| Command        | What it runs                                                                  |
| -------------- | ----------------------------------------------------------------------------- |
| `make fe-lint` | eslint, prettier check, TypeScript                                            |
| `make fe-test` | component tests with the 80% coverage gate                                    |
| `make e2e`     | Playwright browser tests; starts its own backend on a throwaway demo database |
| `make ci`      | all backend and frontend gates                                                |

## Rules the code follows

- The access token is kept in memory only. Browser storage holds preferences (theme, organization) and only `src/lib/prefs.ts` may touch it (a lint rule enforces it).
- Types for the API come from `openapi.json`. After the API changes, regenerate with `npm run gen:api`.
- Data text is rendered as text, never as HTML.
- A test is named with the plan's ID (for example `UI-15-T04`) so the tracker can point at it.
