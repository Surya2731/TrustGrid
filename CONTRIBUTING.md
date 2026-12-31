# Contributing

The [specification](docs/PROJECT.md) says what each feature must do and how it is tested. The [architecture page](docs/ARCHITECTURE.md) shows where things are.

## Set up

Follow the [quick start](README.md#quick-start), then run `make test`. The browser tests need one more download, which `make setup` includes.

## How a change is made

1. Find the feature and its acceptance tests in [section 17](docs/PROJECT.md#17-features-and-acceptance-tests) of the specification.
2. Write the test first and see it fail for the right reason. Name it after the acceptance test: `test_idn_03_t01_...`.
3. Write the smallest code that passes, then clean up.
4. Run `make ci`. Everything in it must pass.
5. If you decided something that another person would ask about, add a short [decision record](docs/adr): what was decided, why, and what it does not do.

A feature also needs demo data that shows it, an audit entry for every change it makes, a permission on every route, and tests for hostile input, for every role, and for another organization's data.

## Checks

| Command | Checks |
|---|---|
| `make lint`, `make fe-lint` | Style and types |
| `make coverage`, `make fe-test` | Tests with the coverage gates: 85% for the backend, 80% for the web app |
| `make perf` | Speed |
| `make security` | Code scan |
| `make e2e` | A real browser against a real server on a throwaway database |
| `make docs-check` | Links and headings in the documentation |
| `make ci` | All of the above |
| `make audit` | Known holes in the packages we use. It needs the internet, so it is not part of `make ci` |

`make format` puts the backend code in shape.

## Rules

- Routes hold no logic, and only repositories hold SQL. Repositories never commit.
- Organizations stay apart in one place, `db/tenancy.py`. Never write a query around it.
- Nothing contacts the outside world unless a setting allows it. No test ever does.
- Real systems are never touched by a test. Tests use the simulated ones.
- Tests and demos use synthetic data only. No real names, logs, keys or company data, also not in a bug report or a screenshot.
- Never log or store a password, token or key.
- Text for people is plain and short. A comment says why, not what.
- A new package needs a good reason. Lock files change in the same commit as the reason.

## Pack or back up

`make zip OUT=/tmp/trustgrid.zip` packs the project without data, secrets, packages and caches. It stops if it finds a database or a key in what is left. `make snapshot` puts the same archive into `backups/`. Neither one contains your database.
