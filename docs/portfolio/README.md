# Showing TRUSTGRID to someone

Everything on screen is synthetic. Say so at the start: the people, companies and incidents are generated, and containment acts on simulated systems.

![The demo in half a minute, on synthetic data](demo.gif)

The recording is made by a script, from the real screens: `backend/.venv/bin/python scripts/make_demo_gif.py`. Make it again when the screens or the numbers on them change, and look at it before you share it.

Resume bullets are on [a page of their own](RESUME-BULLETS.md). For questions about how it is built, open the [architecture page](../ARCHITECTURE.md).

## Before you start

Run `make run DEMO=1` a few minutes early ([how](../../README.md#quick-start)) and sign in as `admin@demo.test`: an analyst may ask for a playbook run, but not approve it. The demo is dated to the day it is loaded. If it was loaded more than a few days ago, [start again from zero](../LAPTOP-SETUP.md#start-again-from-zero), so that "yesterday" is yesterday.

## Ten minutes

| Minutes | Screen | What to show | The point |
|---|---|---|---|
| 1 | Overview | The whole estate at a glance | One picture of accounts, integrations and incidents |
| 2 | Risk findings, then one account | The reasons behind a score | Every point can be traced to a finding |
| 1 | Privilege paths | The shortest way from an ordinary account to administrator | Rights add up in ways a list does not show |
| 1 | Blast radius | Pick an integration | What an attacker reaches if this supplier falls |
| 2 | Incidents, then its timeline | One attack across several sources | Separate alerts become one story |
| 2 | Response | A dry run, the approval, the undo | Fast, and a person still decides |
| 1 | Problem coverage | From a finding of the report to its tests | Green means that our own tests pass, no more |

Short on time? Do Incidents and Response only.

## Questions to expect

| Question | Honest answer |
|---|---|
| Does it detect real attacks? | It finds the scripted ones. Scenarios and rules were written by the same people, so the scores guard against breakage and prove nothing about real attackers |
| Is anyone using it? | No. It is a demonstration that has not run in production |
| Did it ever block a real account? | No. The demo acts on simulated systems, and tests use stand-ins |
| How is it tested? | Test-first: each feature has acceptance tests written before the code, and one command runs every check |
| Why SQLite? | One file and nothing to install. PostgreSQL is [planned](../PROJECT.md#fnd-28-postgresql-support) before a first customer |
| What was hardest? | Pick one decision record you can explain well, such as [incidents](../adr/0028-alerts-incidents-and-time-to-exfiltration.md) or [playbooks](../adr/0033-playbooks-guardrails-and-undo.md) |
