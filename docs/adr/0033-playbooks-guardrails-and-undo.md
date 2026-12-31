# ADR 0033: Playbooks, guardrails and undo (RSP-01 to RSP-04, UI-08)

Status: accepted, 2026-12-30

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | Playbooks are YAML files with a fixed set of actions; they hold no code | A playbook is reviewed like a rule |
| 2 | Every action goes to a simulated system in the database, unless a real one was connected and switched on, which is off by default ([ADR 0038](0038-live-containment.md)) | Containing a real account by mistake is worse than not containing it |
| 3 | `TRUSTGRID_ACTION_MODE` is `dry_run` by default. `approval` lets a person start a run; `auto` also lets a playbook start by itself, inside the limits | |
| 4 | What is approved is what runs: the plan is kept, and one that changed in the meantime is not carried out | |
| 5 | A run that a person asks for always waits for approval. The same person may approve it, and it is recorded | A small team at night must be able to act |
| 6 | Protected and break-glass accounts, TRUSTGRID administrators and the organization's own administrators are never acted on, also not through their keys and grants. A name that fits several people protects them all | An attacker must not be able to lock out the defenders |
| 6a | An automatic run is blocked when such an account is behind the incident, or when nobody knows whose key or grant it is. A run that a person asks for may still act on the host or address, and says before approval whose it is | Cutting off an administrator's laptop also locks them out |
| 7 | An automatic run is blocked above 50 targets or 100 actions in an hour. A blocked run cannot be approved | |
| 8 | Runs are rows that workers claim with one update; there is no queue. Hanging steps are cut off | A slow step must not hold up detection |
| 9 | After a restart, a run that was cut off is closed as failed, never continued | Nobody can say how far it came |
| 10 | Undo puts back only what the run changed, and says which steps cannot be undone. A state that another run found and relies on is left, and the run is named | A message that was sent stays sent |
| 11 | The closing message carries the real outcome, also "Nothing was contained" | A run whose steps were all skipped read like a success |
| 12 | While one of your own playbook files cannot be read, no built-in playbook starts by itself | The unreadable file may have been written to replace it |

## Known limits

- One server process per database. A second one closes the runs of the first; this ends safely.
- Any failed step makes the run `failed`, also when the playbook goes on after it.
