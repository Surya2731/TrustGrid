# ADR 0038: Containment on real systems (RSP-10)

Status: accepted, 2026-12-30

## Context

Until now playbooks could act on simulated systems only ([ADR 0033](0033-playbooks-guardrails-and-undo.md)). A containment tool that acts on the wrong account does harm in seconds, so the way to a real system has more locks than the rest of the product together.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | Three systems: Microsoft Entra ID, Okta and AWS IAM. They can disable an account, end its sessions, ask for a new password, remove MFA methods, disable an app and switch off a key, as far as each system offers it | |
| 2 | Three switches, each of which stops everything: `TRUSTGRID_ENABLE_LIVE_ACTIONS`, `TRUSTGRID_ALLOW_EXTERNAL_CALLS` and the connection itself. The first two are in the environment only | Nobody can switch it on from a stolen administrator session alone |
| 3 | The switches are looked at before every request | Switching off stops a run that is under way |
| 4 | A new connection is off. It can be switched on only after a check that reads and changes nothing | |
| 5 | A live run never starts by itself. It needs a dry run on the same real systems within a day, which found the same things, and then the approval of a person | What is approved is what was seen |
| 6 | Protected accounts are left alone whatever anybody approves, also under every name and id that any connected system has for the accounts found for that person. In Okta every text of the profile counts. They are compared at the plan, at the approval and just before each change, and an undo respects them too | One person has accounts in two systems, and only one of them may show the protected name |
| 7 | An account is found by its exact id or exact login only. A full login such as an e-mail address is looked up in every connected system. A short login such as `jsmith`, and the login in an identity source, is looked up only in the system it comes from. Made-up identities are left out. Anything that fits twice is refused | `jsmith` in GitHub can be somebody else in Okta |
| 8 | One function opens connections: https with checked certificates, no redirects, a size limit and one time limit for everything together, all addresses of a host included. A change is sent once. When the system says "slow down", the account is read and compared again before the change is sent a second time. Any answer that is not a clear yes or a clear no, such as status 408, counts as unknown | While the run waits, the account can become protected or be changed by hand |
| 9 | "Unknown" is a result of its own: the step fails and says that somebody must look | A guess in either direction is worse |
| 10 | Credentials are stored encrypted, checked against the system they belong to, and never shown or logged again. An error does not repeat a field name that was sent below `credential` or `settings`. Viewers do not see the settings, such as the tenant | A credential is sometimes typed into the wrong place |
| 11 | Incidents made of synthetic data never reach a real system, and no real system can be connected to the guided demo's organization | |
| 12 | A login found in two connected systems is changed in both. The plan shows both before the approval | |
| 13 | A connection can always be removed. Undo then works only after the same tenant is connected again | Being able to cut it off matters more |
| 14 | A test names every file of the response engine that may import something that reaches the network | New code cannot open a second way out unnoticed |

## Known limits

- A purge ends the open runs on that data, and what they did can no longer be undone here. The purge says how many such changes there are, in which system and connection, and so does the audit log. A change that is already on its way is still audited.
- In Entra ID and AWS, a later decision by somebody else that the account must stay disabled cannot be noticed. The step says so before an undo. Okta has a mark for this, and it is compared.
- After "unknown" a change that is found later is not undone here: it can be somebody else's. The step says where to look.
- A run that was undone only in part keeps its status, and the rest can be tried again.
- The lookup of a host's name cannot be cut off by our time limit.
- In Okta the manager is a text of the profile too. So when a manager is protected, the people who report to them are left alone as well.
- Rotating a key in AWS makes the old one inactive. A new key has to be made by hand.
- **Tested against stand-ins only, never against a real tenant.** The product says so wherever a person decides. Try it on a test tenant first.
- AWS works with access keys; roles that are assumed are not supported.
- Undo gives back an account, an app or a key. Ended sessions, a password that must be changed and removed MFA methods cannot be put back.
- Taking back an app's access in Entra ID disables that app for everybody in the tenant, not only for the person of the incident. The plan says so before approval. Tokens that were already given can work for about another hour.
- Isolating a computer and blocking an address exist on the simulated systems only.
