import type { Playbook, PlaybookList, RunAction, RunDetail, SimulatedTarget } from '@/api/response'
import { uid } from './incidents'

export const makePlaybook = (n: number, extra: Partial<Playbook> = {}): Playbook => ({
  id: `PB-00${n}`,
  name: `Playbook ${n}`,
  description: 'Cuts off an account that was taken over.',
  version: '1.0',
  source: 'built_in',
  mode: 'manual',
  trigger: 'High or critical incidents on identity',
  steps: [
    {
      name: 'End every session',
      action: 'revoke_sessions',
      target: '${incident.actor}',
      condition: null,
      timeout_seconds: 30,
      on_error: 'stop',
      reversible: false,
    },
    {
      name: 'Switch the account off',
      action: 'disable_account',
      target: '${incident.actor}',
      condition: "${incident.severity} == 'critical'",
      timeout_seconds: 30,
      on_error: 'continue',
      reversible: true,
    },
  ],
  problem: null,
  ...extra,
})

export const makePlaybooks = (extra: Partial<PlaybookList> = {}): PlaybookList => ({
  items: [makePlaybook(1, { name: 'Contain a compromised identity' })],
  action_mode: 'approval',
  simulated: true,
  ...extra,
})

export const makeAction = (n: number, extra: Partial<RunAction> = {}): RunAction => ({
  id: uid(500 + n),
  position: n,
  name: `Step ${n}`,
  action: 'disable_account',
  target_kind: 'account',
  target: `user${n}@example.test`,
  status: 'waiting',
  reason: null,
  before: null,
  after: null,
  reversible: true,
  rollback: 'none',
  rollback_reason: null,
  started_at: null,
  finished_at: null,
  ...extra,
})

/** The three steps of a plan: one that cannot be undone, one that can, and a message. */
export const planned = (): RunAction[] => [
  makeAction(1, {
    name: 'End every session',
    action: 'revoke_sessions',
    target: 'ann@example.test',
    reversible: false,
  }),
  makeAction(2, { name: 'Switch the account off', target: 'ann@example.test' }),
  makeAction(3, {
    name: 'Tell the analysts',
    action: 'notify',
    target_kind: 'none',
    target: null,
    reversible: false,
  }),
]

const FINISHED = { started_at: '2026-11-10T12:00:01Z', finished_at: '2026-11-10T12:00:02Z' }
export const finished = (): RunAction[] => {
  const [sessions, account, tell] = planned()
  // The engine marks a step that cannot be undone as soon as it is done, with the reason.
  const forGood = { ...FINISHED, status: 'done', rollback: 'irreversible' } as const
  return [
    {
      ...sessions!,
      ...forGood,
      rollback_reason: 'A session that was ended cannot be opened again',
      before: { sessions: 3 },
      after: { sessions: 0 },
    },
    {
      ...account!,
      ...FINISHED,
      status: 'done',
      before: { enabled: true, mfa: 'push' },
      after: { enabled: false, mfa: 'push' },
    },
    { ...tell!, ...forGood, rollback_reason: 'A message that was sent cannot be taken back' },
  ]
}

export const makeRun = (n: number, extra: Partial<RunDetail> = {}): RunDetail => ({
  id: uid(n),
  organization_id: 'org-a',
  reference: `RUN-${String(n).padStart(4, '0')}`,
  playbook_id: 'PB-001',
  playbook_name: 'Contain a compromised identity',
  playbook_version: '1.0',
  incident_id: uid(1),
  incident_reference: 'INC-0001',
  dry_run: false,
  live: false,
  started_by_rule: false,
  status: 'waiting_approval',
  affected: 1,
  blocked_reasons: [],
  requested_by: 'analyst@demo.test',
  decided_by: null,
  decision_reason: null,
  created_at: '2026-11-10T12:00:00Z',
  finished_at: null,
  can_roll_back: false,
  actions: planned(),
  ...extra,
})

export const makeTarget = (ref: string, extra: Partial<SimulatedTarget> = {}): SimulatedTarget => ({
  organization_id: 'org-a',
  kind: 'account',
  ref,
  state: { enabled: true, sessions: 3 },
  changed_by_run: null,
  updated_at: '2026-11-10T12:00:00Z',
  ...extra,
})
