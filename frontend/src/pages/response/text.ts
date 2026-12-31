import type { ActionMode, RunAction, RunStatus, RunSummary, SimulatedTarget } from '@/api/response'
import type { Tone } from '@/components/ui/Badge'

export const RUN_STATUSES = [
  'waiting_approval',
  'running',
  'done',
  'failed',
  'blocked',
  'rejected',
  'rolled_back',
] as const satisfies readonly RunStatus[]

export const RUN_STATUS: Record<RunStatus, { label: string; tone: Tone }> = {
  waiting_approval: { label: 'waiting for approval', tone: 'warn' },
  running: { label: 'running', tone: 'info' },
  done: { label: 'done', tone: 'ok' },
  failed: { label: 'failed', tone: 'danger' },
  blocked: { label: 'blocked', tone: 'danger' },
  rejected: { label: 'rejected', tone: 'neutral' },
  rolled_back: { label: 'undone', tone: 'accent' },
}

const STEP: Record<RunAction['status'], string> = {
  waiting: 'Waiting',
  running: 'Running',
  done: 'Done',
  no_change: 'Nothing to change',
  skipped: 'Skipped',
  failed: 'Failed',
  timed_out: 'Timed out',
  planned: 'Would run',
}
/** A step that still waits when its run is over never began. */
export const stepText = (step: RunAction['status'], run: RunStatus): string =>
  step === 'waiting' && run !== 'waiting_approval' && run !== 'running' ? 'Not started' : STEP[step]

export const isOver = (step: RunAction['status']): boolean =>
  step !== 'waiting' && step !== 'running' && step !== 'planned'

export const KINDS = ['account', 'grant', 'key', 'host', 'address'] as const
export const KIND: Record<SimulatedTarget['kind'], string> = {
  account: 'Account',
  grant: 'App grant',
  key: 'Key',
  host: 'Host',
  address: 'Address',
  none: 'Nothing',
}

export const actionText = (action: string): string => action.replaceAll('_', ' ')

export const MODE: Record<ActionMode, string> = {
  dry_run: 'Dry runs only: nothing is changed, whatever a playbook says.',
  approval: 'With approval: every run that changes something waits until someone approves it.',
  auto: 'Automatic: a playbook marked automatic may start by itself, inside the guardrails. Every other run waits until someone approves it.',
}
export const NO_FULL_RUN =
  'TRUSTGRID is in dry-run mode, so nothing may be changed. An administrator of the server can switch the mode.'

/** Said wherever somebody can still stop a run on the real systems. */
export const REAL_ACCOUNTS = 'Real accounts will be changed: people can lose access to their work.'

/** What asking for a full run leads to, in every mode: only TRUSTGRID itself starts one without. */
export const FULL_RUN = 'Changes nothing yet: it waits until someone approves it.'

/** What a 409 asks of the person, by its code. */
const NEXT: Record<string, string> = {
  run_expired: 'Nobody can approve it any more. Ask for a new run if it is still needed.',
  second_person_needed:
    'Whoever asks for a run cannot approve it as well: somebody else who may approve has to.',
  response_stopped: 'It can be approved once the stop is lifted.',
  incident_changed:
    'Look at the incident and at the steps below before you decide. If they no longer fit, reject this run and ask for a new one.',
}
export const nextText = (code: string): string =>
  NEXT[code] ?? 'The run was loaded again. Look at it below before you decide.'

export type DecideForm = 'approve' | 'reject' | 'withdraw' | 'stop' | 'undo'

/** Why a form that is open has nothing left to do: somebody was quicker. Null while it has. */
export const overText = (run: RunSummary, form: DecideForm): string | null => {
  if (form === 'undo')
    return run.can_roll_back ? null : `${run.reference} cannot be undone any more.`
  if (form === 'stop')
    return run.status === 'running'
      ? null
      : `${run.reference} is over: it is ${RUN_STATUS[run.status].label}. There is nothing left to stop.`
  if (run.status === 'waiting_approval') return null
  if (run.status === 'rejected')
    return `${run.reference} was rejected in the meantime${run.decided_by ? ` by ${run.decided_by}` : ''}${run.decision_reason ? `: ${run.decision_reason}` : ''}. There is nothing left to decide.`
  return `${run.decided_by ?? 'Somebody'} approved it in the meantime. There is nothing left to decide.`
}

/** One value of a state, in words. */
export const valueText = (value: unknown): string => {
  if (value === true) return 'yes'
  if (value === false) return 'no'
  if (value === null || value === undefined || value === '') return 'nothing'
  if (Array.isArray(value) && value.every((v) => typeof v !== 'object'))
    return value.length === 0 ? 'none' : value.join(', ')
  return typeof value === 'object' ? JSON.stringify(value) : String(value)
}

type State = Record<string, unknown> | null
export interface StateRow {
  name: string
  before: string
  after: string
  changed: boolean
}

/** Each part of a state before and after a step, with "—" where that side does not have it. */
export const stateRows = (before: State, after: State): StateRow[] => {
  const side = (state: State, name: string) =>
    state && name in state ? valueText(state[name]) : '—'
  return [...new Set([...Object.keys(before ?? {}), ...Object.keys(after ?? {})])].map((name) => {
    const [from, to] = [side(before, name), side(after, name)]
    return { name, before: from, after: to, changed: from !== to }
  })
}
