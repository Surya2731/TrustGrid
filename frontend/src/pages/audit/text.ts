import type { AuditEntry } from '@/api/audit'
import { stateRows } from '../response/text'

type Values = Record<string, unknown>

/** A value that can stand in a line; anything else is left to the drawer. */
const plain = (value: unknown): string =>
  typeof value === 'number' ? value.toLocaleString() : typeof value === 'string' ? value : ''
const words = (name: string): string => name.replaceAll('_', ' ')
const list = (...parts: unknown[]): string => parts.map(plain).filter(Boolean).join(', ')
const count = (value: unknown, what: string): string =>
  typeof value === 'number' ? `${value.toLocaleString()} ${what}` : ''

/** Which values are not what they were: "switched off, name". The values are in the drawer. */
const changed = (e: AuditEntry): string => {
  const { before, after } = e
  return stateRows(before, after)
    .filter((row) => row.changed)
    .map(({ name }) => {
      const now = after?.[name]
      if ((name === 'enabled' || name === 'is_active' || name === 'active') && now !== undefined)
        return now ? 'switched on' : 'switched off'
      const [from, to] = [plain(before?.[name]), plain(now)]
      if (name === 'status') return from && to ? `status ${from} → ${to}` : 'status'
      return words(name.replace(/_(changed|id)$/, ''))
    })
    .join(', ')
}

const REFUSED: Record<string, string> = {
  bad_password: 'wrong password',
  bad_code: 'wrong code of the second factor',
  bad_current_password: 'wrong current password when changing it',
  inactive_user: 'the account is switched off',
  wrong_portal: 'the wrong sign-in page for this account',
  passwords_off: 'passwords are switched off',
  uses_single_sign_on: 'this account uses single sign-on',
}

interface Action {
  /** What was done, in the past tense. */
  label: string
  /** What tells this entry from the next of its kind. `v` holds both sides, the new one on top. */
  detail?: (v: Values, e: AuditEntry) => string
}
const named = (v: Values) => list(v.name)
const run = (v: Values) => list(v.reference, v.playbook)
const deleted = (v: Values) => count(v.deleted, 'deleted')
const role = (v: Values) => list(v.role, v.scope)
const request = (v: Values) => words(list(v.request_type))
const step = (v: Values) => [words(list(v.action)), list(v.run)].filter(Boolean).join(', ')
const kind = (v: Values) => words(list(v.kind))
const target = (_: Values, e: AuditEntry) => e.target_id ?? ''
const targetAndChange = (_: Values, e: AuditEntry) => list(e.target_id, changed(e))
const change = (_: Values, e: AuditEntry) => changed(e)

const GROUPS: Record<string, Record<string, Action>> = {
  'Sign-ins': {
    'auth.login': {
      label: 'Signed in',
      detail: (v) => (v.mfa === true ? 'with a second factor' : ''),
    },
    'auth.logout': { label: 'Signed out' },
    'auth.failed_attempt': {
      label: 'Sign-in refused',
      detail: (v) => {
        const reason = REFUSED[plain(v.reason)] ?? words(plain(v.reason))
        if (v.locked !== true) return reason
        return reason ? `${reason}, and the account is now locked` : 'the account is now locked'
      },
    },
    'auth.password_changed': { label: 'Changed their own password' },
    'auth.mfa_setup': { label: 'Began to set up a second factor' },
    'auth.mfa_enabled': { label: 'Switched on a second factor' },
    'auth.passkey_registered': { label: 'Registered a passkey', detail: named },
    'auth.passkey_removed': { label: 'Removed a passkey', detail: named },
    'auth.session_revoked': { label: 'Ended a session' },
  },
  Users: {
    'user.created': { label: 'Created a user', detail: (v) => list(v.email, v.role) },
    'user.updated': { label: 'Changed a user', detail: change },
    'user.password_reset': { label: 'Reset the password of a user' },
    'user.mfa_reset': { label: 'Removed the second factor of a user' },
    'user.unlocked': { label: 'Unlocked a user' },
    'user.sso_link_removed': { label: 'Removed the single sign-on link of a user' },
  },
  'Directory sync': {
    'scim.user_created': {
      label: 'Provisioned a user via SCIM',
      detail: (v) => list(v.email, v.role),
    },
    'scim.user_updated': { label: 'Updated a user via SCIM', detail: change },
    'scim.user_deactivated': { label: 'Deprovisioned a user via SCIM' },
    'scim.token_created': { label: 'Created a SCIM provisioning token', detail: named },
    'scim.token_revoked': { label: 'Revoked a SCIM provisioning token', detail: named },
  },
  'Single sign-on': {
    'saml.provider_updated': {
      label: 'Configured SAML 2.0 single sign-on',
      detail: (v) => list(v.entity_id),
    },
  },
  Organizations: {
    'organization.created': { label: 'Created an organization', detail: named },
    'organization.updated': { label: 'Changed an organization', detail: change },
    'organization.policy_updated': {
      label: 'Changed an organization access policy',
      detail: change,
    },
  },
  Settings: {
    'settings.updated': { label: 'Changed the settings', detail: change },
  },
  'Encryption keys': {
    'key.rotated': { label: 'Rotated an encryption key', detail: target },
    'key.rewrapped': { label: 'Re-wrapped encryption keys under a new KEK', detail: target },
  },
  'API keys': {
    'api_key.created': { label: 'Created a scoped API key', detail: named },
    'api_key.rotated': { label: 'Rotated a scoped API key', detail: (v) => list(v.prefix) },
    'api_key.revoked': { label: 'Revoked a scoped API key', detail: named },
  },
  Backups: {
    'backup.created': { label: 'Created a database backup', detail: (v) => list(v.archive_name) },
    'backup.restore_tested': {
      label: 'Tested restoring a database backup',
      detail: (v) => list(v.archive_name, v.restore_status),
    },
  },
  Detection: {
    'rule.updated': { label: 'Changed a detection rule', detail: targetAndChange },
    'reference_list.entry_added': {
      label: 'Added to a reference list',
      detail: (v) => list(words(plain(v.list)), v.value),
    },
    'reference_list.entry_removed': {
      label: 'Removed from a reference list',
      detail: (v) => list(words(plain(v.list)), v.value),
    },
    'detection.run': { label: 'Ran the detection rules' },
    'scenario.played': { label: 'Played a scenario', detail: (v, e) => list(e.target_id, v.name) },
  },
  Incidents: {
    'incident.created': { label: 'Opened an incident', detail: (v) => list(v.reference) },
    'incident.updated': { label: 'Changed an incident', detail: change },
    'incident.note_added': { label: 'Added a note to an incident' },
    'incident.evidence_added': {
      label: 'Kept events as evidence of an incident',
      detail: (v) => count(v.events_added, 'events'),
    },
  },
  Alerts: {
    'alert.updated': { label: 'Changed an alert', detail: change },
  },
  Playbooks: {
    'playbook.run_requested': { label: 'Asked for a playbook run', detail: run },
    'playbook.run_approved': { label: 'Approved a playbook run', detail: run },
    'playbook.run_rejected': { label: 'Rejected a playbook run', detail: run },
    'playbook.run_stopped': { label: 'Stopped a playbook run', detail: run },
    'playbook.run_blocked': { label: 'Held back a playbook run', detail: run },
    'playbook.run_finished': {
      label: 'Finished a playbook run',
      detail: (v) => list(v.reference, v.playbook, v.status),
    },
    'playbook.run_rolled_back': { label: 'Took back a playbook run', detail: run },
    'playbook.action_done': { label: 'Did a step of a playbook', detail: step },
    'playbook.action_undone': { label: 'Took back a step of a playbook', detail: step },
    'playbook.action_not_known': {
      label: 'Could not tell whether a step of a playbook was done',
      detail: step,
    },
  },
  'Emergency stop': {
    'response.stopped': { label: 'Stopped every response action' },
    'response.resumed': { label: 'Let response actions go on again' },
  },
  'Real systems': {
    'live_connection.created': { label: 'Connected a real system', detail: kind },
    'live_connection.updated': {
      label: 'Changed the connection of a real system',
      detail: (v, e) => list(kind(v), changed(e)),
    },
    'live_connection.checked': {
      label: 'Checked the connection of a real system',
      detail: (v) =>
        list(kind(v), v.works === true ? 'it works' : v.works === false ? 'it does not work' : ''),
    },
    'live_connection.deleted': { label: 'Removed the connection of a real system', detail: kind },
  },
  'Extra access': {
    'elevation.requested': { label: 'Asked for more access for a while', detail: role },
    'elevation.approved': { label: 'Approved more access for a while', detail: role },
    'elevation.rejected': { label: 'Rejected more access', detail: role },
    'elevation.revoked': { label: 'Took back the extra access', detail: role },
    'elevation.expired': { label: 'Ended extra access, its time was over', detail: role },
  },
  'Verified requests': {
    'verification.created': { label: 'Began to verify a request', detail: request },
    'verification.completed': {
      label: 'Finished the check of a request',
      detail: (v) => list(request(v), v.status),
    },
    'verification.refused': {
      label: 'Refused to act on a verified request',
      detail: (v) => list(request(v), v.reason),
    },
    'verification.used': { label: 'Acted on a verified request', detail: request },
    'account.verified_reset': { label: 'Reset an account after a verified request' },
  },
  Data: {
    'import.created': {
      label: 'Imported a file',
      detail: (v) => list(v.filename, words(plain(v.status))),
    },
    'events.ingested': { label: 'Loaded events', detail: target },
    'logs.pushed': { label: 'Received a pushed log batch', detail: target },
    'raw_log.deleted': {
      label: 'Deleted an archived raw log batch',
      detail: (v) => list(v.source_id),
    },
    'job.enqueued': { label: 'Queued a background job', detail: kind },
    'dataset.purged': { label: 'Deleted the data of a source', detail: (v) => list(v.source) },
    'retention.updated': { label: 'Changed a data retention policy', detail: change },
    'retention.purged': {
      label: 'Deleted expired data under retention policy',
      detail: (v) => count(v.total_deleted, 'records'),
    },
    'identities.classified': {
      label: 'Sorted the identities into people and machines again',
      detail: (v) => count(v.changed, 'changed'),
    },
    'correlation.decided': {
      label: 'Decided whether accounts belong to one person',
      detail: (v) => words(plain(v.decision)),
    },
    'correlation.decision_removed': {
      label: 'Took back a decision on whether accounts belong to one person',
    },
    'integrations.deleted': { label: 'Deleted integrations', detail: deleted },
    'hr_roster.deleted': { label: 'Deleted the HR roster', detail: deleted },
    'infrastructure.deleted': { label: 'Deleted the list of servers and devices', detail: deleted },
    'people.deleted': { label: 'Deleted the list of contractors', detail: deleted },
    'person.reviewed': { label: 'Reviewed a contractor', detail: change },
    'supply.project_imported': { label: 'Imported a software project', detail: named },
    'supply.project_deleted': { label: 'Deleted a software project', detail: named },
  },
  Collectors: {
    'collector.created': { label: 'Created a collector', detail: named },
    'collector.updated': { label: 'Changed a collector', detail: change },
    'collector.deleted': { label: 'Deleted a collector', detail: named },
    'collector.run': { label: 'Ran a collector' },
    'collector.file_uploaded': { label: 'Gave a file to a collector', detail: (v) => list(v.file) },
  },
  Exports: {
    'list.exported': {
      label: 'Exported a list',
      detail: (v, e) => list(e.target_id, count(v.rows, 'rows')),
    },
    'report.exported': {
      label: 'Exported an incident report',
      detail: (v) => list(v.reference, v.format),
    },
    'audit_export.created': { label: 'Added a SIEM audit export target', detail: named },
    'audit_export.updated': { label: 'Changed a SIEM audit export target', detail: change },
    'audit_export.deleted': { label: 'Removed a SIEM audit export target', detail: named },
    'audit_export.ran': {
      label: 'Sent audit entries to a SIEM target',
      detail: (v) => list(v.status, count(v.exported, 'entries')),
    },
  },
  'Guided demo': {
    'demo.started': { label: 'Started the guided demo', detail: target },
    'demo.reset': { label: 'Reset the guided demo' },
  },
}

export const ACTIONS: Record<string, Action> = Object.assign({}, ...Object.values(GROUPS))

/** For the filter. The API takes the start of an action, so "user." is all of that kind. */
export const AREAS = Object.entries(GROUPS).map(([name, actions]) => ({
  name,
  actions: Object.keys(actions),
  starts: [...new Set(Object.keys(actions).map((action) => action.replace(/\..*/, '.')))],
}))

const sentence = (text: string) => text.charAt(0).toUpperCase() + text.slice(1)

/** What was done, for a reader. An action that has no words here is still shown, by its name. */
export const lineOf = (e: AuditEntry): string => {
  const action = ACTIONS[e.action]
  if (!action) return sentence(words(e.action).replace('.', ': '))
  const detail = action.detail?.({ ...e.before, ...e.after }, e)
  return detail ? `${action.label}: ${detail}` : action.label
}

export const actorText = (actor: AuditEntry['actor']): string =>
  actor.email ??
  (actor.role === 'system'
    ? 'TRUSTGRID itself'
    : actor.role === 'anonymous'
      ? 'Somebody not signed in'
      : (actor.id ?? 'Not known'))

/** What an entry can be about, by the names of the API. */
export const TARGETS: Record<string, string> = {
  alert: 'alert',
  api_key: 'API key',
  application: 'application',
  audit_export: 'SIEM audit export target',
  background_job: 'background job',
  backup: 'database backup',
  collector: 'collector',
  dataset: 'dataset',
  detection: 'detection run',
  elevation: 'access request',
  encryption_key: 'encryption key',
  event_source: 'event source',
  export: 'export',
  hr_roster: 'HR roster',
  identities: 'list of identities',
  identity: 'identity',
  import: 'import',
  incident: 'incident',
  infrastructure: 'list of servers and devices',
  integrations: 'list of integrations',
  live_connection: 'real system',
  organization: 'organization',
  organization_policy: 'organization access policy',
  passkey: 'passkey',
  raw_log: 'raw log archive',
  retention_policy: 'data retention policy',
  saml_provider: 'SAML 2.0 provider',
  scim_token: 'SCIM provisioning token',
  people: 'list of contractors',
  person: 'contractor',
  playbook_run: 'playbook run',
  response: 'response as a whole',
  reference_entry: 'reference list entry',
  rule: 'rule',
  scenario: 'scenario',
  session: 'session',
  settings: 'settings',
  simulated_account: 'account',
  simulated_address: 'address',
  simulated_grant: 'app grant',
  simulated_host: 'host',
  simulated_key: 'key',
  supply_project: 'software project',
  user: 'user',
  verification: 'verification',
}
export const targetText = (type: string): string => TARGETS[type] ?? words(type)
export { words as nameText }
