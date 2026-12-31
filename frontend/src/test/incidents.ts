// Typed answers for the alerts, incidents and timeline tests.
import type {
  AlertPage,
  IncidentDetail,
  IncidentMetrics,
  IncidentSummary,
  StoredAlert,
  Timeline,
  TimelineEntry,
} from '@/api/incidents'

/** A real-looking id: the pages refuse to put anything else in a request path. */
export const uid = (n: number): string => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`

/** One page of a list, cut the way the server cuts it: a page past the end is empty. */
export const makePage = <T>(all: T[], params: URLSearchParams) => {
  const page = Number(params.get('page') ?? 1)
  const page_size = Number(params.get('page_size') ?? 25)
  return {
    items: all.slice((page - 1) * page_size, page * page_size),
    total: all.length,
    page,
    page_size,
    by_status: {} as AlertPage['by_status'],
    by_severity: {} as AlertPage['by_severity'],
  }
}

export const makeAlert = (n: number, extra: Partial<StoredAlert> = {}): StoredAlert => ({
  id: uid(n),
  organization_id: 'org-a',
  rule_id: 'DR-009',
  rule_name: `Rule ${n}`,
  rule_version: '1',
  severity: 'high',
  technique: 'T1098 Account Manipulation',
  entity: 'ann@example.test',
  identity_id: null,
  surfaces: ['identity'],
  sources: ['idp-main'],
  first_seen: '2026-11-10T10:00:00Z',
  last_seen: '2026-11-10T11:00:00Z',
  fired_at: '2026-11-10T10:30:00Z',
  detected_at: '2026-11-10T11:05:00Z',
  event_count: 3,
  occurrences: 1,
  event_ids: [uid(900)],
  message: 'events within 1h for ann@example.test',
  evidence: { threshold: 3, window: '1h', distinct: null },
  priority: 80,
  priority_reasons: [
    { text: 'High severity', points: 60 },
    { text: 'The identity is privileged', points: 20 },
  ],
  status: 'open',
  status_reason: null,
  incident_id: null,
  incident_reference: null,
  synthetic: true,
  ...extra,
})

export const makeIncident = (n: number, extra: Partial<IncidentSummary> = {}): IncidentSummary => ({
  id: uid(n),
  organization_id: 'org-a',
  reference: `INC-${String(n).padStart(4, '0')}`,
  title: `Case ${n}`,
  status: 'open',
  severity: 'critical',
  base_severity: 'high',
  priority: 95,
  entities: ['ann@example.test'],
  surfaces: ['identity', 'cloud', 'saas'],
  alert_count: 2,
  labels: [],
  time_to_exfil_minutes: null,
  faster_than_benchmark: false,
  first_seen: '2026-11-10T10:00:00Z',
  last_seen: '2026-11-10T11:00:00Z',
  opened_at: '2026-11-10T11:05:00Z',
  updated_at: '2026-11-10T11:05:00.000001Z',
  contained_at: null,
  closed_at: null,
  assignee_id: null,
  assignee_email: null,
  synthetic: true,
  ...extra,
})

export const makeDetail = (n: number, extra: Partial<IncidentDetail> = {}): IncidentDetail => ({
  ...makeIncident(n),
  alert_count: 1,
  summary: 'Ann signed in from a new place, then changed a policy.',
  resolution: null,
  created_by: null,
  compromised_at: null,
  exfiltrated_at: null,
  surface_coverage: [],
  next_statuses: ['investigating', 'closed'],
  alerts: [makeAlert(101, { incident_id: uid(n), incident_reference: `INC-000${n}` })],
  activity: [
    {
      id: uid(201),
      at: '2026-11-10T11:05:00Z',
      kind: 'created',
      text: 'Opened from 2 alerts',
      author_email: null,
    },
  ],
  evidence: [
    {
      id: uid(301),
      event_id: uid(900),
      ts: '2026-11-10T10:00:00Z',
      source_type: 'idp',
      source_id: 'idp-main',
      surface: 'identity',
      action: 'mfa_reset',
      outcome: 'success',
      actor: 'ann@example.test',
      target: 'bob@example.test',
      note: null,
      added_by: null,
      added_at: '2026-11-10T11:05:00Z',
    },
  ],
  ...extra,
})

export const makeMetrics = (extra: Partial<IncidentMetrics> = {}): IncidentMetrics => ({
  open_incidents: 4,
  open_critical: 1,
  unassigned: 3,
  open_alerts: 9,
  mttd_minutes: 42,
  mttr_minutes: 200,
  detected: 4,
  contained: 2,
  weeks: [],
  ...extra,
})

export const makeEvent = (n: number, extra: Partial<TimelineEntry> = {}): TimelineEntry => ({
  id: uid(900 + n),
  ts: '2026-11-10T10:00:00Z',
  source_type: 'idp',
  source_id: 'idp-main',
  surface: 'identity',
  action: 'login',
  outcome: 'success',
  actor_id: 'ann@example.test',
  actor_name: 'Ann',
  actor_type: 'human',
  target_type: null,
  target_id: null,
  src_ip: null,
  device_id: null,
  session_id: null,
  geo: null,
  synthetic: true,
  ...extra,
})

export const makeTimeline = (extra: Partial<Timeline> = {}): Timeline => {
  const items = extra.items ?? [makeEvent(1)]
  return {
    entity: 'ann@example.test',
    entity_type: 'user',
    label: 'ann@example.test',
    identity_id: null,
    aliases: [],
    logins: ['ann@example.test'],
    excluded_logins: [],
    items,
    total: items.length,
    page: 1,
    page_size: 50,
    by_source: { idp: items.length },
    ...extra,
  }
}
