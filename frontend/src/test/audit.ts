// Typed answers for the audit log tests.
import type { AuditCheck, AuditEntry } from '@/api/audit'
import { uid } from './incidents'

export const makeEntry = (seq: number, extra: Partial<AuditEntry> = {}): AuditEntry => ({
  seq,
  id: uid(seq),
  occurred_at: '2026-12-20T12:00:00Z',
  organization_id: 'org-a',
  actor: { id: uid(7001), email: 'admin@demo.test', role: 'admin' },
  action: 'settings.updated',
  target_type: 'settings',
  target_id: null,
  before: { stale_days: 60 },
  after: { stale_days: 90 },
  request_id: `req-${seq}`,
  ...extra,
})

export const HEAD = 'ab12'.repeat(16)

export const makeCheck = (extra: Partial<AuditCheck> = {}): AuditCheck => ({
  ok: true,
  checked: 312,
  head: HEAD,
  problems: [],
  ...extra,
})
