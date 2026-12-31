// The audit log: who changed what, and the check that nobody changed the log itself.
import { useMutation } from '@tanstack/react-query'
import { api } from './client'
import type { Query } from './client'
import { useScoped } from './incidents'
import type { components } from './schema'

type S = components['schemas']
export type AuditEntry = S['AuditEntryOut']
export type AuditCheck = S['AuditVerifyResponse']

export const useAudit = (params: Query) => useScoped<S['AuditPage']>('audit', '/audit', params)

/** Reads the whole log, so it is only done when somebody asks. Never kept: an old answer says
 *  nothing about the log of now. */
export const useAuditCheck = () =>
  useMutation({ mutationFn: () => api<AuditCheck>('/audit/verify') })
