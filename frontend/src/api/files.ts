// Files made by the server: a list as CSV, an incident report.
import { ApiError, apiResponse } from './client'
import type { Query } from './client'
import type { paths } from './schema'
import type { PermissionName } from '@/auth/permissions'

export type ExportKind = paths['/api/v1/exports/{kind}']['get']['parameters']['path']['kind']
type ExportQuery = NonNullable<paths['/api/v1/exports/{kind}']['get']['parameters']['query']>

/** The filters each list can be exported with. The server refuses any other, so a page that sends
 *  one is caught here first. */
export type ExportFilters = {
  identities: Pick<ExportQuery, 'q' | 'source' | 'identity_class' | 'status'>
  findings: Pick<ExportQuery, 'severity' | 'source' | 'identity_class'>
  integrations: Pick<ExportQuery, 'q' | 'source' | 'type' | 'severity' | 'status'>
  incidents: Pick<ExportQuery, 'q' | 'severity' | 'status' | 'assignee'>
  alerts: Pick<ExportQuery, 'q' | 'severity' | 'status' | 'rule_id' | 'incident_id'>
  packages: Pick<ExportQuery, 'q' | 'severity'>
  infrastructure: Pick<ExportQuery, 'type'>
  runs: Pick<ExportQuery, 'status' | 'incident_id'>
  audit: Pick<ExportQuery, 'q'>
}

/** Who may read a list may export it, when their role may export at all. */
export const LIST_PERMISSION: Record<keyof ExportFilters, PermissionName> = {
  identities: 'identities.read',
  findings: 'identities.read',
  integrations: 'identities.read',
  incidents: 'incidents.read',
  alerts: 'incidents.read',
  packages: 'supply.read',
  infrastructure: 'supply.read',
  runs: 'response.read',
  audit: 'audit.read',
}

/** The name the server gave, or `fallback` when it gave none, or one that is not a plain name. */
export const fileNameOf = (response: Response, fallback: string): string => {
  const header = response.headers.get('Content-Disposition') ?? ''
  const name = /filename="?([^";]+)"?/i.exec(header)?.[1]?.trim() ?? ''
  const ending = fallback.slice(fallback.lastIndexOf('.'))
  return /^\w[\w.-]{0,120}$/.test(name) && name.endsWith(ending) ? name : fallback
}

export interface FileRequest {
  path: string
  query?: Query
  /** Used when the server names none. */
  fallback: string
  organization?: string
}

export const fetchFile = async (
  { path, query, fallback, organization }: FileRequest,
  signal: AbortSignal,
): Promise<{ blob: Blob; name: string }> => {
  try {
    const response = await apiResponse(path, { query, signal, organization })
    // A long file can still break off here: then there is no file, and never half a list.
    return { blob: await response.blob(), name: fileNameOf(response, fallback) }
  } catch (error) {
    if (error instanceof ApiError || signal.aborted) throw error
    throw new ApiError(
      0,
      'interrupted',
      'The file did not arrive. Check the connection, then try again.',
    )
  }
}
