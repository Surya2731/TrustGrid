// The software supply chain and "are we affected?": types from the API's own document, and queries.
import { useQuery } from '@tanstack/react-query'
import { useOrganization } from '@/auth/OrganizationProvider'
import { ApiError, api } from './client'
import type { Query } from './client'
import type { components } from './schema'

type S = components['schemas']

export type SupplyProject = S['SupplyProject']
export type SupplyProjectList = S['SupplyProjectList']
export type SupplyProjectDetail = S['SupplyProjectDetail']
export type SupplyPackage = S['SupplyPackage']
export type SupplyFinding = S['SupplyFinding']
export type SupplyFindingPage = S['SupplyFindingPage']
export type DependencyReview = S['DependencyReview']
export type DependencyReviewPage = S['DependencyReviewPage']
export type ManifestReport = S['ManifestReport']
export type ManifestProblem = S['ManifestProblem']
export type SupplyAffected = S['SupplyAffected']
export type AffectedPackage = S['AffectedPackage']
export type Advisory = S['AdvisoryOut']
export type VendorAffected = S['VendorAffected']
export type AffectedIntegration = S['AffectedIntegration']
export type RevocationPlan = S['RevocationPlan']
export type RevocationStep = S['RevocationStep']

/** Every query here starts with one of these, so a change can refresh all of them. */
const SUPPLY_KEYS = [
  'supply-projects',
  'supply-project',
  'supply-findings',
  'supply-review',
  'supply-affected',
]
export const isSupplyQuery = (key: readonly unknown[]): boolean =>
  SUPPLY_KEYS.includes(String(key[0]))

const isId = (text: string): boolean => /^[0-9a-f-]{36}$/i.test(text)

/** The organization is part of the key and named in the request: an answer about one organization
 *  is never shown as the answer for another. */
export const useScoped = <T>(
  key: string,
  path: string,
  params: Query,
  {
    enabled = true,
    keep = false,
    refuse,
  }: { enabled?: boolean; keep?: boolean; refuse?: string } = {},
) => {
  const { selectedId } = useOrganization()
  return useQuery({
    queryKey: [key, path, params, selectedId],
    queryFn: ({ signal }) => {
      if (refuse) throw new ApiError(404, 'not_found', refuse)
      return api<T>(path, { query: params, signal, organization: selectedId ?? undefined })
    },
    enabled,
    // While the next page loads the last one stays, but only within one organization.
    placeholderData: (last, before) =>
      keep && before?.queryKey[3] === selectedId ? last : undefined,
  })
}

export const useSupplyProjects = (enabled = true) =>
  useScoped<SupplyProjectList>('supply-projects', '/supply/projects', {}, { enabled })
export const useSupplyFindings = (params: Query) =>
  useScoped<SupplyFindingPage>('supply-findings', '/supply/findings', params, { keep: true })
export const useSupplyReview = (params: Query) =>
  useScoped<DependencyReviewPage>('supply-review', '/supply/review', params, { keep: true })
export const useSupplyProject = (id: string | null) =>
  useScoped<SupplyProjectDetail>(
    'supply-project',
    `/supply/projects/${id}`,
    {},
    {
      enabled: id !== null,
      // The id comes from the address bar: only a real one is put in a request path.
      refuse: id !== null && !isId(id) ? 'No such application' : undefined,
    },
  )
export const useSupplyAffected = (params: Query | null) =>
  useScoped<SupplyAffected>('supply-affected', '/supply/affected', params ?? {}, {
    enabled: params !== null,
  })
export const useVendorAffected = (vendor: string | null) =>
  useScoped<VendorAffected>(
    'vendor-affected',
    '/trust/affected',
    { vendor },
    { enabled: vendor !== null },
  )
export const useRevocationPlan = (vendor: string) =>
  useScoped<RevocationPlan>('revocation-plan', '/trust/revocation-plan', { vendor })
