import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { api } from './client'
import type { Query } from './client'
import type {
  BlastRadius,
  CollectorDetail,
  CollectorList,
  PackDetail,
  PackList,
  PlatformOverview,
  SourceHealth,
  CorrelatedPersonPage,
  CorrelationCandidatePage,
  CorrelationSummary,
  IntegrationDetail,
  IntegrationPage,
  IntegrationSummary,
  EscalationPage,
  EscalationReport,
  EscalationSummary,
  PrivilegeGraphData,
  CredentialReport,
  DatasetList,
  IdentityDetail,
  IdentityPage,
  MfaGapPage,
  MfaReport,
  MfaSummary,
  OrphanPage,
  OrphanReport,
  OrphanSummary,
  ReusePage,
  TrustMapData,
  ReuseSummary,
  OverduePage,
  PermissionReport,
  PermissionSummary,
  RiskPage,
  RiskReport,
  RiskSummary,
  RoleReport,
  SharedPage,
  SharedReport,
  SharedSummary,
  StandingAdminPage,
  UserPage,
} from './types'

const useList = <T>(key: string, path: string, params: Query = {}) =>
  useQuery({
    queryKey: [key, params],
    queryFn: ({ signal }) => api<T>(path, { query: params, signal }),
    placeholderData: keepPreviousData,
  })

export const useIdentities = (params: Query) =>
  useList<IdentityPage>('identities', '/identities', params)
export const useMfaGaps = (params: Query) =>
  useList<MfaGapPage>('mfa-gaps', '/identities/mfa-gaps', params)
export const useOverdueCredentials = (params: Query) =>
  useList<OverduePage>('overdue-credentials', '/identities/overdue-credentials', params)
export const useStandingAdmins = (params: Query) =>
  useList<StandingAdminPage>('standing-admins', '/identities/standing-admins', params)
export const useSharedAccounts = (params: Query) =>
  useList<SharedPage>('shared-accounts', '/identities/shared-accounts', params)
export const useOrphanedAccounts = (params: Query) =>
  useList<OrphanPage>('orphaned-accounts', '/identities/orphaned-accounts', params)
export const useReusedCredentials = (params: Query) =>
  useList<ReusePage>('reused-credentials', '/identities/reused-credentials', params)
export const useReuseSummary = () =>
  useList<ReuseSummary>('reuse-summary', '/identities/reuse-summary')
export const useCorrelatedPeople = (params: Query) =>
  useList<CorrelatedPersonPage>('correlated-people', '/identities/correlation', params)
export const useCorrelationCandidates = (params: Query) =>
  useList<CorrelationCandidatePage>(
    'correlation-candidates',
    '/identities/correlation-candidates',
    params,
  )
export const useCorrelationSummary = () =>
  useList<CorrelationSummary>('correlation-summary', '/identities/correlation-summary')
export const useRiskRanking = (params: Query) =>
  useList<RiskPage>('risk-ranking', '/identities/risk', params)
export const useUsers = (params: Query) => useList<UserPage>('users', '/users', params)

export const useMfaSummary = () => useList<MfaSummary>('mfa-summary', '/identities/mfa-summary')
export const usePermissionSummary = () =>
  useList<PermissionSummary>('permission-summary', '/identities/permission-summary')
export const useRiskSummary = () => useList<RiskSummary>('risk-summary', '/identities/risk-summary')
export const useSharedSummary = () =>
  useList<SharedSummary>('shared-summary', '/identities/shared-summary')
export const useOrphanSummary = () =>
  useList<OrphanSummary>('orphan-summary', '/identities/orphan-summary')
export const useEscalationSummary = () =>
  useList<EscalationSummary>('escalation-summary', '/identities/escalation-summary')
export const useEscalationPaths = (params: Query) =>
  useList<EscalationPage>('escalation-paths', '/identities/escalation-paths', params)
export const usePrivilegeGraph = (params: Query) =>
  useList<PrivilegeGraphData>('privilege-graph', '/privilege-graph', params)
export const useIntegrations = (params: Query) =>
  useList<IntegrationPage>('integrations', '/integrations', params)
export const useIntegrationSummary = () =>
  useList<IntegrationSummary>('integration-summary', '/integrations/summary')
export const useIntegration = (id: string | null) =>
  useQuery({
    queryKey: ['integration', id],
    queryFn: ({ signal }) => api<IntegrationDetail>(`/integrations/${id}`, { signal }),
    enabled: id !== null,
  })
export const useTrustMap = (params: Query) =>
  useList<TrustMapData>('trust-map', '/trust/map', params)
export const useBlastRadius = (vendor: string | null, integration: string | null) =>
  useQuery({
    queryKey: ['blast-radius', vendor, integration],
    queryFn: ({ signal }) =>
      api<BlastRadius>('/trust/blast-radius', {
        query: integration ? { integration } : { vendor },
        signal,
      }),
    enabled: Boolean(vendor || integration),
  })
export const usePlatformOverview = () =>
  useList<PlatformOverview>('platform-overview', '/organizations/overview')
export const useCollectors = () => useList<CollectorList>('collectors', '/collectors')
export const useCollectorPacks = () => useList<PackList>('collector-packs', '/collector-packs')
export const useSourceHealth = () => useList<SourceHealth>('source-health', '/sources/health')
export const useCollector = (id: string | null) =>
  useQuery({
    queryKey: ['collector', id],
    queryFn: ({ signal }) => api<CollectorDetail>(`/collectors/${id}`, { signal }),
    enabled: id !== null,
  })
export const useCollectorPack = (id: string | null) =>
  useQuery({
    queryKey: ['collector-pack', id],
    queryFn: ({ signal }) => api<PackDetail>(`/collector-packs/${id}`, { signal }),
    enabled: id !== null,
  })
export const useDatasets = () => useList<DatasetList>('datasets', '/datasets')

const useForIdentity = <T>(key: string, id: string | null, suffix: string, enabled = true) =>
  useQuery({
    queryKey: [key, id],
    queryFn: ({ signal }) => api<T>(`/identities/${id}${suffix}`, { signal }),
    enabled: id !== null && enabled,
  })

export const useIdentity = (id: string | null) => useForIdentity<IdentityDetail>('identity', id, '')
export const useIdentityEscalation = (id: string | null) =>
  useForIdentity<EscalationReport>('identity-escalation', id, '/escalation-path')
export const useIdentityMfa = (id: string | null) =>
  useForIdentity<MfaReport>('identity-mfa', id, '/mfa')
export const useIdentityRisk = (id: string | null) =>
  useForIdentity<RiskReport>('identity-risk', id, '/risk')
export const useIdentityOrphan = (id: string | null) =>
  useForIdentity<OrphanReport>('identity-orphan', id, '/orphan')
export const useIdentityShared = (id: string | null) =>
  useForIdentity<SharedReport>('identity-shared', id, '/shared')
export const useIdentityPermissions = (id: string | null) =>
  useForIdentity<PermissionReport>('identity-permissions', id, '/permissions')
export const useIdentityRoles = (id: string | null) =>
  useForIdentity<RoleReport>('identity-roles', id, '/roles')
export const useIdentityCredentials = (id: string | null) =>
  useForIdentity<CredentialReport>('identity-credentials', id, '/credentials')
