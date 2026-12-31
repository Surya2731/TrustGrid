import { Navigate, Route, Routes } from 'react-router-dom'
import { OrganizationProvider } from '@/auth/OrganizationProvider'
import { AppShell } from '@/layout/AppShell'
import { Guard, RequireAuth } from '@/layout/Guards'
import { AccountPage } from '@/pages/Account'
import { DatasetsPage } from '@/pages/Datasets'
import { FindingsPage } from '@/pages/Findings'
import { IdentitiesPage } from '@/pages/Identities'
import { ImportPage } from '@/pages/Import'
import { BlastRadiusPage } from '@/pages/BlastRadius'
import { CorrelationPage } from '@/pages/Correlation'
import { TrustMapPage } from '@/pages/TrustMap'
import { IntegrationsPage } from '@/pages/Integrations'
import { LoginPage } from '@/pages/Login'
import { CollectorsPage } from '@/pages/Collectors'
import { NotFoundPage } from '@/pages/NotFound'
import { OrganizationsPage } from '@/pages/Organizations'
import { OverviewPage } from '@/pages/Overview'
import { PathsPage } from '@/pages/Paths'
import { PlatformPage } from '@/pages/Platform'
import { IncidentsPage } from '@/pages/Incidents'
import { AlertsPage } from '@/pages/Alerts'
import { TimelinePage } from '@/pages/Timeline'
import { AffectedPage } from '@/pages/Affected'
import { SupplyChainPage } from '@/pages/SupplyChain'
import { DetectionPage } from '@/pages/Detection'
import { ExposurePage } from '@/pages/Exposure'
import { PeopleRiskPage } from '@/pages/PeopleRisk'
import { ResponsePage } from '@/pages/Response'
import { AccessRequestsPage } from '@/pages/AccessRequests'
import { AuditPage } from '@/pages/Audit'
import { CoveragePage } from '@/pages/Coverage'
import { SettingsPage } from '@/pages/Settings'
import { DemoPage } from '@/pages/Demo'
import { LiveConnectionsPage } from '@/pages/LiveConnections'
import { SsoCallbackPage } from '@/pages/SsoCallback'
import { UsersPage } from '@/pages/Users'
import { useTheme } from '@/lib/useTheme'

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/login/:portal" element={<LoginPage />} />
      <Route path="/sso/callback" element={<SsoCallbackPage />} />
      <Route element={<RequireAuth />}>
        <Route
          element={
            <OrganizationProvider>
              <AppShell />
            </OrganizationProvider>
          }
        >
          <Route
            index
            element={
              <Guard permission="identities.read">
                <OverviewPage />
              </Guard>
            }
          />
          <Route
            path="incidents"
            element={
              <Guard permission="incidents.read">
                <IncidentsPage />
              </Guard>
            }
          />
          <Route
            path="alerts"
            element={
              <Guard permission="incidents.read">
                <AlertsPage />
              </Guard>
            }
          />
          <Route
            path="timeline"
            element={
              <Guard permission="timeline.read">
                <TimelinePage />
              </Guard>
            }
          />
          <Route
            path="detection"
            element={
              <Guard permission="rules.read">
                <DetectionPage />
              </Guard>
            }
          />
          <Route
            path="exposure"
            element={
              <Guard permission="supply.read">
                <ExposurePage />
              </Guard>
            }
          />
          <Route
            path="people-risk"
            element={
              <Guard permission="people.read">
                <PeopleRiskPage />
              </Guard>
            }
          />
          <Route
            path="response"
            element={
              <Guard permission="response.read">
                <ResponsePage />
              </Guard>
            }
          />
          <Route
            path="access-requests"
            element={
              <Guard permission="response.read">
                <AccessRequestsPage />
              </Guard>
            }
          />
          <Route
            path="affected"
            element={
              <Guard permission="supply.read">
                <AffectedPage />
              </Guard>
            }
          />
          <Route
            path="supply-chain"
            element={
              <Guard permission="supply.read">
                <SupplyChainPage />
              </Guard>
            }
          />
          <Route
            path="identities"
            element={
              <Guard permission="identities.read">
                <IdentitiesPage />
              </Guard>
            }
          />
          <Route
            path="findings"
            element={
              <Guard permission="identities.read">
                <FindingsPage />
              </Guard>
            }
          />
          <Route
            path="integrations"
            element={
              <Guard permission="identities.read">
                <IntegrationsPage />
              </Guard>
            }
          />
          <Route
            path="trust-map"
            element={
              <Guard permission="identities.read">
                <TrustMapPage />
              </Guard>
            }
          />
          <Route
            path="blast-radius"
            element={
              <Guard permission="identities.read">
                <BlastRadiusPage />
              </Guard>
            }
          />
          <Route
            path="correlation"
            element={
              <Guard permission="identities.read">
                <CorrelationPage />
              </Guard>
            }
          />
          <Route
            path="paths"
            element={
              <Guard permission="identities.read">
                <PathsPage />
              </Guard>
            }
          />
          <Route
            path="collectors"
            element={
              <Guard permission="collectors.read">
                <CollectorsPage />
              </Guard>
            }
          />
          <Route
            path="platform"
            element={
              <Guard permission="organizations.manage">
                <PlatformPage />
              </Guard>
            }
          />
          <Route
            path="import"
            element={
              <Guard permission="imports.write">
                <ImportPage />
              </Guard>
            }
          />
          <Route
            path="datasets"
            element={
              <Guard permission="datasets.read">
                <DatasetsPage />
              </Guard>
            }
          />
          <Route
            path="organizations"
            element={
              <Guard permission="organizations.read">
                <OrganizationsPage />
              </Guard>
            }
          />
          <Route
            path="users"
            element={
              <Guard permission="users.read">
                <UsersPage />
              </Guard>
            }
          />
          <Route
            path="coverage"
            element={
              <Guard permission="coverage.read">
                <CoveragePage />
              </Guard>
            }
          />
          <Route
            path="settings"
            element={
              <Guard permission="rules.read">
                <SettingsPage />
              </Guard>
            }
          />
          <Route
            path="audit"
            element={
              <Guard permission="audit.read">
                <AuditPage />
              </Guard>
            }
          />
          <Route
            path="demo"
            element={
              <Guard permission="demo.run">
                <DemoPage />
              </Guard>
            }
          />
          <Route
            path="live-connections"
            element={
              <Guard permission="response.read">
                <LiveConnectionsPage />
              </Guard>
            }
          />
          <Route path="account" element={<AccountPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}

export function App() {
  useTheme() // Here too, so that the sign-in page follows the system.
  return <AppRoutes />
}
