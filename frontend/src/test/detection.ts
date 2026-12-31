import type {
  AttackCoverage,
  AttackTechnique,
  ReferenceEntry,
  ReferenceList,
  ReplayAlert,
  ReplayResult,
  ScenarioInfo,
  SurfaceCoverage,
  SurfaceReport,
} from '@/api/detection'
import { uid } from './incidents'

export const makeTechnique = (
  id: string,
  extra: Partial<AttackTechnique> = {},
): AttackTechnique => ({
  id,
  name: `Technique ${id}`,
  tactic: 'Initial Access',
  top: false,
  rules: [{ id: 'DR-001', name: 'Impossible travel login', severity: 'high', enabled: true }],
  status: 'covered',
  missing_sources: [],
  alerts_30d: 0,
  ...extra,
})

/** Counts worked out from the techniques, the way the server does it. */
export const makeAttack = (
  techniques: AttackTechnique[],
  extra: Partial<AttackCoverage> = {},
): AttackCoverage => {
  const covered = techniques.filter((t) => t.status === 'covered')
  return {
    techniques,
    covered: covered.length,
    total: techniques.length,
    top_covered: covered.filter((t) => t.top).length,
    top_total: techniques.filter((t) => t.top).length,
    rules_without_technique: [],
    ...extra,
  }
}

/** One of each status among the report's own techniques, and a few others. */
export const attackExample = () =>
  makeAttack([
    makeTechnique('T1490', {
      name: 'Inhibit System Recovery',
      tactic: 'Impact',
      top: true,
      status: 'gap',
      rules: [],
    }),
    makeTechnique('T1189', { name: 'Drive-by Compromise', status: 'gap', rules: [] }),
    makeTechnique('T1078', {
      name: 'Valid Accounts',
      top: true,
      alerts_30d: 4,
      rules: [
        { id: 'DR-001', name: 'Impossible travel login', severity: 'high', enabled: true },
        { id: 'DR-008', name: 'Login seen in a breach list', severity: 'high', enabled: false },
      ],
    }),
    makeTechnique('T1562', {
      name: 'Impair Defenses',
      tactic: 'Defense Evasion',
      top: true,
      status: 'no_data',
      missing_sources: ['cloud_audit', 'endpoint'],
      rules: [{ id: 'DR-016', name: 'Logging disabled', severity: 'high', enabled: true }],
    }),
    makeTechnique('T1621', {
      name: 'MFA Request Generation',
      tactic: 'Credential Access',
      top: true,
      status: 'off',
      rules: [{ id: 'DR-002', name: 'MFA fatigue', severity: 'high', enabled: false }],
    }),
  ])

export const makeSurface = (
  surface: string,
  extra: Partial<SurfaceCoverage> = {},
): SurfaceCoverage => ({
  surface,
  label: surface[0]!.toUpperCase() + surface.slice(1),
  covered: true,
  events_30d: 1200,
  last_event_at: '2026-11-10T10:00:00Z',
  sources: [`${surface}-main`],
  rules: 3,
  incidents_30d: 2,
  ...extra,
})

export const blind = (surface: string, extra: Partial<SurfaceCoverage> = {}) =>
  makeSurface(surface, {
    covered: false,
    events_30d: 0,
    last_event_at: null,
    sources: [],
    incidents_30d: 0,
    ...extra,
  })

export const makeSurfaces = (surfaces: SurfaceCoverage[]): SurfaceReport => {
  const covered = surfaces.filter((s) => s.covered).length
  return {
    surfaces,
    covered,
    total: surfaces.length,
    score: surfaces.length ? Math.round((100 * covered) / surfaces.length) : 0,
    blind_spots: surfaces.filter((s) => !s.covered).map((s) => s.surface),
  }
}

export const makeScenario = (n: number, extra: Partial<ScenarioInfo> = {}): ScenarioInfo => ({
  id: `SC-${String(n).padStart(2, '0')}`,
  name: `Scenario ${n}`,
  narrative: 'An attacker does something.',
  expected_rules: ['DR-004'],
  expected_outcome: 'One incident.',
  surfaces: ['identity', 'saas'],
  benign: false,
  ...extra,
})

export const twelveScenarios = (): ScenarioInfo[] => [
  makeScenario(1, {
    name: 'OAuth integration token abuse',
    expected_rules: ['DR-004', 'DR-005', 'DR-013', 'DR-030'],
  }),
  ...Array.from({ length: 10 }, (_, i) => makeScenario(i + 2)),
  makeScenario(12, {
    name: 'Benign baseline',
    narrative: 'A normal week.',
    expected_rules: [],
    expected_outcome: 'No high-severity alerts.',
    benign: true,
  }),
]

export const makeReplayAlert = (
  rule_id: string,
  minutes: number,
  extra: Partial<ReplayAlert> = {},
): ReplayAlert => ({
  rule_id,
  rule_name: `Rule ${rule_id}`,
  severity: 'high',
  entity: 'crm-connector',
  minutes,
  message: `${rule_id} saw something`,
  expected: true,
  ...extra,
})

export const makeReplay = (extra: Partial<ReplayResult> = {}): ReplayResult => ({
  scenario_id: 'SC-01',
  events: 240,
  passed: true,
  expected_rules: ['DR-004', 'DR-005', 'DR-013', 'DR-030'],
  fired_rules: ['DR-004', 'DR-005', 'DR-013', 'DR-030'],
  missed_rules: [],
  unexpected_rules: [],
  true_positives: 4,
  false_positives: 0,
  false_negatives: 0,
  precision: 1,
  recall: 1,
  alerts: [
    makeReplayAlert('DR-004', 0, { rule_name: 'Illicit OAuth consent grant' }),
    makeReplayAlert('DR-030', 12.5),
    makeReplayAlert('DR-005', 30),
    makeReplayAlert('DR-013', 45),
  ],
  ...extra,
})

export const makeEntry = (n: number, extra: Partial<ReferenceEntry> = {}): ReferenceEntry => ({
  id: uid(n),
  organization_id: 'org-a',
  list_name: 'approved_remote_tools',
  value: `tool-${n}`,
  scope: null,
  starts_at: null,
  ends_at: null,
  note: null,
  created_by: 'analyst@demo.test',
  created_at: '2026-11-01T10:00:00Z',
  synthetic: false,
  ...extra,
})

export const makeList = (
  name: ReferenceList['name'],
  extra: Partial<ReferenceList> = {},
): ReferenceList => ({
  name,
  label: name.replaceAll('_', ' '),
  description: `What goes in ${name}.`,
  built_in: [],
  entries: [],
  ...extra,
})

export const sixLists = (entries: ReferenceEntry[] = []): ReferenceList[] =>
  (
    [
      ['approved_remote_tools', 'Approved remote tools'],
      ['trusted_domains', 'Trusted domains'],
      ['breached_accounts', 'Breached accounts'],
      ['approved_changes', 'Approved changes'],
      ['maintenance_windows', 'Maintenance windows'],
      ['approved_registries', 'Approved registries'],
    ] as const
  ).map(([name, label]) =>
    makeList(name, {
      label,
      built_in: name === 'trusted_domains' ? ['microsoft.com', 'github.com'] : [],
      entries: entries.filter((e) => e.list_name === name),
    }),
  )
