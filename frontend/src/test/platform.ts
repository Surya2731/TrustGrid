import type {
  DemoRun,
  DemoState,
  ProblemCoverage,
  ProblemCoverageBoard,
  Rule,
  RuleList,
  SettingItem,
  SettingsView,
} from '@/api/platform'
import { makeReplay } from './detection'
import { uid } from './incidents'

type Feature = ProblemCoverage['features'][number]

const makeFeature = (n: number, extra: Partial<Feature> = {}): Feature => ({
  id: `TEL-${String(n).padStart(2, '0')}`,
  name: `Feature ${n}`,
  sprint: 'S4',
  status: 'done',
  tests: 3,
  tests_green: 3,
  ...extra,
})

/** Counts worked out from the features, the way the server does it. */
export const makeProblem = (n: number, features: Feature[]): ProblemCoverage => {
  const sum = (of: (f: Feature) => number) => features.reduce((total, f) => total + of(f), 0)
  const done = features.filter((f) => f.status === 'done').length
  return {
    id: `P${n}`,
    statement: `Problem number ${n}.`,
    pillar: 'Unified Telemetry',
    evidence: `What the report found about ${n}.`,
    status:
      done === features.length
        ? 'done'
        : features.every((f) => f.status === 'not_started')
          ? 'not_started'
          : 'in_progress',
    features,
    feature_count: features.length,
    features_done: done,
    tests: sum((f) => f.tests),
    tests_green: sum((f) => f.tests_green),
  }
}

export const NOTE =
  'Green means that our own tests pass, on synthetic data. It does not mean that every attack is found.'

/** The 17: the first is built, the second is under way, the third is not begun, and so on. */
export const makeBoard = (extra: Partial<ProblemCoverageBoard> = {}): ProblemCoverageBoard => ({
  items: Array.from({ length: 17 }, (_, i) => {
    const n = i + 1
    const later = makeFeature(n + 50, { status: 'not_started', tests: 4, tests_green: 0 })
    const begun = makeFeature(n + 70, { status: 'in_progress', tests: 5, tests_green: 2 })
    return makeProblem(
      n,
      [[makeFeature(n), makeFeature(n + 20)], [makeFeature(n), begun, later], [later]][i % 3]!,
    )
  }),
  as_of: '2026-12-25T12:00:00Z',
  note: NOTE,
  ...extra,
})

export const makeSetting = (key: string, extra: Partial<SettingItem> = {}): SettingItem => ({
  key,
  group: 'identity',
  label: key.replaceAll('_', ' '),
  description: `What ${key} decides.`,
  type: 'number',
  unit: 'days',
  value: 60,
  default: 60,
  minimum: 1,
  maximum: 3650,
  changed: false,
  updated_by: null,
  updated_at: null,
  ...extra,
})

const names = (key: string, value: string[], extra: Partial<SettingItem> = {}) =>
  makeSetting(key, {
    type: 'names',
    unit: null,
    minimum: null,
    maximum: null,
    value,
    default: value,
    ...extra,
  })

/** One of each kind: as delivered, changed, a list, and a list that the environment adds to. */
export const makeSettings = (): SettingsView => ({
  version: 'v1',
  items: [
    makeSetting('stale_days', {
      label: 'Stale account',
      description: 'An account that nobody has used for this long is shown as stale.',
    }),
    makeSetting('unused_permission_days', {
      label: 'Unused permission',
      value: 45,
      default: 90,
      changed: true,
      updated_by: 'root@demo.test',
      updated_at: '2026-12-01T09:00:00Z',
    }),
    names('generic_names', [], { label: 'Extra generic account names' }),
    makeSetting('alert_merge_minutes', {
      group: 'detection',
      label: 'Merge repeated alerts',
      unit: 'minutes',
      value: 10,
      default: 10,
      minimum: 0,
      maximum: 1440,
    }),
    makeSetting('second_person', {
      group: 'response',
      label: 'A second person must approve',
      description: 'Nobody can approve a playbook run they asked for themselves.',
      type: 'yes_no',
      unit: null,
      minimum: null,
      maximum: null,
      value: false,
      default: false,
    }),
    names('protected_accounts', ['svc-backup', 'payroll'], {
      group: 'response',
      label: 'Protected accounts',
      default: ['svc-backup'],
      changed: true,
      updated_by: 'root@demo.test',
      updated_at: '2026-12-02T09:00:00Z',
    }),
  ],
})

export const makeRule = (id: string, extra: Partial<Rule> = {}): Rule => ({
  id,
  name: `Rule ${id}`,
  description: `What ${id} looks for.`,
  technique: 'T1078',
  detection_id: id.replace(/[A-Z]$/, ''),
  severity: 'high',
  type: 'threshold',
  enabled: true,
  default_enabled: true,
  source: 'builtin',
  file: `${id}.yaml`,
  version: '1',
  params: {},
  defaults: {},
  tuned: false,
  problem: null,
  ...extra,
})

export const makeRules = (extra: Partial<RuleList> = {}): RuleList => ({
  items: [
    makeRule('DR-001', { name: 'Impossible travel login', type: 'sequence' }),
    makeRule('DR-007', {
      name: 'Brute force against one account',
      severity: 'medium',
      params: { threshold: 20, window: '5m' },
      defaults: { threshold: 10, window: '5m' },
      tuned: true,
    }),
    makeRule('DR-029', { name: 'Multi-surface chain', type: 'composite', severity: 'critical' }),
    makeRule('DR-030', { name: 'Dormant integration', type: 'first_seen', enabled: false }),
  ],
  problems: [],
  ...extra,
})

export const DEMO_ORG = 'org-demo'

export const makeDemoState = (extra: Partial<DemoState> = {}): DemoState => ({
  available: true,
  reason: null,
  organization_id: null,
  played: [],
  ...extra,
})

/** SC-01 with an alert at the minutes 0, 12.5, 30 and 45. */
export const makeDemoRun = (extra: Partial<DemoRun> = {}): DemoRun => ({
  state: makeDemoState({ organization_id: DEMO_ORG, played: ['SC-01'] }),
  organization_id: DEMO_ORG,
  incident_ids: [uid(1)],
  replay: makeReplay(),
  ...extra,
})
