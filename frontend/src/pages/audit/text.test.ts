import { makeEntry } from '@/test/audit'
import { readFileSync, readdirSync } from 'node:fs'
import { ACTIONS, AREAS, actorText, lineOf } from './text'

const line = (action: string, extra: Parameters<typeof makeEntry>[1] = {}) =>
  lineOf(makeEntry(1, { action, before: null, after: null, ...extra }))

describe('the line of an audit entry', () => {
  it.each([
    ['auth.login', { after: { mfa: true } }, 'Signed in: with a second factor'],
    [
      'auth.failed_attempt',
      { after: { reason: 'bad_password', locked: true } },
      'Sign-in refused: wrong password, and the account is now locked',
    ],
    [
      'user.created',
      { after: { email: 'ana@example.test', role: 'viewer' } },
      'Created a user: ana@example.test, viewer',
    ],
    [
      'user.updated',
      { before: { is_active: true }, after: { is_active: false } },
      'Changed a user: switched off',
    ],
    [
      'settings.updated',
      { before: { stale_days: 60, dormant_days: 9 }, after: { stale_days: 90, dormant_days: 9 } },
      'Changed the settings: stale days',
    ],
    [
      'rule.updated',
      { target_id: 'DR-009', before: { enabled: false }, after: { enabled: true } },
      'Changed a detection rule: DR-009, switched on',
    ],
    [
      'list.exported',
      { target_id: 'identities', after: { rows: 1238 } },
      'Exported a list: identities, 1,238 rows',
    ],
    [
      'playbook.run_approved',
      { after: { reference: 'RUN-0009', playbook: 'PB-003' } },
      'Approved a playbook run: RUN-0009, PB-003',
    ],
    [
      'incident.updated',
      { before: { status: 'open' }, after: { status: 'closed', title_changed: true } },
      'Changed an incident: status open → closed, title',
    ],
    ['collector.deleted', { before: { name: 'Okta' } }, 'Deleted a collector: Okta'],
    ['auth.logout', {}, 'Signed out'],
  ])('%s', (action, extra, text) => {
    expect(line(action, extra)).toBe(text)
  })

  it('has something to say about an action it does not know', () => {
    expect(line('moon_base.door_opened')).toBe('Moon base: door opened')
  })

  it('never fails on values of another kind than it expects', () => {
    for (const action of Object.keys(ACTIONS))
      for (const odd of [null, {}, { name: { a: 1 }, reason: 5, rows: 'x', email: [], status: {} }])
        expect(line(action, { before: odd, after: odd })).toMatch(/^[A-Z].*[^\s:,]$/)
  })

  it('names who did it, also when nobody was signed in', () => {
    const who = (role: string, email: string | null = null) => actorText({ id: null, email, role })
    expect(who('admin', 'admin@demo.test')).toBe('admin@demo.test')
    expect(who('system')).toBe('TRUSTGRID itself')
    expect(who('anonymous')).toBe('Somebody not signed in')
  })
})

it('has words for every action that the server writes', () => {
  // Read from the server's own code, so an action added there is noticed here.
  const root = '../backend/src/trustgrid'
  const code = readdirSync(root, { recursive: true, encoding: 'utf8' })
    .filter((name) => name.endsWith('.py') && !name.includes('permissions'))
    .map((name) => readFileSync(`${root}/${name}`, 'utf8'))
    .join('\n')
  const written = new Set<string>()
  // record(session, "x.y", …), self._audit("x.y", …) and action="x.y"
  const call =
    /(?:record|audit|_saved)\(\s*(?:#[^\n]*\n\s*)?(?:[\w.]+,\s*){0,4}"([a-z_]+\.[a-z_]+)"|action="([a-z_]+\.[a-z_]+)"/g
  for (const m of code.matchAll(call)) written.add((m[1] ?? m[2])!)
  // The list of what each route must write holds the ones that a call picks at the last moment.
  for (const m of readFileSync(`${root}/audit/coverage.py`, 'utf8').matchAll(
    /"([a-z_]+\.[a-z_]+)"/g,
  ))
    written.add(m[1]!)
  expect(written.size).toBeGreaterThan(40)
  expect([...written].filter((action) => !(action in ACTIONS)).sort()).toEqual([])
})

it('sorts every action under one area', () => {
  const listed = AREAS.flatMap((area) => area.actions)
  expect([...listed].sort()).toEqual(Object.keys(ACTIONS).sort())
  for (const area of AREAS) for (const action of area.actions) expect(action).toContain('.')
})
