// Problem coverage, settings, rules and the guided demo: types from the API's own document, and the
// calls those pages make.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ApiError, api } from './client'
import type { components } from './schema'

type S = components['schemas']

export type ProblemCoverageBoard = S['ProblemCoverageBoard']
export type ProblemCoverage = S['ProblemCoverage']
export type BuildStatus = ProblemCoverage['status']
export type SettingsView = S['SettingsView']
export type SettingItem = S['SettingItem']
export type SettingValue = SettingItem['value']
export type RuleList = S['RuleList']
export type Rule = S['RuleOut']
export type RulePatch = Partial<S['RulePatch']>
export type DemoState = S['DemoState']
export type DemoRun = S['DemoRun']

export const useProblemCoverage = () =>
  useQuery({
    queryKey: ['coverage-problems'],
    queryFn: ({ signal }) => api<ProblemCoverageBoard>('/coverage/problems', { signal }),
  })

/** Only for people who may change them: the server refuses everybody else. */
export const useSettings = (allowed: boolean) =>
  useQuery({
    queryKey: ['settings'],
    queryFn: ({ signal }) => api<SettingsView>('/settings', { signal }),
    enabled: allowed,
  })

/** Somebody else saved the settings since they were read. */
export const isChanged = (error: unknown): boolean =>
  error instanceof ApiError && error.code === 'settings_changed'

/** Null goes back to the default. Limits decide what counts as a finding, so every other page is
 *  read again. `version` is the one the person was looking at: when somebody else saved since, the
 *  server refuses, and the settings are read again before the refusal is passed on. */
export const useSaveSettings = () => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (json: S['SettingsUpdate']) =>
      api<SettingsView>('/settings', { method: 'PUT', json }),
    onSuccess: (view) => {
      queryClient.setQueryData(['settings'], view)
      void queryClient.invalidateQueries({ predicate: (q) => q.queryKey[0] !== 'settings' })
    },
    onError: (error) =>
      isChanged(error) ? queryClient.invalidateQueries({ queryKey: ['settings'] }) : undefined,
  })
}

export const useRules = () =>
  useQuery({
    queryKey: ['rules'],
    queryFn: ({ signal }) => api<RuleList>('/rules', { signal }),
  })

export const useChangeRule = (id: string) => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (json: RulePatch) =>
      api<Rule>(`/rules/${encodeURIComponent(id)}`, { method: 'PATCH', json }),
    onSuccess: (rule) =>
      queryClient.setQueryData<RuleList>(
        ['rules'],
        (list) => list && { ...list, items: list.items.map((r) => (r.id === rule.id ? rule : r)) },
      ),
    // A rule that is off is a hole in the coverage, which other pages show.
    onSettled: () =>
      queryClient.invalidateQueries({
        predicate: ({ queryKey: [key] }) => key === 'rules' || key === 'coverage-attack',
      }),
  })
}

// The demo has an organization of its own, so none is named: whichever one is chosen at the top has
// nothing to do with it.
const ANY = { organization: '' }

export const useDemoState = () =>
  useQuery({
    queryKey: ['demo'],
    queryFn: ({ signal }) => api<DemoState>('/demo', { signal, ...ANY }),
  })

/** Both add or remove events, alerts and incidents, and the organization itself, so everything is
 *  read again. Also after a refusal: then the screen was out of date. */
export const useStartDemo = () => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (scenario_id: string) =>
      api<DemoRun>('/demo/start', { method: 'POST', json: { scenario_id }, ...ANY }),
    // Not waited for: the walkthrough needs nothing of it.
    onSettled: () => void queryClient.invalidateQueries(),
  })
}
/** `onDone` runs before anything is read again. Afterwards would be too late: when the organization
 *  that went away was the one being looked at, reading the list again takes the page down, and a
 *  callback that belongs to the page goes with it. */
export const useResetDemo = (onDone: () => void) => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: () => api<DemoState>('/demo/reset', { method: 'POST', ...ANY }),
    onSuccess: (state) => {
      queryClient.setQueryData(['demo'], state)
      onDone()
    },
    onSettled: () => void queryClient.invalidateQueries(),
  })
}
