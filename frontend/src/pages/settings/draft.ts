import { useQueryClient } from '@tanstack/react-query'
import type { QueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { ApiError } from '@/api/client'
import type { SettingItem, SettingValue, SettingsView } from '@/api/platform'
import { useAuth } from '@/auth/AuthProvider'

/** What was typed, by key. Null: back to the default. */
export type Draft = Record<string, string | null>

/** Lists that protect accounts: what the environment puts on them stays on them. */
const ONLY_ADDED = ['protected_accounts', 'break_glass_accounts']

const listOf = (value: SettingValue): string[] => (Array.isArray(value) ? value : [])
export const fixedNames = (item: SettingItem): string[] =>
  ONLY_ADDED.includes(item.key) ? listOf(item.default) : []

/** The text of the field for a value: the names that can be taken off, one on each line. */
const textOf = (item: SettingItem, value: SettingValue): string => {
  if (!Array.isArray(value)) return String(value)
  const fixed = fixedNames(item)
  return value.filter((name) => !fixed.includes(name)).join('\n')
}

export const shownText = (item: SettingItem, draft: Draft): string => {
  const typed = draft[item.key]
  if (typed === undefined) return textOf(item, item.value)
  return typed ?? textOf(item, item.default)
}

const namesIn = (item: SettingItem, text: string): string[] => {
  const seen = new Set<string>()
  return [...fixedNames(item), ...text.split('\n').map((line) => line.trim())].filter((name) => {
    const key = name.toLowerCase()
    return name !== '' && !seen.has(key) && seen.add(key)
  })
}

export const limitsText = ({ minimum, maximum }: SettingItem, joined: [string, string]): string => {
  const [low, high] = [minimum, maximum].map((n) => n?.toLocaleString('en-GB'))
  if (low && high) return `${joined[0]} ${low} ${joined[1]} ${high}`
  return low ? `at least ${low}` : high ? `at most ${high}` : ''
}

export interface Change {
  value: SettingValue | null
  error?: string
}

const read = (item: SettingItem, value: SettingValue): string => {
  if (typeof value === 'boolean') return value ? 'yes' : 'no'
  if (Array.isArray(value)) return value.join(', ') || 'no names'
  return `${value.toLocaleString('en-GB')}${item.unit ? ` ${item.unit}` : ''}`
}
export const defaultText = (item: SettingItem): string =>
  item.type === 'number'
    ? `Default ${read(item, item.default)}.`
    : `Default: ${Array.isArray(item.default) && item.default.length === 0 ? 'none' : read(item, item.default)}.`

/** What is to be saved for this setting, or undefined when that is what it is already. */
export const changeOf = (item: SettingItem, draft: Draft): Change | undefined => {
  const typed = draft[item.key]
  if (typed === undefined) return undefined
  if (typed === null) return item.changed ? { value: null } : undefined
  if (item.type === 'names') {
    const value = namesIn(item, typed)
    return JSON.stringify(value) === JSON.stringify(namesIn(item, textOf(item, item.value)))
      ? undefined
      : { value }
  }
  if (item.type === 'yes_no')
    return typed === String(item.value) ? undefined : { value: typed === 'true' }
  const text = typed.trim()
  if (text === String(item.value)) return undefined
  if (!/^-?\d+$/.test(text)) return { value: null, error: 'Must be a whole number.' }
  const value = Number(text)
  if (value < (item.minimum ?? -Infinity) || value > (item.maximum ?? Infinity))
    return { value, error: `Must be ${limitsText(item, ['between', 'and'])}.` }
  return { value }
}

export interface Clash {
  item: SettingItem
  was: string
  now: string
  /** What was typed for it here, or null when it was left alone. */
  mine: string | null
}

/** What somebody else saved since `seen`, the settings that were on the page when the typing began. */
export const clashes = (seen: SettingsView, now: SettingsView, draft: Draft): Clash[] => {
  if (seen.version === now.version) return []
  return now.items.flatMap((item) => {
    const old = seen.items.find((other) => other.key === item.key)
    if (!old || JSON.stringify(old.value) === JSON.stringify(item.value)) return []
    const change = changeOf(item, draft)
    const mine =
      change === undefined
        ? null
        : change.error
          ? (draft[item.key] ?? '')
          : read(item, change.value ?? item.default)
    return [{ item, was: read(item, old.value), now: read(item, item.value), mine }]
  })
}

/** Which setting each refusal is about, from the server's list of what was wrong. */
export const refusals = (error: unknown): Record<string, string> => {
  const found: Record<string, string> = {}
  if (!(error instanceof ApiError) || !Array.isArray(error.details)) return found
  for (const detail of error.details as { field?: unknown; message?: unknown }[]) {
    if (typeof detail?.field !== 'string' || typeof detail.message !== 'string') continue
    // Its own checks name the key alone; those on the shape of the request name where it stood.
    const key = /^(?:body\.values\.)?([a-z_]+)/.exec(detail.field)?.[1]
    if (key) found[key] = `${detail.message[0]?.toUpperCase()}${detail.message.slice(1)}`
  }
  return found
}

interface Kept {
  draft: Draft
  /** The settings as they were on the page when the typing began. The page reads them again by
   *  itself, and only this tells that somebody else changed them meanwhile. */
  seen?: SettingsView
}
const kept = new WeakMap<QueryClient, Kept & { user: string }>()
export type SetDraft = (draft: Draft, seen?: SettingsView) => void

/** The draft outlives the page. The Back button and the organization switcher take the page away
 *  without a chance to ask, so what was typed has to be there when the same person comes back. */
export const useDraft = (): [Kept, SetDraft] => {
  const queryClient = useQueryClient()
  const { user } = useAuth()
  const owner = user?.id ?? ''
  const [state, setState] = useState<Kept>(() => {
    const last = kept.get(queryClient)
    return last?.user === owner ? last : { draft: {} }
  })
  return [
    state,
    (draft, seen) => {
      const next = Object.keys(draft).length > 0 ? { draft, seen } : { draft }
      kept.set(queryClient, { user: owner, ...next })
      setState(next)
    },
  ]
}
