import { useEffect, useRef, useState } from 'react'
import { isChanged, useSaveSettings, useSettings } from '@/api/platform'
import type { SettingItem, SettingsView } from '@/api/platform'
import { Button } from '@/components/ui/Button'
import { Card } from '@/components/ui/Card'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { pluralize } from '@/lib/format'
import { Problem, Refused, ZoneNote } from '../incidents/parts'
import { Changed } from './Changed'
import { Setting } from './Setting'
import { changeOf, clashes, refusals } from './draft'
import type { Draft, SetDraft } from './draft'

const GROUPS: [SettingItem['group'], string][] = [
  ['identity', 'Identity'],
  ['keys', 'Keys'],
  ['integrations', 'Connected apps'],
  ['detection', 'Detection'],
  ['response', 'Response'],
]

interface Props {
  draft: Draft
  /** The settings that what is typed was typed over. */
  seen?: SettingsView
  onDraft: SetDraft
}

function Form({ view, draft, seen = view, onDraft }: Props & { view: SettingsView }) {
  const { items } = view
  const save = useSaveSettings()
  const [tried, setTried] = useState(false)
  // What the server refused, until that field is changed.
  const [refused, setRefused] = useState<Record<string, string>>({})
  const [said, setSaid] = useState('')
  const [look, setLook] = useState(0)
  const form = useRef<HTMLFormElement>(null)
  const status = useRef<HTMLParagraphElement>(null)
  const changes = items.flatMap((item) => {
    const change = changeOf(item, draft)
    return change ? [{ key: item.key, ...change }] : []
  })
  const errorOf = (key: string) =>
    (tried ? changes.find((c) => c.key === key)?.error : undefined) ?? refused[key]
  const wrong = items.some((item) => errorOf(item.key))

  const others = changes.length > 0 ? clashes(seen, view, draft) : []

  useEffect(() => {
    if (look)
      form.current?.querySelector<HTMLElement>('[aria-invalid="true"], [data-changed]')?.focus()
  }, [look, others.length])

  const change = (key: string, typed: string | null | undefined) => {
    const next = { ...draft }
    if (typed === undefined) delete next[key]
    else next[key] = typed
    onDraft(next, seen)
    setRefused(({ [key]: _, ...others }) => others)
    setSaid('')
    save.reset()
  }
  // The buttons of the bar go away, so the keyboard is taken to the line that says what happened.
  const done = (text: string) => {
    onDraft({})
    setTried(false)
    setRefused({})
    setSaid(text)
    status.current?.focus()
  }
  /** Over the settings that are on the page. When others saved meanwhile, only after a choice. */
  const submit = (over: SettingsView) => {
    if (save.isPending || changes.length === 0) return
    setSaid('')
    setRefused({})
    if (changes.some((c) => c.error)) {
      setTried(true)
      setLook(look + 1)
      return
    }
    if (over !== seen) onDraft(draft, over)
    const values = Object.fromEntries(changes.map((c) => [c.key, c.value]))
    save.mutate(
      { version: over.version, values },
      {
        onSuccess: () => done('Saved. In force now, for every organization.'),
        onError: (error) => {
          setRefused(refusals(error))
          setLook(look + 1)
        },
      },
    )
  }

  return (
    <form
      ref={form}
      noValidate
      aria-label="Thresholds and names"
      onSubmit={(e) => {
        e.preventDefault()
        // With no difference in any value there is nothing to choose.
        if (others.length === 0) submit(view)
        else setLook(look + 1)
      }}
    >
      <p className="mb-3 max-w-3xl text-sm text-muted">
        A change is in force at once, for every organization, and is recorded in the audit log.
        Secrets, outside calls and how far playbooks may go are set in the environment, not here.
      </p>
      <div className="space-y-4">
        {GROUPS.map(([group, title]) => {
          const own = items.filter((item) => item.group === group)
          return (
            own.length > 0 && (
              <Card key={group} title={title}>
                <div className="divide-y divide-border">
                  {own.map((item) => (
                    <Setting
                      key={item.key}
                      item={item}
                      draft={draft}
                      error={errorOf(item.key)}
                      busy={save.isPending}
                      onChange={(typed) => change(item.key, typed)}
                    />
                  ))}
                </div>
              </Card>
            )
          )
        })}
      </div>
      <ZoneNote className="mt-3" />
      {others.length > 0 && (
        <Changed
          clashes={others}
          busy={save.isPending}
          onSave={() => submit(view)}
          onTake={() => {
            const theirs = others.map((clash) => clash.item.key)
            onDraft(
              Object.fromEntries(Object.entries(draft).filter(([key]) => !theirs.includes(key))),
              view,
            )
            save.reset()
            setTried(false)
            setRefused({})
            setSaid('You have the new values. The rest of what you typed is still not saved.')
            status.current?.focus()
          }}
        />
      )}
      <div className="sticky bottom-0 z-10 mt-4 space-y-2 border-t border-border bg-bg py-3 text-sm">
        <div className="flex flex-wrap items-center gap-3">
          <p ref={status} role="status" tabIndex={-1} className="min-w-0 flex-1 focus:outline-none">
            {said ||
              (wrong
                ? 'Nothing was saved. Look at what is marked.'
                : changes.length > 0
                  ? pluralize(changes.length, 'unsaved change')
                  : 'No unsaved changes.')}
          </p>
          {changes.length > 0 && (
            <>
              <Button onClick={() => done('Your changes were thrown away.')}>Discard</Button>
              {others.length === 0 && (
                <Button type="submit" variant="primary" aria-disabled={save.isPending}>
                  {save.isPending ? 'Saving…' : 'Save changes'}
                </Button>
              )}
            </>
          )}
        </div>
        {save.isError &&
          !(isChanged(save.error) && others.length > 0) &&
          Object.keys(refused).every((key) => !items.some((i) => i.key === key)) && (
            <Refused error={save.error} />
          )}
      </div>
    </form>
  )
}

export function Values(props: Props) {
  const settings = useSettings(true)
  if (settings.isPending) return <Skeleton rows={8} label="Loading settings" />
  if (settings.isError)
    return <Problem error={settings.error} onRetry={() => void settings.refetch()} />
  if (settings.data.items.length === 0) return <EmptyState title="No settings to change here" />
  return <Form view={settings.data} {...props} />
}
