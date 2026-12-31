import { useId, useRef } from 'react'
import type { SettingItem } from '@/api/platform'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { cn } from '@/lib/cn'
import { Time } from '../incidents/parts'
import { Switch } from './Switch'
import { changeOf, defaultText, fixedNames, limitsText, shownText } from './draft'
import type { Draft } from './draft'

export function Setting({
  item,
  draft,
  error,
  busy,
  onChange,
}: {
  item: SettingItem
  draft: Draft
  error?: string
  /** While it is being saved, or what is typed meanwhile would be lost. */
  busy: boolean
  /** Undefined: as it was before anything was typed. Null: back to the default. */
  onChange: (typed: string | null | undefined) => void
}) {
  const id = useId()
  const box = useRef<HTMLDivElement>(null)
  const changed = changeOf(item, draft) !== undefined
  const toDefault = draft[item.key] === null
  const fixed = fixedNames(item)
  const limits = limitsText(item, ['from', 'to'])
  const field = {
    id,
    value: shownText(item, draft),
    readOnly: busy,
    'aria-invalid': error ? true : undefined,
    'aria-describedby': `${id}-about${error ? ` ${id}-error` : ''}`,
    onChange: (e: { target: { value: string } }) => onChange(e.target.value),
    className: cn(
      'rounded-md border bg-surface px-3 text-sm text-text',
      error ? 'border-danger' : 'border-border',
    ),
  }
  // Both buttons go away once they are pressed; the field is where the reader looks next.
  const press = (typed: null | undefined) => {
    onChange(typed)
    box.current?.querySelector<HTMLElement>('input, textarea, [role="switch"]')?.focus()
  }
  return (
    <div
      ref={box}
      data-setting={item.key}
      className="grid gap-x-6 gap-y-2 py-4 first:pt-0 last:pb-0 md:grid-cols-[1fr_18rem]"
    >
      <div className="wrap-anywhere min-w-0 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor={id} className="font-medium">
            {item.label}
          </label>
          {changed && <Badge tone="info">not saved</Badge>}
        </div>
        <div id={`${id}-about`} className="text-muted">
          <p>{item.description}</p>
          {fixed.length > 0 && <p>Always on it, from the environment: {fixed.join(', ')}.</p>}
          <p className="text-xs">
            {fixed.length === 0 && `${defaultText(item)} `}
            {limits && `${limits[0]?.toUpperCase()}${limits.slice(1)}.`}
            {item.type === 'names' && 'One name on each line.'}
          </p>
        </div>
        {item.changed && (
          <p className="text-xs text-muted">
            Changed by {item.updated_by ?? 'somebody'} on <Time value={item.updated_at} />
          </p>
        )}
      </div>
      <div className="min-w-0 space-y-1 text-sm">
        {item.type === 'names' ? (
          <textarea
            {...field}
            rows={3}
            spellCheck={false}
            className={cn(field.className, 'w-full py-2')}
          />
        ) : item.type === 'yes_no' ? (
          <div className="flex min-h-9 items-center gap-2">
            <Switch
              id={id}
              on={field.value === 'true'}
              busy={busy}
              describedBy={field['aria-describedby']}
              onSwitch={(on) => onChange(String(on))}
            />
            <span aria-hidden>{field.value === 'true' ? 'Yes' : 'No'}</span>
          </div>
        ) : (
          <div className="flex items-center gap-2">
            <input
              {...field}
              inputMode="numeric"
              autoComplete="off"
              className={cn(field.className, 'min-h-9 w-28 text-right tabular-nums')}
            />
            <span className="text-muted">{item.unit}</span>
          </div>
        )}
        {error && (
          <p id={`${id}-error`} className="wrap-anywhere text-xs text-danger">
            {error}
          </p>
        )}
        {toDefault && item.changed && (
          <p className="text-xs text-muted">Goes back to the default when you save.</p>
        )}
        {changed ? (
          <Button
            variant="ghost"
            className="px-2"
            aria-label={`Undo: ${item.label}`}
            onClick={() => press(undefined)}
          >
            Undo
          </Button>
        ) : (
          item.changed && (
            <Button
              variant="ghost"
              className="px-2"
              aria-label={`Back to the default: ${item.label}`}
              onClick={() => press(null)}
            >
              Back to the default
            </Button>
          )
        )}
      </div>
    </div>
  )
}
