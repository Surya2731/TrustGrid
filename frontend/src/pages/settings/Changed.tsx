import { Button } from '@/components/ui/Button'
import { Time } from '../incidents/parts'
import type { Clash } from './draft'

/** Somebody else saved while this person was typing: what is different now, and what to do. */
export function Changed({
  clashes,
  busy,
  onTake,
  onSave,
}: {
  clashes: Clash[]
  busy: boolean
  onTake: () => void
  onSave: () => void
}) {
  const both = clashes.some((clash) => clash.mine !== null)
  const title = 'Somebody else changed the settings'
  return (
    <section
      data-changed
      tabIndex={-1}
      aria-label={title}
      className="mt-4 rounded-lg border border-warn bg-warn-soft px-4 py-3 text-sm"
    >
      <h3 className="font-semibold">{title}</h3>
      <p className="mt-1">
        That was after you opened this page. What you typed is still here, and none of it is saved.
      </p>
      <ul className="my-2 list-disc space-y-1 pl-5 wrap-anywhere">
        {clashes.map(({ item, was, now, mine }) => (
          <li key={item.key}>
            <span className="font-medium">{item.label}</span>
            {item.updated_by && (
              <>
                , by {item.updated_by} on <Time value={item.updated_at} />
              </>
            )}
            . It was {was} and is now {now}.{' '}
            {mine === null ? 'You did not change it.' : `You typed ${mine || 'nothing'}.`}
          </li>
        ))}
      </ul>
      <div className="flex flex-wrap gap-2">
        {both && <Button onClick={() => !busy && onTake()}>Take the new values</Button>}
        <Button variant="primary" aria-disabled={busy} onClick={() => !busy && onSave()}>
          {busy ? 'Saving…' : both ? 'Save mine on top' : 'Save my changes too'}
        </Button>
      </div>
    </section>
  )
}
