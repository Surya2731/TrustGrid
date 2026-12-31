import { useEffect, useRef, useState } from 'react'
import { useTriageAlerts } from '@/api/incidents'
import type { BulkTriage, StoredAlert } from '@/api/incidents'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { pluralize } from '@/lib/format'
import { ReasonForm, Refused } from '../incidents/parts'
import { labelOf } from './text'

export interface Triaged {
  status: BulkTriage['status']
  changed: number
  /** By name: the rows may have left the list by now. */
  unchanged: { id: string; name: string; reason: string }[]
}
const nameOf = (a: StoredAlert) => `${a.rule_name}, ${labelOf(a)}`

/** Judges every ticked alert together. All of them belong to one organization. */
export function Triage({
  chosen,
  blocked,
  onDone,
}: {
  chosen: StoredAlert[]
  blocked: boolean
  onDone: (result: Triaged) => void
}) {
  const triage = useTriageAlerts(chosen[0]!.organization_id)
  const [dismissing, setDismissing] = useState(false)
  const many = pluralize(chosen.length, 'alert')
  const send = (json: Omit<BulkTriage, 'ids'>) =>
    triage.mutate(
      { ids: chosen.map((a) => a.id), ...json },
      {
        onSuccess: ({ changed, unchanged }) => {
          onDone({
            status: json.status,
            changed: changed.length,
            unchanged: unchanged.map(({ id, reason }) => {
              const alert = chosen.find((a) => a.id === id)
              return { id, reason, name: alert ? nameOf(alert) : id }
            }),
          })
        },
      },
    )
  return (
    <>
      <Button
        disabled={blocked || triage.isPending}
        onClick={() => {
          triage.reset()
          send({ status: 'acknowledged' })
        }}
      >
        Acknowledge {many}
      </Button>
      <Button
        disabled={blocked || triage.isPending}
        onClick={() => {
          triage.reset()
          setDismissing(true)
        }}
      >
        Dismiss {many}
      </Button>
      {triage.isError && !dismissing && (
        <div className="basis-full">
          <Refused error={triage.error} />
        </div>
      )}
      {dismissing && (
        <Dialog
          open
          onOpenChange={(open) => !open && setDismissing(false)}
          title={`Dismiss ${many}?`}
          description="A dismissed alert is judged to be harmless. Each can be reopened on its own."
        >
          <div className="space-y-3 text-sm">
            <ul
              aria-label="Will be dismissed"
              tabIndex={0}
              className="max-h-48 list-disc overflow-y-auto pl-5"
            >
              {chosen.map((a) => (
                <li key={a.id} className="wrap-anywhere">
                  {nameOf(a)}
                </li>
              ))}
            </ul>
            {triage.isError && <Refused error={triage.error} />}
            <ReasonForm
              label="Why are they dismissed?"
              missing="Give a reason, so others know why they were dismissed."
              submit={`Dismiss ${many}`}
              maxLength={500}
              busy={triage.isPending}
              onSubmit={(reason) => send({ status: 'dismissed', reason })}
              onCancel={() => setDismissing(false)}
            />
          </div>
        </Dialog>
      )}
    </>
  )
}

/** What came of it. Takes the focus: the buttons that were pressed went with the selection. */
export function TriageResult({ result }: { result: Triaged }) {
  const box = useRef<HTMLDivElement>(null)
  // After the dialog has closed, which gives the focus back to a button that is gone.
  useEffect(() => {
    const timer = setTimeout(() => box.current?.focus())
    return () => clearTimeout(timer)
  }, [result])
  return (
    <div
      ref={box}
      role="status"
      aria-label="Result"
      tabIndex={-1}
      className="wrap-anywhere mb-4 rounded-md bg-info-soft px-3 py-2 text-sm text-info"
    >
      <p className="font-medium">
        {result.changed === 0 ? 'No alert was' : pluralize(result.changed, 'alert')} {result.status}
        .{result.unchanged.length > 0 && ' Not changed:'}
      </p>
      {result.unchanged.length > 0 && (
        <ul aria-label="Not changed" className="mt-1 list-disc pl-5">
          {result.unchanged.map((a) => (
            <li key={a.id}>
              {a.name}: {a.reason}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
