import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useRef, useState } from 'react'
import { api } from '@/api/client'
import type { DeletedCount } from '@/api/exposure'
import { useAuth } from '@/auth/AuthProvider'
import { useOrganization } from '@/auth/OrganizationProvider'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { TextField } from '@/components/ui/Field'
import { Refused } from '../incidents/parts'

/** Deletes every record of one kind in one organization, once its name has been typed. */
export function DeleteRecords({
  path,
  queries,
  button,
  what,
  offered,
  count,
  countText,
  warning,
  onOpen,
}: {
  path: string
  /** What to read again afterwards. */
  queries: string[]
  button: string
  /** "device list": in "to delete its device list". */
  what: string
  /** False when there is nothing to delete. */
  offered: boolean
  /** All of them, whatever is filtered on the page. Undefined while it is not known. */
  count: number | undefined
  countText: (count: number) => string
  warning: string
  onOpen?: () => void
}) {
  const { can } = useAuth()
  const { isStaff, selectedId, selectedName, organizations } = useOrganization()
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(false)
  const [typed, setTyped] = useState('')
  const [done, setDone] = useState('')
  const box = useRef<HTMLDivElement>(null)
  const only = organizations.length === 1 ? organizations[0] : undefined
  const name = !isStaff || selectedId ? selectedName : (only?.name ?? '')
  const remove = useMutation({
    mutationFn: () =>
      api<DeletedCount>(path, { method: 'DELETE', organization: selectedId ?? only?.id }),
    onSuccess: async ({ deleted }) => {
      setDone(`${countText(deleted)} of ${name} ${deleted === 1 ? 'was' : 'were'} deleted.`)
      await Promise.all(queries.map((key) => queryClient.invalidateQueries({ queryKey: [key] })))
      close()
    },
  })
  const close = () => {
    setOpen(false)
    setTyped('')
    remove.reset()
  }
  if (!can('datasets.purge')) return null
  return (
    <div ref={box} tabIndex={-1} className="mt-6 text-sm focus:outline-none">
      {done && (
        <p role="status" className="mb-3 rounded-md bg-info-soft px-3 py-2 text-info wrap-anywhere">
          {done}
        </p>
      )}
      {offered &&
        (name ? (
          <Button
            onClick={() => {
              setDone('')
              setOpen(true)
              onOpen?.()
            }}
          >
            {button}
          </Button>
        ) : (
          organizations.length > 1 && (
            <p className="text-muted">Choose an organization at the top to delete its {what}.</p>
          )
        ))}
      <Dialog
        open={open}
        onOpenChange={(next) => !next && close()}
        title="Delete these records?"
        description={`This cannot be undone. ${warning}`}
        returnFocus={() => (done ? box.current : null)}
      >
        <form
          className="text-sm"
          onSubmit={(e) => {
            e.preventDefault()
            if (typed === name && count && !remove.isPending) remove.mutate()
          }}
        >
          <p className="mb-3 wrap-anywhere">
            Deleting{' '}
            <strong>
              {count === undefined ? 'all records' : countText(count)} of {name}
            </strong>
            . Type <code>{name}</code> to confirm.
          </p>
          <TextField
            label="Confirmation"
            autoComplete="off"
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
          />
          {remove.isError && (
            <div className="mt-2">
              <Refused error={remove.error} />
            </div>
          )}
          <div className="mt-4 flex justify-end gap-2">
            <Button onClick={close}>Cancel</Button>
            <Button
              type="submit"
              variant="danger"
              // Not before the number is known: it is part of what is confirmed.
              disabled={typed !== name || !count || remove.isPending}
            >
              Delete
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  )
}
