import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { api, messageOf } from '@/api/client'
import type { UserDetail } from '@/api/types'
import { useSsoInfo } from '@/auth/useSsoInfo'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'

function Alert({ text }: { text: string }) {
  return (
    <p
      role="alert"
      className="wrap-anywhere rounded-md bg-danger-soft px-3 py-2 text-sm text-danger"
    >
      {text}
    </p>
  )
}

/** Forgets which person at the identity provider an account belongs to. Mounted while it is open. */
export function SsoLink({
  user,
  refusal,
  returnFocus,
  onRemoved,
  onClose,
}: {
  user: UserDetail
  /** Why the server would not reset the password, when that is what led here. */
  refusal?: string
  returnFocus: () => HTMLElement | null
  onRemoved: () => void
  onClose: () => void
}) {
  const queryClient = useQueryClient()
  const enforced = useSsoInfo()?.enforced === true
  const [asking, setAsking] = useState(refusal === undefined)
  const remove = useMutation({
    mutationFn: () => api<UserDetail>(`/users/${user.id}/remove-sso-link`, { method: 'POST' }),
    onSuccess: onRemoved,
    // After a refusal too: somebody else may have removed it already.
    onSettled: () => void queryClient.invalidateQueries({ queryKey: ['users'] }),
  })
  return (
    <Dialog
      open
      onOpenChange={(open) => !open && onClose()}
      title={asking ? 'Remove the single sign-on link?' : 'The password was not reset'}
      description={`For ${user.email}.`}
      returnFocus={returnFocus}
    >
      {asking ? (
        <div className="space-y-3 text-sm">
          <ul className="list-disc space-y-1 pl-5">
            <li>They are signed out everywhere at once.</li>
            <li>After that they need a password to sign in. Reset it next.</li>
            <li>
              An identity provider that does not confirm email addresses, such as Entra ID, cannot
              link this account again by itself.
            </li>
          </ul>
          {enforced && (
            <p className="rounded-md bg-warn-soft px-3 py-2 text-warn">
              Passwords are switched off here. Until they are linked again they cannot sign in,
              unless this is an emergency account.
            </p>
          )}
          {remove.isError && <Alert text={messageOf(remove.error)} />}
          <div className="flex flex-wrap justify-end gap-2">
            <Button onClick={onClose}>Cancel</Button>
            <Button variant="danger" disabled={remove.isPending} onClick={() => remove.mutate()}>
              {remove.isPending ? 'Removing…' : 'Remove the link'}
            </Button>
          </div>
        </div>
      ) : (
        <div className="space-y-3 text-sm">
          <Alert text={refusal ?? ''} />
          <p>
            If they should use a password here instead, remove the link first and then reset the
            password.
          </p>
          <div className="flex flex-wrap justify-end gap-2">
            <Button onClick={onClose}>Close</Button>
            <Button variant="primary" onClick={() => setAsking(true)}>
              Remove the single sign-on link…
            </Button>
          </div>
        </div>
      )}
    </Dialog>
  )
}
