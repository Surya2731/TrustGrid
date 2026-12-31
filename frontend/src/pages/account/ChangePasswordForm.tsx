import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import type { FormEvent } from 'react'
import { api, messageOf } from '@/api/client'
import { Button } from '@/components/ui/Button'
import { TextField } from '@/components/ui/Field'

export function ChangePasswordForm({ onDone }: { onDone: () => void }) {
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [again, setAgain] = useState('')
  const mismatch = again !== '' && next !== again
  const change = useMutation({
    mutationFn: () =>
      api<void>('/auth/password', {
        method: 'POST',
        json: { current_password: current, new_password: next },
      }),
    onSuccess: () => {
      setCurrent('')
      setNext('')
      setAgain('')
      onDone()
    },
  })
  const submit = (event: FormEvent) => {
    event.preventDefault()
    if (!mismatch) change.mutate()
  }
  return (
    <form onSubmit={submit} className="max-w-sm space-y-3" noValidate>
      <TextField
        label="Current password"
        type="password"
        autoComplete="current-password"
        value={current}
        onChange={(e) => setCurrent(e.target.value)}
      />
      <TextField
        label="New password"
        type="password"
        autoComplete="new-password"
        hint="At least 12 characters. A long phrase is easier to remember than a short mix."
        value={next}
        onChange={(e) => setNext(e.target.value)}
      />
      <TextField
        label="Repeat the new password"
        type="password"
        autoComplete="new-password"
        value={again}
        error={mismatch ? 'The two passwords differ' : undefined}
        onChange={(e) => setAgain(e.target.value)}
      />
      {change.isError && (
        <p role="alert" className="text-sm text-danger">
          {messageOf(change.error)}
        </p>
      )}
      <Button
        type="submit"
        variant="primary"
        disabled={change.isPending || !current || !next || mismatch || !again}
      >
        {change.isPending ? 'Changing…' : 'Change password'}
      </Button>
    </form>
  )
}
