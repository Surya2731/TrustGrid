import { Copy } from 'lucide-react'
import { useState } from 'react'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'

/** A password that is shown once. Closing the dialog discards it; there is no way to see it again. */
export function OneTimePassword({
  email,
  password,
  onClose,
}: {
  email: string
  password: string | null
  onClose: () => void
}) {
  const [copied, setCopied] = useState(false)
  return (
    <Dialog
      open={password !== null}
      onOpenChange={(open) => {
        if (!open) {
          setCopied(false)
          onClose()
        }
      }}
      title="Temporary password"
      description="Shown once. Give it to the user safely: they must choose their own at first sign-in."
    >
      <p className="mb-2 text-sm">
        For <strong>{email}</strong>
      </p>
      <code
        className="block select-all rounded-md bg-surface-2 px-3 py-2 text-base"
        data-testid="temporary-password"
      >
        {password}
      </code>
      <div className="mt-4 flex justify-end gap-2">
        <Button
          onClick={() => {
            if (password) void navigator.clipboard?.writeText(password)
            setCopied(true)
          }}
        >
          <Copy size={14} aria-hidden /> {copied ? 'Copied' : 'Copy'}
        </Button>
        <Button variant="primary" onClick={onClose}>
          I have saved it
        </Button>
      </div>
    </Dialog>
  )
}
