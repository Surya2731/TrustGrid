import * as RadixDialog from '@radix-ui/react-dialog'
import { X } from 'lucide-react'
import { useRef } from 'react'
import type { ReactNode } from 'react'
import { cn } from '@/lib/cn'

interface Props {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: string
  description?: string
  children: ReactNode
  /** A side panel (the identity drawer) instead of a centred dialog. */
  side?: boolean
  /** Where focus goes on closing. Left out: back to what had it when the dialog opened. */
  returnFocus?: () => HTMLElement | null | undefined
}

export function Dialog({
  open,
  onOpenChange,
  title,
  description,
  children,
  side,
  returnFocus,
}: Props) {
  // Our dialogs are opened by state, not by a Radix trigger, so Radix does not know what to give
  // focus back to: remember it, or the keyboard user is sent to the top of the page.
  const opener = useRef<Element | null>(null)
  return (
    <RadixDialog.Root open={open} onOpenChange={onOpenChange}>
      <RadixDialog.Portal>
        <RadixDialog.Overlay className="fixed inset-0 z-40 bg-black/50" />
        <RadixDialog.Content
          aria-describedby={description ? undefined : undefined}
          onOpenAutoFocus={() => {
            opener.current = document.activeElement
          }}
          onCloseAutoFocus={(event) => {
            const from = opener.current
            const usable = from instanceof HTMLElement && from !== document.body && from.isConnected
            const back = returnFocus?.() ?? (usable ? from : null)
            if (!back) return
            event.preventDefault()
            back.focus()
          }}
          className={cn(
            'fixed z-50 overflow-y-auto bg-surface text-text shadow-xl focus:outline-none',
            side
              ? 'right-0 top-0 h-full w-full max-w-xl border-l border-border'
              : 'left-1/2 top-1/2 max-h-[90vh] w-[calc(100%-2rem)] max-w-lg -translate-x-1/2 -translate-y-1/2 rounded-lg border border-border',
          )}
        >
          <div className="flex items-start justify-between gap-4 border-b border-border px-5 py-4">
            <div className="min-w-0 wrap-anywhere">
              <RadixDialog.Title className="text-base font-semibold">{title}</RadixDialog.Title>
              {description ? (
                <RadixDialog.Description className="mt-1 text-sm text-muted">
                  {description}
                </RadixDialog.Description>
              ) : (
                <RadixDialog.Description className="sr-only">{title}</RadixDialog.Description>
              )}
            </div>
            <RadixDialog.Close
              aria-label="Close"
              className="rounded-md p-1 text-muted hover:bg-surface-2 hover:text-text"
            >
              <X size={18} aria-hidden />
            </RadixDialog.Close>
          </div>
          <div className="px-5 py-4">{children}</div>
        </RadixDialog.Content>
      </RadixDialog.Portal>
    </RadixDialog.Root>
  )
}
