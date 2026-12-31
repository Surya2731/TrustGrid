import { useEffect, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'

/** Asks before unsaved changes are lost: when the browser tab is closed or loaded again, and when a
 *  link of the app is followed. */
export function LeaveGuard({ onLeave }: { onLeave: () => void }) {
  const navigate = useNavigate()
  const { pathname } = useLocation()
  const [target, setTarget] = useState<string | null>(null)

  useEffect(() => {
    const beforeUnload = (event: BeforeUnloadEvent) => event.preventDefault()
    // Our router cannot hold a navigation back, so the click is caught before the link sees it.
    const onClick = (event: MouseEvent) => {
      const link = event.target instanceof Element ? event.target.closest('a') : null
      if (!link || link.target || link.hasAttribute('download')) return
      if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey)
        return
      const url = new URL(link.href)
      if (url.origin !== window.location.origin || url.pathname === pathname) return
      event.preventDefault()
      setTarget(`${url.pathname}${url.search}${url.hash}`)
    }
    window.addEventListener('beforeunload', beforeUnload)
    document.addEventListener('click', onClick, true)
    return () => {
      window.removeEventListener('beforeunload', beforeUnload)
      document.removeEventListener('click', onClick, true)
    }
  }, [pathname])

  return (
    <Dialog
      open={target !== null}
      onOpenChange={(open) => !open && setTarget(null)}
      title="Leave without saving?"
    >
      <div className="space-y-3 text-sm">
        <p>You changed settings and did not save them. If you leave, those changes are lost.</p>
        <div className="flex flex-wrap gap-2">
          <Button variant="primary" onClick={() => setTarget(null)}>
            Stay
          </Button>
          <Button
            onClick={() => {
              onLeave()
              if (target) void navigate(target)
            }}
          >
            Leave without saving
          </Button>
        </div>
      </div>
    </Dialog>
  )
}
