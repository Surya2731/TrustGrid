import { useMutation } from '@tanstack/react-query'
import { Download } from 'lucide-react'
import QRCode from 'qrcode'
import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { api, messageOf } from '@/api/client'
import type { MfaSetup as Setup } from '@/api/types'
import { Button } from '@/components/ui/Button'
import { TextField } from '@/components/ui/Field'

const downloadCodes = (codes: string[]) => {
  const blob = new Blob([`TRUSTGRID recovery codes. Each works once.\n\n${codes.join('\n')}\n`], {
    type: 'text/plain',
  })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = 'trustgrid-recovery-codes.txt'
  link.click()
  URL.revokeObjectURL(url)
}

/** Turn on an authenticator app. The key and the recovery codes are shown once, here, and held
 *  only in this component's memory. */
export function MfaSetup({ onEnabled }: { onEnabled: () => void }) {
  const [setup, setSetup] = useState<Setup | null>(null)
  const [qr, setQr] = useState<string | null>(null)
  const [code, setCode] = useState('')
  const [saved, setSaved] = useState(false)
  const start = useMutation({
    mutationFn: () => api<Setup>('/auth/mfa/setup', { method: 'POST' }),
    onSuccess: setSetup,
  })
  const confirm = useMutation({
    mutationFn: () =>
      api<{ mfa_enabled: boolean }>('/auth/mfa/confirm', { method: 'POST', json: { code } }),
    onSuccess: () => {
      setSetup(null)
      setQr(null)
      onEnabled()
    },
  })

  useEffect(() => {
    if (!setup) return
    let live = true
    QRCode.toDataURL(setup.otpauth_uri, { margin: 1, width: 192 })
      .then((url) => live && setQr(url))
      .catch(() => live && setQr(null))
    return () => {
      live = false
    }
  }, [setup])

  if (!setup) {
    return (
      <div>
        <p className="mb-3 text-sm text-muted">
          A code from an authenticator app (Google Authenticator, 1Password, Authy…) will be asked
          for at every sign-in.
        </p>
        {start.isError && (
          <p role="alert" className="mb-2 text-sm text-danger">
            {messageOf(start.error)}
          </p>
        )}
        <Button variant="primary" onClick={() => start.mutate()} disabled={start.isPending}>
          Set up an authenticator app
        </Button>
      </div>
    )
  }

  const submit = (event: FormEvent) => {
    event.preventDefault()
    confirm.mutate()
  }
  return (
    <div className="space-y-5">
      <ol className="list-decimal space-y-4 pl-5 text-sm">
        <li>
          Scan this code with your app, or type the key in by hand. It is shown only now.
          <div className="mt-2 flex flex-wrap items-center gap-4">
            {qr && (
              <img src={qr} alt="QR code for the authenticator app" width={160} height={160} />
            )}
            <div>
              <div className="text-xs text-muted">Setup key</div>
              <code className="break-all rounded bg-surface-2 px-2 py-1 text-sm">
                {setup.secret}
              </code>
            </div>
          </div>
        </li>
        <li>
          Save your recovery codes. Each works once if you lose your phone. They are shown only now.
          <div className="mt-2 grid max-w-xs grid-cols-2 gap-1 rounded-md bg-surface-2 p-3 font-mono text-sm">
            {setup.recovery_codes.map((c) => (
              <span key={c}>{c}</span>
            ))}
          </div>
          <Button className="mt-2" onClick={() => downloadCodes(setup.recovery_codes)}>
            <Download size={14} aria-hidden /> Download recovery codes
          </Button>
          <label className="mt-2 flex items-center gap-2">
            <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />I
            have saved my recovery codes
          </label>
        </li>
        <li>
          Enter the 6-digit code your app now shows to turn it on.
          <form onSubmit={submit} className="mt-2 flex max-w-sm items-end gap-2">
            <TextField
              className="flex-1"
              label="Authentication code"
              inputMode="numeric"
              autoComplete="one-time-code"
              value={code}
              onChange={(e) => setCode(e.target.value)}
            />
            <Button type="submit" variant="primary" disabled={!saved || !code || confirm.isPending}>
              Turn on
            </Button>
          </form>
          {confirm.isError && (
            <p role="alert" className="mt-1 text-sm text-danger">
              {messageOf(confirm.error)}
            </p>
          )}
        </li>
      </ol>
    </div>
  )
}
