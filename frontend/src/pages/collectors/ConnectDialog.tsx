import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import type { FormEvent } from 'react'
import { api, messageOf } from '@/api/client'
import { useCollectorPack } from '@/api/queries'
import type { CollectorDetail, Pack } from '@/api/types'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { SelectField, TextField } from '@/components/ui/Field'
import { formatDateTime } from '@/lib/format'
import { INTERVALS, everyText } from './text'

const SOURCE_NAME = /^[a-z0-9][a-z0-9_.-]{0,63}$/

/** What the pack's own sample log looks like once it is read, so you know what to expect. */
function SamplePreview({ packId }: { packId: string }) {
  const detail = useCollectorPack(packId)
  if (!detail.data) return null
  return (
    <details className="rounded-md border border-border px-3 py-2 text-sm">
      <summary className="cursor-pointer font-medium">What the events will look like</summary>
      <ul className="mt-2 space-y-1">
        {detail.data.sample_events.map((e, n) => (
          <li key={n} className="break-words text-xs">
            <span className="text-muted">{formatDateTime(e.ts)}</span> <strong>{e.actor}</strong>{' '}
            {e.action} ({e.outcome})
          </li>
        ))}
      </ul>
    </details>
  )
}

export function ConnectDialog({
  pack,
  outboundCalls,
  onClose,
  onConnected,
}: {
  pack: Pack
  outboundCalls: boolean
  onClose: () => void
  onConnected: (id: string) => void
}) {
  const queryClient = useQueryClient()
  const [name, setName] = useState(pack.name)
  const [source, setSource] = useState(pack.id)
  const [transport, setTransport] = useState<'folder' | 'api'>('folder')
  const [interval, setInterval] = useState(pack.interval_minutes)
  const [settings, setSettings] = useState<Record<string, string>>({})
  const [zone, setZone] = useState('UTC')
  const [credential, setCredential] = useState('')
  const live = transport === 'api' ? pack.api : null

  const connect = useMutation({
    mutationFn: () =>
      api<CollectorDetail>('/collectors', {
        method: 'POST',
        json: {
          pack_id: pack.id,
          name: name.trim(),
          source_id: source,
          transport,
          interval_minutes: interval,
          ...(live ? { settings, credential } : { time_zone: zone.trim() }),
        },
      }),
    onSuccess: (made) => {
      for (const key of ['collectors', 'collector-packs', 'source-health'])
        void queryClient.invalidateQueries({ queryKey: [key] })
      onConnected(made.id)
    },
    onSettled: () => setCredential(''), // never keep a credential longer than the attempt
  })
  const submit = (event: FormEvent) => {
    event.preventDefault()
    connect.mutate()
  }
  const goodSource = SOURCE_NAME.test(source)
  const ready =
    name.trim() !== '' &&
    goodSource &&
    (live !== null || zone.trim() !== '') &&
    (!live || (credential !== '' && live.settings.every((s) => settings[s.name]?.trim())))

  return (
    <Dialog
      open
      onOpenChange={(open) => !open && onClose()}
      title={`Connect ${pack.name}`}
      description={pack.summary}
    >
      <form onSubmit={submit} className="space-y-3" noValidate>
        <TextField label="Name" value={name} onChange={(e) => setName(e.target.value)} />
        <TextField
          label="Source name"
          value={source}
          onChange={(e) => setSource(e.target.value)}
          hint="Its events carry this name. Lower-case letters, digits, dots and dashes."
          error={goodSource ? undefined : 'Use lower-case letters, digits, dots and dashes.'}
        />
        {pack.api && (
          <SelectField
            label="How the logs arrive"
            value={transport}
            onChange={(e) => setTransport(e.target.value as 'folder' | 'api')}
          >
            <option value="folder">Files, uploaded or dropped in its inbox</option>
            <option value="api">Read from {pack.vendor}&apos;s API, read-only</option>
          </SelectField>
        )}
        {live ? (
          <>
            {!outboundCalls && (
              <p role="status" className="rounded-md bg-warn-soft px-3 py-2 text-sm text-warn">
                Outbound calls are switched off for this installation, so this collector stays
                blocked until whoever runs the server allows them.
              </p>
            )}
            {live.settings.map((s) => (
              <TextField
                key={s.name}
                label={s.label}
                placeholder={s.example}
                hint={s.help ?? undefined}
                value={settings[s.name] ?? ''}
                onChange={(e) => setSettings({ ...settings, [s.name]: e.target.value })}
              />
            ))}
            <TextField
              label={live.credential_label}
              type="password"
              autoComplete="off"
              value={credential}
              onChange={(e) => setCredential(e.target.value)}
              hint={live.credential_help}
            />
            <p className="text-xs text-muted">
              Needs only: {live.scopes.join(', ')}. Stored encrypted and never shown again. Contacts
              only {live.hosts.join(', ')}. The first run reads the last {live.first_days} days.
            </p>
          </>
        ) : (
          <div className="rounded-md bg-surface-2 px-3 py-2 text-sm">
            <p className="font-medium">Getting the logs out</p>
            <ol className="mt-1 list-decimal space-y-1 pl-5">
              {pack.how_to_export.map((step) => (
                <li key={step}>{step}</li>
              ))}
            </ol>
          </div>
        )}
        {!live && (
          <TextField
            label="Time zone of the logs"
            value={zone}
            onChange={(e) => setZone(e.target.value)}
            hint="Used only for lines that do not say. For example Asia/Kolkata."
          />
        )}
        <SelectField
          label="Check for new logs"
          value={interval}
          onChange={(e) => setInterval(Number(e.target.value))}
        >
          {[...new Set([...INTERVALS, pack.interval_minutes])]
            .sort((a, b) => a - b)
            .map((minutes) => (
              <option key={minutes} value={minutes}>
                {everyText(minutes)}
              </option>
            ))}
        </SelectField>
        <SamplePreview packId={pack.id} />
        {connect.isError && (
          <p role="alert" className="text-sm text-danger">
            {messageOf(connect.error)}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={!ready || connect.isPending}>
            Connect
          </Button>
        </div>
      </form>
    </Dialog>
  )
}
