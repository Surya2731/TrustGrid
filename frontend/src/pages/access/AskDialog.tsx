import { useState } from 'react'
import { useAskElevation, useIdentitySearch } from '@/api/access'
import type { IdentityItem } from '@/api/types'
import { useOrganization } from '@/auth/OrganizationProvider'
import { Dialog } from '@/components/ui/Dialog'
import { SelectField, TextField } from '@/components/ui/Field'
import { Skeleton } from '@/components/ui/States'
import { Problem, SearchBox, TextArea } from '../incidents/parts'
import { durationText } from '../incidents/text'
import { Choices, Form } from './form'

const MINUTES = [15, 30, 60, 120, 240, 480, 1440] // the server takes 15 to 1440

function WhoGetsIt({
  chosen,
  error,
  onChoose,
}: {
  chosen: IdentityItem | null
  error: string | false
  onChoose: (identity: IdentityItem) => void
}) {
  const [search, setSearch] = useState('')
  const found = useIdentitySearch(search.trim())
  const items = found.data?.items ?? []
  return (
    <div>
      {/* Enter belongs to the search here: it must not send a request that is half filled in. */}
      <div onKeyDown={(e) => e.key === 'Enter' && e.preventDefault()}>
        <SearchBox
          label="Who gets it"
          placeholder="Name or account, two letters or more"
          maxLength={100}
          value={search}
          onSearch={setSearch}
        />
      </div>
      <div className="mt-2 rounded-md border border-border p-2">
        {search.trim().length < 2 ? (
          <Choices
            legend="Matching identities"
            options={[]}
            value={null}
            error={error}
            onChange={() => undefined}
          />
        ) : found.isPending ? (
          <Skeleton rows={2} label="Searching" />
        ) : found.isError ? (
          <Problem error={found.error} onRetry={() => void found.refetch()} />
        ) : (
          <>
            <Choices
              legend="Matching identities"
              options={items.map((i) => ({
                value: i.id,
                label: i.name,
                about: `${i.external_id} · ${i.source}${i.enabled ? '' : ' · switched off'}`,
              }))}
              value={chosen?.id ?? null}
              error={error}
              onChange={(id) => {
                const identity = items.find((i) => i.id === id)
                if (identity) onChoose(identity)
              }}
            />
            <p className="mt-1 text-xs text-muted">
              {items.length === 0
                ? 'Nobody matches.'
                : found.data.total > items.length &&
                  `${items.length} of ${found.data.total.toLocaleString()} shown. Type more to narrow it down.`}
            </p>
          </>
        )}
      </div>
      {/* The search can move on: what was chosen stays in sight. */}
      {chosen && (
        <p className="mt-1 wrap-anywhere">
          Chosen: <span className="font-medium">{chosen.name}</span> ({chosen.external_id})
        </p>
      )}
    </div>
  )
}

export function AskDialog({
  onClose,
  onAsked,
  returnFocus,
}: {
  onClose: () => void
  onAsked: (message: string) => void
  returnFocus: () => HTMLElement | null
}) {
  const { selectedId } = useOrganization()
  const [identity, setIdentity] = useState<IdentityItem | null>(null)
  const [role, setRole] = useState('')
  const [scope, setScope] = useState('')
  const [minutes, setMinutes] = useState(60)
  const [reason, setReason] = useState('')
  const ask = useAskElevation(selectedId ?? undefined)
  return (
    <Dialog
      open
      onOpenChange={(open) => !open && onClose()}
      title="Ask for temporary access"
      description="Someone else has to approve it. The time starts when they do, and the role is taken away when it ends."
      returnFocus={returnFocus}
    >
      <Form
        submit="Send the request"
        busy={ask.isPending}
        error={ask.error}
        valid={identity !== null && role.trim() !== '' && reason.trim() !== ''}
        onCancel={onClose}
        onSubmit={() =>
          identity &&
          ask.mutate(
            {
              identity_id: identity.id,
              role: role.trim(),
              scope: scope.trim() || '*',
              reason: reason.trim(),
              duration_minutes: minutes,
            },
            {
              onSuccess: () =>
                onAsked('The request was sent. Someone else has to approve it before it counts.'),
            },
          )
        }
      >
        {(tried) => (
          <>
            <WhoGetsIt
              chosen={identity}
              error={tried && !identity && 'Choose who gets the role.'}
              onChoose={setIdentity}
            />
            <TextField
              label="Role"
              hint="As the system names it, such as Global Administrator"
              maxLength={255}
              value={role}
              error={tried && !role.trim() ? 'Name the role.' : undefined}
              onChange={(e) => setRole(e.target.value)}
            />
            <TextField
              label="Only on (optional)"
              hint="One system or group. Left empty, the role holds everywhere."
              maxLength={255}
              value={scope}
              onChange={(e) => setScope(e.target.value)}
            />
            <SelectField
              label="For how long"
              value={minutes}
              onChange={(e) => setMinutes(Number(e.target.value))}
            >
              {MINUTES.map((m) => (
                <option key={m} value={m}>
                  {durationText(m)}
                </option>
              ))}
            </SelectField>
            <TextArea
              label="Why"
              required
              maxLength={500}
              value={reason}
              error={tried && !reason.trim() ? 'Say why it is needed.' : undefined}
              onChange={(e) => setReason(e.target.value)}
            />
          </>
        )}
      </Form>
    </Dialog>
  )
}
