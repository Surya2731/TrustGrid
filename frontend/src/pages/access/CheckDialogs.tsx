import { useState } from 'react'
import { useCompleteVerification, usePerformVerified, useStartVerification } from '@/api/access'
import type { Verification } from '@/api/access'
import { useOrganization } from '@/auth/OrganizationProvider'
import { Dialog } from '@/components/ui/Dialog'
import { SelectField, TextField } from '@/components/ui/Field'
import { TextArea } from '../incidents/parts'
import { Choices, Form } from './form'
import { CHANNEL, CHANNELS, CHANNEL_IN_TEXT, REQUEST } from './text'
import type { Channel } from './text'

interface Common {
  onClose: () => void
  onDone: (message: string) => void
  returnFocus: () => HTMLElement | null
}
const REQUESTS = Object.keys(REQUEST) as Verification['request_type'][]
const NO_SECRETS =
  'Write no passwords, codes or keys here: everyone who opens this page can read it.'

export function StartDialog({ onClose, onDone, returnFocus }: Common) {
  const { selectedId } = useOrganization()
  const [type, setType] = useState<Verification['request_type']>('password_reset')
  const [subject, setSubject] = useState('')
  const [via, setVia] = useState<Channel | null>(null)
  const [note, setNote] = useState('')
  const start = useStartVerification(selectedId ?? undefined)
  return (
    <Dialog
      open
      onOpenChange={(open) => !open && onClose()}
      title="Start a second-channel check"
      description="Before doing what was asked, reach the person another way. Use contact details you already had, never the ones in the request."
      returnFocus={returnFocus}
    >
      <Form
        submit="Start the check"
        busy={start.isPending}
        error={start.error}
        valid={via !== null && subject.trim() !== ''}
        onCancel={onClose}
        onSubmit={() =>
          via &&
          start.mutate(
            {
              request_type: type,
              subject: subject.trim(),
              requested_via: via,
              note: note.trim() || undefined,
            },
            {
              onSuccess: () =>
                onDone(
                  'The check was started. Do nothing that was asked for until it is verified.',
                ),
            },
          )
        }
      >
        {(tried) => (
          <>
            <SelectField
              label="What was asked for"
              value={type}
              onChange={(e) => setType(e.target.value as Verification['request_type'])}
            >
              {REQUESTS.map((r) => (
                <option key={r} value={r}>
                  {REQUEST[r]}
                </option>
              ))}
            </SelectField>
            <TextField
              label="For which account or person"
              maxLength={255}
              value={subject}
              error={tried && !subject.trim() ? 'Name the account or person.' : undefined}
              onChange={(e) => setSubject(e.target.value)}
            />
            <div>
              <SelectField
                label="How the request came in"
                value={via ?? ''}
                aria-invalid={tried && !via ? true : undefined}
                onChange={(e) => setVia((e.target.value || null) as Channel | null)}
              >
                <option value="">Choose…</option>
                {CHANNELS.map((c) => (
                  <option key={c} value={c}>
                    {CHANNEL[c]}
                  </option>
                ))}
              </SelectField>
              {tried && !via && (
                <p role="alert" className="mt-1 text-xs text-danger">
                  Say how the request came in.
                </p>
              )}
            </div>
            <TextArea
              label="Note (optional)"
              maxLength={500}
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
            <p className="text-xs text-muted">{NO_SECRETS}</p>
          </>
        )}
      </Form>
    </Dialog>
  )
}

export function ResultDialog({
  item,
  onClose,
  onDone,
  returnFocus,
}: Common & { item: Verification }) {
  const [channel, setChannel] = useState<Channel | null>(null)
  const [passed, setPassed] = useState<'yes' | 'no' | null>(null)
  const [evidence, setEvidence] = useState('')
  const complete = useCompleteVerification()
  const via = CHANNEL_IN_TEXT[item.requested_via] ?? item.requested_via
  return (
    <Dialog
      open
      onOpenChange={(open) => !open && onClose()}
      title={`Result of the check for ${item.subject}`}
      description={`${REQUEST[item.request_type] ?? item.request_type}.`}
      returnFocus={returnFocus}
    >
      <Form
        submit="Save the result"
        busy={complete.isPending}
        error={complete.error}
        valid={channel !== null && passed !== null && evidence.trim() !== ''}
        onCancel={onClose}
        onSubmit={() =>
          channel &&
          complete.mutate(
            { item, json: { channel, passed: passed === 'yes', evidence: evidence.trim() } },
            {
              onSuccess: () =>
                onDone(
                  passed === 'yes'
                    ? 'The request is verified.'
                    : 'The request was not confirmed. Do not do what was asked.',
                ),
            },
          )
        }
      >
        {(tried) => (
          <>
            <p className="rounded-md bg-info-soft px-3 py-2 text-info">
              The request came by {via}, so {via} is not offered: whoever sent it may control that
              channel, and would only confirm their own request.
            </p>
            <Choices
              legend="Which channel did you use?"
              options={CHANNELS.filter((c) => c !== item.requested_via).map((c) => ({
                value: c,
                label: CHANNEL[c],
              }))}
              value={channel}
              error={tried && !channel && 'Choose the channel you used.'}
              onChange={setChannel}
            />
            <Choices
              legend="What was the result?"
              options={[
                { value: 'yes', label: 'Confirmed: the person did ask for this' },
                { value: 'no', label: 'Not confirmed, or you are not sure' },
              ]}
              value={passed}
              error={tried && !passed && 'Say what the result was.'}
              onChange={setPassed}
            />
            <div>
              <TextArea
                label="What was checked"
                required
                maxLength={500}
                value={evidence}
                error={tried && !evidence.trim() ? 'Say what was checked.' : undefined}
                onChange={(e) => setEvidence(e.target.value)}
              />
              <p className="mt-1 text-xs text-muted">{NO_SECRETS}</p>
            </div>
          </>
        )}
      </Form>
    </Dialog>
  )
}

export function PerformDialog({
  item,
  onClose,
  onDone,
  returnFocus,
}: Common & { item: Verification }) {
  const perform = usePerformVerified()
  return (
    <Dialog
      open
      onOpenChange={(open) => !open && onClose()}
      title="Do what was asked?"
      description="This can be done once. To do it again, start a new check."
      returnFocus={returnFocus}
    >
      <Form
        submit="Do it now"
        busy={perform.isPending}
        error={perform.error}
        valid
        onCancel={onClose}
        onSubmit={() =>
          perform.mutate(item, {
            onSuccess: () => onDone(`Done on simulated systems: ${item.action}.`),
          })
        }
      >
        {() => (
          <>
            <p className="font-medium wrap-anywhere">{item.action}</p>
            <p>It acts on simulated systems only. No real account or device is changed.</p>
          </>
        )}
      </Form>
    </Dialog>
  )
}
