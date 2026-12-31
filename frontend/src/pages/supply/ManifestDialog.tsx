import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useId, useState } from 'react'
import { api } from '@/api/client'
import { isSupplyQuery } from '@/api/supply'
import type { ManifestReport } from '@/api/supply'
import { useOrganization } from '@/auth/OrganizationProvider'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { SelectField, TextField } from '@/components/ui/Field'
import { pluralize } from '@/lib/format'
import { Refused } from '../incidents/parts'
import { LinesLeftOut } from './parts'
import { KIND_LABEL } from './text'

const ACCEPTED = ['.txt', '.json']
const NAME_LIMIT = 120 // the server's own limit

function Report({
  report,
  onAnother,
  onOpen,
}: {
  report: ManifestReport
  onAnother: () => void
  onOpen: (id: string) => void
}) {
  const { project, problems } = report
  return (
    <div className="space-y-4 text-sm wrap-anywhere">
      <div role="status" className="rounded-md bg-ok-soft px-3 py-2 text-ok">
        <p className="font-medium">{project.name} was saved.</p>
        <p>
          {pluralize(project.packages, 'package')} read, {project.unpinned.toLocaleString()} not
          pinned, {pluralize(project.findings, 'finding')}.
          {report.replaced && ' It replaced the earlier list of this application.'}
        </p>
      </div>
      {!project.complete && (
        <p className="rounded-md bg-warn-soft px-3 py-2 text-warn">
          <span className="font-medium">This list is incomplete.</span> {project.incomplete_reason}
        </p>
      )}
      {problems.length > 0 && (
        <section aria-label="Lines left out">
          <h3 className="mb-2 font-semibold">Lines that were left out</h3>
          <p className="mb-2 text-muted">These are not checked, so read them before moving on.</p>
          <LinesLeftOut problems={problems} />
        </section>
      )}
      <div className="flex flex-wrap justify-end gap-2">
        <Button onClick={onAnother}>Send in another</Button>
        <Button variant="primary" onClick={() => onOpen(project.id)}>
          Open the application
        </Button>
      </div>
    </div>
  )
}

function ManifestForm({ onOpen }: { onOpen: (id: string) => void }) {
  const queryClient = useQueryClient()
  const { isStaff, selectedId, organizations } = useOrganization()
  const needsOrg = isStaff && !selectedId && organizations.length > 1
  const fileId = useId()
  const [name, setName] = useState('')
  const [owner, setOwner] = useState('')
  const [kind, setKind] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [fileError, setFileError] = useState<string | null>(null)
  const send = useMutation({
    mutationFn: (f: File) =>
      api<ManifestReport>('/supply/projects', {
        method: 'POST',
        query: {
          name: name.trim(),
          filename: f.name.slice(-NAME_LIMIT), // the end holds the extension
          kind: kind || undefined,
          owner: owner.trim() || undefined,
        },
        body: f,
        contentType: f.name.toLowerCase().endsWith('.json') ? 'application/json' : 'text/plain',
        organization: selectedId ?? undefined,
      }),
    onSuccess: () =>
      void queryClient.invalidateQueries({ predicate: (q) => isSupplyQuery(q.queryKey) }),
  })
  const choose = (picked: File | null) => {
    send.reset()
    const wrong = picked && !ACCEPTED.some((end) => picked.name.toLowerCase().endsWith(end))
    setFileError(wrong ? 'Only .txt and .json files can be sent in.' : null)
    setFile(wrong ? null : picked)
  }
  if (send.data)
    return (
      <Report
        report={send.data}
        onOpen={onOpen}
        onAnother={() => {
          send.reset()
          setName('')
          setOwner('')
          setKind('')
          setFile(null)
        }}
      />
    )
  return (
    <form
      noValidate
      className="space-y-3"
      onSubmit={(e) => {
        e.preventDefault()
        if (file) send.mutate(file)
      }}
    >
      <TextField
        label="Application name"
        hint="Sending in the same name again replaces its earlier list."
        maxLength={NAME_LIMIT}
        value={name}
        onChange={(e) => setName(e.target.value)}
      />
      <TextField
        label="Owner (optional)"
        hint="Who fixes it: a person or a team."
        maxLength={255}
        value={owner}
        onChange={(e) => setOwner(e.target.value)}
      />
      <div>
        <label htmlFor={fileId} className="mb-1 block text-sm font-medium">
          File
        </label>
        <input
          id={fileId}
          type="file"
          accept={ACCEPTED.join(',')}
          aria-invalid={fileError ? true : undefined}
          aria-describedby={`${fileId}-h`}
          onChange={(e) => choose(e.target.files?.[0] ?? null)}
          className="block w-full text-sm"
        />
        <p id={`${fileId}-h`} className="mt-1 text-xs text-muted">
          requirements.txt, package-lock.json, package.json or a CycloneDX file in JSON.
        </p>
        {fileError && (
          <p role="alert" className="mt-1 text-sm text-danger">
            {fileError}
          </p>
        )}
      </div>
      <SelectField label="Kind of file" value={kind} onChange={(e) => setKind(e.target.value)}>
        <option value="">Work it out from the file</option>
        {Object.entries(KIND_LABEL).map(([value, label]) => (
          <option key={value} value={value}>
            {label}
          </option>
        ))}
      </SelectField>
      {needsOrg && (
        <p role="alert" className="rounded-md bg-warn-soft px-3 py-2 text-sm text-warn">
          More than one organization exists. Close this and choose which one the application belongs
          to in the organization switcher first.
        </p>
      )}
      {send.isError && <Refused error={send.error} />}
      <div className="flex justify-end">
        <Button
          type="submit"
          variant="primary"
          disabled={!file || !name.trim() || send.isPending || needsOrg}
        >
          {send.isPending ? 'Reading the file…' : 'Send in'}
        </Button>
      </div>
    </form>
  )
}

export function ManifestDialog({
  open,
  onClose,
  onOpenProject,
}: {
  open: boolean
  onClose: () => void
  onOpenProject: (id: string) => void
}) {
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => !o && onClose()}
      title="Send in a dependency list"
      description="The packages it names are compared with the advisories held here. Nothing leaves this machine."
    >
      <ManifestForm onOpen={onOpenProject} />
    </Dialog>
  )
}
