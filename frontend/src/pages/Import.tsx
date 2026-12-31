import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { api, messageOf } from '@/api/client'
import type { ImportReport } from '@/api/types'
import { useOrganization } from '@/auth/OrganizationProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Card, PageHeader } from '@/components/ui/Card'
import { SelectField } from '@/components/ui/Field'
import { Table, Td, Th } from '@/components/ui/Table'
import { formatDateTime } from '@/lib/format'
import { LayoutHelp } from './imports/LayoutHelp'
import { readCsv } from './imports/csv'
import { LAYOUTS } from './imports/layouts'

const TYPES = [
  {
    value: 'identities',
    label: 'Identities (accounts)',
    formats: ['generic', 'active_directory', 'entra_id', 'aws_iam'],
  },
  { value: 'permissions', label: 'Permissions', formats: ['generic'] },
  { value: 'roles', label: 'Administrator roles', formats: ['generic'] },
  { value: 'credentials', label: 'Keys, tokens and certificates', formats: ['generic', 'aws_iam'] },
  { value: 'mfa', label: 'MFA methods', formats: ['generic', 'aws_iam', 'entra_id'] },
  { value: 'hr', label: 'HR roster (who works here, who left)', formats: ['generic'] },
  {
    value: 'access_links',
    label: 'Access links (groups, group roles, role permissions)',
    formats: ['generic'],
  },
  {
    value: 'integrations',
    label: 'Integrations (apps, OAuth grants, API keys)',
    formats: ['generic'],
  },
  {
    value: 'infrastructure',
    label: 'Infrastructure (hypervisors, VPNs, edge devices)',
    formats: ['generic'],
  },
  { value: 'people', label: 'Candidates and contractors', formats: ['generic'] },
] as const
const FORMAT_LABEL: Record<string, string> = {
  generic: 'TRUSTGRID layout (CSV or JSON)',
  active_directory: 'Active Directory export',
  entra_id: 'Microsoft Entra ID export (JSON)',
  aws_iam: 'AWS IAM credential report (CSV)',
}
const ACCEPTED = ['.csv', '.json']
const MAX_PREVIEW_BYTES = 64 * 1024

/** A cell can hold a whole resume; the preview only has to show that the file is the right one. */
const short = (cell: string): string => (cell.length > 60 ? `${cell.slice(0, 60)}…` : cell)

type TypeName = (typeof TYPES)[number]['value']

/** A short look at the file before anything is sent: the first rows, so a wrong file is caught. */
const previewOf = async (file: File): Promise<string[][] | null> => {
  const text = await file.slice(0, MAX_PREVIEW_BYTES).text()
  if (file.name.toLowerCase().endsWith('.csv')) return readCsv(text, 6)
  try {
    const parsed: unknown = JSON.parse(text)
    const list = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === 'object' && Array.isArray((parsed as { value?: unknown }).value)
        ? (parsed as { value: unknown[] }).value
        : null
    if (!list || list.length === 0 || typeof list[0] !== 'object') return null
    const keys = Object.keys(list[0] as object).slice(0, 8)
    return [
      keys,
      ...list
        .slice(0, 5)
        .map((row) => keys.map((k) => String((row as Record<string, unknown>)[k] ?? ''))),
    ]
  } catch {
    return null // large JSON is cut at the preview size and does not parse; the server still reads it whole
  }
}

export function ImportPage() {
  const queryClient = useQueryClient()
  const { isStaff, selectedId, organizations } = useOrganization()
  const [params] = useSearchParams()
  // An empty page elsewhere can link here with its kind of data already chosen.
  const [type, setType] = useState<TypeName>(
    TYPES.find((t) => t.value === params.get('type'))?.value ?? 'identities',
  )
  const [format, setFormat] = useState('generic')
  const [file, setFile] = useState<File | null>(null)
  const [fileError, setFileError] = useState<string | null>(null)
  const [preview, setPreview] = useState<string[][] | null>(null)
  const [strict, setStrict] = useState(false)
  const [report, setReport] = useState<ImportReport | null>(null)

  const allowed = TYPES.find((t) => t.value === type)?.formats ?? ['generic']
  const layout = type === 'infrastructure' || type === 'people' ? LAYOUTS[type] : null
  const needsOrg = isStaff && !selectedId && organizations.length > 1

  const upload = useMutation({
    mutationFn: (f: File) =>
      api<ImportReport>('/imports', {
        method: 'POST',
        query: {
          import_type: type,
          // These two have one layout only, and the server refuses to be told one.
          source_format: layout ? undefined : format,
          strict: strict || undefined,
          filename: f.name,
        },
        body: f,
        contentType: f.name.toLowerCase().endsWith('.json') ? 'application/json' : 'text/csv',
      }),
    onSuccess: (r) => {
      setReport(r)
      void queryClient.invalidateQueries()
    },
  })

  const choose = async (picked: File | null) => {
    setReport(null)
    upload.reset()
    setPreview(null)
    if (!picked) {
      setFile(null)
      setFileError(null)
      return
    }
    const lower = picked.name.toLowerCase()
    if (!ACCEPTED.some((ext) => lower.endsWith(ext))) {
      setFile(null)
      setFileError('Only .csv and .json files can be imported.')
      return
    }
    setFileError(null)
    setFile(picked)
    setPreview(await previewOf(picked))
  }

  return (
    <>
      <PageHeader
        title="Import data"
        description="Bring in exports from your own systems. Valid rows are saved; bad rows are skipped and listed. Nothing leaves this machine."
      />
      <div className="grid gap-4 lg:grid-cols-[22rem_1fr]">
        <Card title="1. What are you importing?">
          <div className="space-y-3">
            <SelectField
              label="Kind of data"
              value={type}
              onChange={(e) => {
                const next = e.target.value as TypeName
                setType(next)
                setFormat('generic')
                setReport(null)
              }}
            >
              {TYPES.map((t) => (
                <option key={t.value} value={t.value}>
                  {t.label}
                </option>
              ))}
            </SelectField>
            <SelectField
              label="File layout"
              value={format}
              onChange={(e) => setFormat(e.target.value)}
            >
              {allowed.map((f) => (
                <option key={f} value={f}>
                  {FORMAT_LABEL[f]}
                </option>
              ))}
            </SelectField>
            {type === 'hr' && (
              <p className="text-sm text-muted">
                Columns: employee_id, name, and an email or a login; optionally status (active,
                on_leave, terminated), start_date, end_date and department. Any other column, such
                as pay or an address, is ignored and never stored.
              </p>
            )}
            {type === 'credentials' && (
              <p className="text-sm text-muted">
                Columns: source, external_id (the account), credential_id (the key&apos;s id, never
                the secret); optionally type, issued_at, last_used, active, environment (production
                or another) and fingerprint: a hex hash (sha256, sha1 or md5) of the secret, worked
                out where the secret lives, so the same secret held twice can be found. A value that
                is not a hash is refused and never stored.
              </p>
            )}
            {type === 'integrations' && (
              <p className="text-sm text-muted">
                Columns: source, external_id (the app&apos;s or key&apos;s id, never a secret),
                vendor and name; optionally kind (oauth_app, api_key, service_principal, connector,
                webhook), owner, granted_by, granted_at, last_used, enabled and scopes (separated by
                spaces, commas or semicolons); used_scopes (the ones seen in use), users (who
                authorised it) and can_create (other integrations it can create) are optional too.
                Any other column, such as a client secret, is ignored and never stored.
              </p>
            )}
            {type === 'access_links' && (
              <p className="text-sm text-muted">
                Columns: kind (member_of, has_role or grants), from, to; source for an identity;
                from_type (identity, group or role) can be left out. One row is one link: an
                identity or group in a group, a group holding a role, or a role carrying a
                permission. Import the identities first. Used to find privilege escalation paths.
              </p>
            )}
            {layout && <LayoutHelp type={type} layout={layout} />}
            <div>
              <label htmlFor="import-file" className="mb-1 block text-sm font-medium">
                2. Choose the file
              </label>
              <input
                id="import-file"
                type="file"
                accept={ACCEPTED.join(',')}
                onChange={(e) => void choose(e.target.files?.[0] ?? null)}
                className="block w-full text-sm"
              />
              {fileError && (
                <p role="alert" className="mt-1 text-sm text-danger">
                  {fileError}
                </p>
              )}
            </div>
            <label className="flex items-start gap-2 text-sm">
              <input
                type="checkbox"
                checked={strict}
                onChange={(e) => setStrict(e.target.checked)}
                className="mt-1"
              />
              <span>
                Reject the whole file if any row is bad
                <span className="block text-xs text-muted">
                  Nothing is saved unless every row is valid.
                </span>
              </span>
            </label>
            {needsOrg && (
              <p role="alert" className="rounded-md bg-warn-soft px-3 py-2 text-sm text-warn">
                More than one organization exists. Choose which one this data belongs to in the
                organization switcher first.
              </p>
            )}
            <Button
              variant="primary"
              className="w-full"
              disabled={!file || upload.isPending || needsOrg}
              onClick={() => file && upload.mutate(file)}
            >
              {upload.isPending ? 'Importing…' : '3. Import'}
            </Button>
            {upload.isError && (
              <p role="alert" className="text-sm text-danger">
                {messageOf(upload.error)}
              </p>
            )}
          </div>
        </Card>

        <div className="space-y-4">
          {file && !report && (
            <Card title={`Preview of ${file.name}`}>
              {preview ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs" aria-label="File preview">
                    <thead>
                      <tr>
                        {preview[0]?.map((cell, i) => (
                          <th key={i} className="border-b border-border px-2 py-1 font-semibold">
                            {short(cell)}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {preview.slice(1).map((row, r) => (
                        <tr key={r}>
                          {row.map((cell, c) => (
                            <td key={c} className="border-b border-border px-2 py-1">
                              {short(cell)}
                            </td>
                          ))}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="text-sm text-muted">
                  No preview for this file. It is still read in full when imported.
                </p>
              )}
              <p className="mt-2 text-xs text-muted">{(file.size / 1024).toFixed(1)} KB</p>
            </Card>
          )}
          {report && <ReportView report={report} />}
          {!file && !report && (
            <Card>
              <p className="text-sm text-muted">
                Choose what you are importing and a file. Identities come first: permissions, roles,
                credentials and MFA rows attach to identities already imported.
              </p>
            </Card>
          )}
        </div>
      </div>
    </>
  )
}

function ReportView({ report }: { report: ImportReport }) {
  const tone =
    report.status === 'completed' ? 'ok' : report.status === 'rejected' ? 'danger' : 'warn'
  return (
    <Card title="Result" action={<Badge tone={tone}>{report.status.replace(/_/g, ' ')}</Badge>}>
      <p className="mb-3 text-sm text-muted">
        {report.filename ?? 'File'} · {report.import_type} · finished{' '}
        {formatDateTime(report.finished_at)}
      </p>
      <dl className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-5">
        {(
          [
            ['Rows', report.rows_total],
            ['Created', report.created],
            ['Updated', report.updated],
            ['Unchanged', report.unchanged],
            ['Failed', report.failed],
          ] as const
        ).map(([label, value]) => (
          <div key={label} className="rounded-md bg-surface-2 px-3 py-2">
            <dt className="text-xs text-muted">{label}</dt>
            <dd className="text-xl font-semibold">{value.toLocaleString()}</dd>
          </div>
        ))}
      </dl>
      {report.neutralized_cells > 0 && (
        <p className="mb-3 text-sm text-muted">
          {report.neutralized_cells} cell(s) started with a spreadsheet formula character and were
          made safe.
        </p>
      )}
      {report.errors.length > 0 && (
        <>
          <h3 className="mb-2 text-sm font-semibold">Rows that were not imported</h3>
          <Table label="Row errors">
            <thead>
              <tr>
                <Th>Row</Th>
                <Th>Field</Th>
                <Th>Problem</Th>
              </tr>
            </thead>
            <tbody>
              {report.errors.map((e, i) => (
                <tr key={i}>
                  <Td>{e.row}</Td>
                  <Td>{e.field ?? '—'}</Td>
                  <Td>{e.message}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
          {report.errors_truncated && (
            <p className="mt-2 text-xs text-muted">Only the first errors are listed.</p>
          )}
        </>
      )}
    </Card>
  )
}
