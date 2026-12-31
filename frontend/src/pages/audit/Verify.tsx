import { useAuditCheck } from '@/api/audit'
import type { AuditCheck } from '@/api/audit'
import { Button } from '@/components/ui/Button'
import { Card } from '@/components/ui/Card'
import { pluralize } from '@/lib/format'
import { Refused } from '../incidents/parts'

const SHOWN = 20

function Result({ check }: { check: AuditCheck }) {
  if (check.ok && check.checked === 0) return <p>The log is empty, so there is nothing to check.</p>
  const entries = pluralize(check.checked, 'entry').replace('entrys', 'entries')
  return (
    <>
      {check.ok ? (
        <p className="font-medium text-ok">
          Nothing was changed. All {entries} are as they were written, and none is missing between
          them.
        </p>
      ) : (
        <>
          <p className="font-medium text-danger">
            This log cannot be trusted as it is: somebody changed it outside TRUSTGRID.
          </p>
          <ul aria-label="What is wrong" className="mt-2 list-disc space-y-1 pl-5">
            {check.problems.slice(0, SHOWN).map(({ seq, kind }) => (
              <li key={`${seq}-${kind}`}>
                {kind === 'changed'
                  ? `Entry ${seq} was changed after it was written.`
                  : `One or more entries just before entry ${seq} are missing.`}
              </li>
            ))}
            {check.problems.length > SHOWN && <li>{check.problems.length - SHOWN} more</li>}
          </ul>
          <p className="mt-2">
            Keep a copy of the database as it is, and find out who can write to it.
          </p>
        </>
      )}
      <p className="mt-3 text-muted">
        If the newest entries were cut off, the log still looks whole. To notice that, keep the
        number of entries, {check.checked.toLocaleString()}, and this fingerprint outside TRUSTGRID:
      </p>
      <code className="mt-1 block text-xs wrap-anywhere">{check.head}</code>
      <p className="mt-1 text-muted">
        Fewer entries at the next check, or the same number with another fingerprint, means that the
        log is not the one you checked.
      </p>
    </>
  )
}

export function Verify() {
  const check = useAuditCheck()
  return (
    <Card title="Was the log itself changed?" className="mb-5">
      <div className="text-sm">
        <p className="text-muted">
          Each entry is sealed when it is written. The check reads the whole log, of every
          organization, and finds entries that were changed or taken out.
        </p>
        <Button
          className="mt-3 aria-disabled:cursor-progress aria-disabled:opacity-60"
          // Not `disabled`: that would drop the keyboard focus while it is read.
          aria-disabled={check.isPending || undefined}
          onClick={() => !check.isPending && check.mutate()}
        >
          {check.isPending ? 'Checking…' : 'Check the log'}
        </Button>
        <div role="status" className="mt-3 empty:hidden">
          {check.data && <Result check={check.data} />}
        </div>
        {check.error && <Refused error={check.error} />}
      </div>
    </Card>
  )
}
