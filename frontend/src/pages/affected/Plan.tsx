import { useMutation } from '@tanstack/react-query'
import { Copy, Download } from 'lucide-react'
import { useState } from 'react'
import { apiText } from '@/api/client'
import { useRevocationPlan } from '@/api/supply'
import type { RevocationPlan } from '@/api/supply'
import { useOrganization } from '@/auth/OrganizationProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Card } from '@/components/ui/Card'
import { Skeleton } from '@/components/ui/States'
import { download } from '@/lib/download'
import { formatDateTime } from '@/lib/format'
import { useOrganizationName } from '../incidents/hooks'
import { Problem, Refused } from '../incidents/parts'
import { PHASE_LABEL, planFileName, planText } from './text'

function Steps({ plan, vendor }: { plan: RevocationPlan; vendor: string }) {
  const { selectedId } = useOrganization()
  const nameOf = useOrganizationName()
  const [copied, setCopied] = useState<'yes' | 'no' | null>(null)
  const steps = [...plan.steps].sort((a, b) => a.order - b.order)
  const save = useMutation({
    mutationFn: () =>
      apiText('/trust/revocation-plan/export', {
        query: { vendor },
        organization: selectedId ?? undefined,
      }),
    onSuccess: (text) =>
      download(new Blob([text], { type: 'text/markdown;charset=utf-8' }), planFileName(vendor)),
  })
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(planText(plan, steps, nameOf))
      setCopied('yes')
    } catch {
      setCopied('no') // blocked by the browser, or the page is not served over HTTPS
    }
  }
  if (steps.length === 0)
    return <p className="text-sm text-muted">There is nothing to revoke for this vendor.</p>
  return (
    <>
      <p className="mb-3 text-sm wrap-anywhere">{plan.note}</p>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Button onClick={() => void copy()}>
          <Copy size={14} aria-hidden /> Copy the plan
        </Button>
        <Button disabled={save.isPending} onClick={() => save.mutate()}>
          <Download size={14} aria-hidden />{' '}
          {save.isPending ? 'Preparing…' : 'Download as Markdown'}
        </Button>
        <span role="status" className="text-sm text-muted">
          {copied === 'yes' && 'Copied.'}
          {copied === 'no' && 'The browser did not allow copying. Download it instead.'}
        </span>
      </div>
      {save.isError && (
        <div className="mb-3">
          <Refused error={save.error} />
        </div>
      )}
      <ol aria-label="Steps, in order" className="space-y-2">
        {steps.map((s) => (
          <li key={s.order} className="flex gap-3 rounded-md border border-border p-3 text-sm">
            <span className="shrink-0 font-semibold">{s.order}.</span>
            <div className="min-w-0 flex-1 space-y-1 wrap-anywhere">
              <Badge tone="accent">{PHASE_LABEL[s.phase] ?? s.phase}</Badge>
              <p className="font-medium">{s.action}</p>
              <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5">
                <dt className="text-muted">Target</dt>
                <dd>{s.target}</dd>
                {nameOf && (
                  <>
                    <dt className="text-muted">Organization</dt>
                    <dd>{nameOf(s.organization_id)}</dd>
                  </>
                )}
                <dt className="text-muted">Owner</dt>
                <dd>
                  {s.owner}
                  {s.owner_note && <span className="text-muted"> ({s.owner_note})</span>}
                </dd>
                <dt className="text-muted">What stops</dt>
                <dd>{s.impact}</dd>
              </dl>
            </div>
          </li>
        ))}
      </ol>
      <p className="mt-3 text-xs text-muted">Written {formatDateTime(plan.generated_at)}.</p>
    </>
  )
}

/** Who does what, in which order, to cut the vendor off. */
export function Plan({ vendor }: { vendor: string }) {
  const plan = useRevocationPlan(vendor)
  return (
    <Card title="Revocation plan">
      {plan.isPending ? (
        <Skeleton rows={5} label="Loading the revocation plan" />
      ) : plan.isError ? (
        <Problem error={plan.error} onRetry={() => void plan.refetch()} />
      ) : (
        <Steps plan={plan.data} vendor={vendor} />
      )}
    </Card>
  )
}
