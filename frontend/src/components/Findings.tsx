import { SeverityBadge } from '@/components/ui/Badge'

interface Finding {
  severity: string
  reason: string
  recommendation?: string
}

/** Findings as a list of what is wrong and what to do. An empty list is said out loud. */
export function FindingList({ findings, none }: { findings: Finding[]; none: string }) {
  if (findings.length === 0) return <p className="text-sm text-muted">{none}</p>
  return (
    <ul className="space-y-3">
      {findings.map((f, i) => (
        <li key={i} className="rounded-md border border-border p-3">
          <div className="flex items-start gap-2">
            <SeverityBadge severity={f.severity} />
            <p className="text-sm">{f.reason}</p>
          </div>
          {f.recommendation && (
            <p className="mt-1 pl-1 text-sm text-muted">
              <span className="font-medium">What to do: </span>
              {f.recommendation}
            </p>
          )}
        </li>
      ))}
    </ul>
  )
}

export function Unknown({ children }: { children: React.ReactNode }) {
  return (
    <p className="rounded-md bg-surface-2 px-3 py-2 text-sm text-muted">
      <span className="font-medium text-text">Unknown. </span>
      {children}
    </p>
  )
}
