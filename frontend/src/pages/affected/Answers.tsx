import type { ReactNode } from 'react'
import type { Query } from '@/api/client'
import { useSupplyAffected, useVendorAffected } from '@/api/supply'
import { Skeleton } from '@/components/ui/States'
import { Problem } from '../incidents/parts'
import { SupplyAnswer } from './SupplyAnswer'
import { VendorAnswer } from './VendorAnswer'
import { AS_KIND } from './question'
import type { Kind } from './question'
import { LOOK, seriousness, verdictOf } from './verdict'
import type { Shown } from './verdict'

interface Loads {
  isPending: boolean
  isError: boolean
  error: unknown
  data: { verdict: string; message: string } | undefined
  refetch: () => unknown
}

/** One answer, or two when the text could be a vendor and a package. "Not affected" is said only
 *  when every reading is clear: not while one is loading, and not when one failed. */
export function Answers({
  vendor,
  supply,
  supplyKind,
  onVendor,
}: {
  vendor: string | null
  supply: Query | null
  supplyKind: Kind
  onVendor: (vendor: string) => void
}) {
  const forVendor = useVendorAffected(vendor)
  const forSupply = useSupplyAffected(supply)
  const asked: { kind: Kind; loads: Loads }[] = [
    ...(vendor !== null ? [{ kind: 'vendor' as const, loads: forVendor }] : []),
    ...(supply !== null ? [{ kind: supplyKind, loads: forSupply }] : []),
  ]
  const both = asked.length > 1
  const settled = ({ loads }: { loads: Loads }) =>
    !loads.isPending && !loads.isError && loads.data !== undefined
  const allClear = asked.every(
    (a) => settled(a) && verdictOf(a.loads.data?.verdict ?? '') === 'clear',
  )

  const parts = asked.map((a) => {
    const reading = both ? AS_KIND[a.kind] : null
    const { loads } = a
    const sent = settled(a) ? verdictOf(loads.data?.verdict ?? '') : null
    const shown: Shown | null = sent === 'clear' && !allClear ? 'nothing' : sent
    // One that failed ranks with "we cannot say"; one still loading waits at the end.
    const rank = shown ? seriousness(shown) : loads.isError ? seriousness('unknown') : Infinity
    let view: ReactNode
    if (loads.isError)
      view = (
        <div className="space-y-2">
          {reading && <p className="text-sm font-medium">Looked up as {reading}:</p>}
          <Problem error={loads.error} onRetry={() => void loads.refetch()} />
        </div>
      )
    else if (!shown)
      view = <Skeleton rows={5} label={reading ? `Looking as ${reading}` : 'Looking'} />
    else if (a.kind === 'vendor' && vendor !== null && forVendor.data)
      view = (
        <VendorAnswer
          asked={vendor}
          answer={forVendor.data}
          shown={shown}
          reading={reading}
          onVendor={onVendor}
        />
      )
    else if (forSupply.data)
      view = <SupplyAnswer answer={forSupply.data} shown={shown} reading={reading} />
    const said =
      shown && loads.data
        ? `${reading ? `As ${reading}: ` : ''}${LOOK[shown].word}. ${loads.data.message}`
        : ''
    return { kind: a.kind, rank, view, said }
  })
  parts.sort((a, b) => a.rank - b.rank)
  const waiting = asked.some((a) => a.loads.isPending)

  return (
    <>
      {/* Always here, so that a screen reader hears the answer arrive, but not the whole table. */}
      <p role="status" className="sr-only">
        {!waiting && parts.map((p) => p.said).join(' ')}
      </p>
      <div className="space-y-8">
        {parts.map((p) => (
          <div key={p.kind}>{p.view}</div>
        ))}
      </div>
    </>
  )
}
