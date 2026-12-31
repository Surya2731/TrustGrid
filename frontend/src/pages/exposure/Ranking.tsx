import { useExposureRanking } from '@/api/exposure'
import { Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { useOrganizationName } from '../incidents/hooks'
import { Problem } from '../incidents/parts'
import { NoDevices } from './NoDevices'
import { KIND, pointsText } from './text'

/** A tab of its own: the Infrastructure tab is the inventory (what is there, who owns it, does it
 *  log), whole and filtered by kind. This is one order over all of it, and a rank means nothing
 *  once some of the devices are filtered out. */
export function Ranking() {
  const nameOf = useOrganizationName()
  const result = useExposureRanking()
  if (result.isPending) return <Skeleton rows={6} label="Loading the ranking" />
  if (result.isError) return <Problem error={result.error} onRetry={() => void result.refetch()} />
  const { items, total } = result.data
  if (items.length === 0) return <NoDevices />
  return (
    <>
      <p className="mb-3 max-w-prose text-sm text-muted">
        Where to begin, from what is recorded about each device. Points show what raised or lowered
        it. A low place means nothing urgent is known, not that the device is safe.
      </p>
      {total > items.length && (
        <p className="mb-3 rounded-md bg-warn-soft px-3 py-2 text-sm text-warn">
          The first {items.length.toLocaleString()} of {total.toLocaleString()} devices.
        </p>
      )}
      <Table label="What to fix first">
        <thead>
          <tr>
            <Th>Place</Th>
            <Th>Device</Th>
            {nameOf && <Th>Organization</Th>}
            <Th>Urgency</Th>
            <Th>Why</Th>
          </tr>
        </thead>
        <tbody>
          {items.map(({ rank, score, reasons, asset: a }) => (
            <tr key={a.id}>
              <Td className="text-lg font-semibold">{rank}</Td>
              <Td className="min-w-44 wrap-anywhere">
                <div className="font-medium">{a.name}</div>
                <div>{KIND[a.kind] ?? a.kind}</div>
                <div className={a.owner ? 'text-xs text-muted' : 'text-xs text-warn'}>
                  {a.owner ?? 'No owner recorded'}
                </div>
              </Td>
              {nameOf && <Td className="wrap-anywhere">{nameOf(a.organization_id)}</Td>}
              <Td className="whitespace-nowrap">
                <span className="font-semibold">{score}</span> of 100
              </Td>
              <Td className="min-w-60">
                {reasons.length === 0 ? (
                  <span className="text-muted">Nothing raises it</span>
                ) : (
                  <ul className="space-y-1">
                    {reasons.map((r, i) => (
                      <li key={i} className="flex gap-2">
                        <span className="shrink-0 font-medium tabular-nums">
                          {pointsText(r.points)}
                        </span>
                        <span
                          className={r.points < 0 ? 'wrap-anywhere text-muted' : 'wrap-anywhere'}
                        >
                          {r.text}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </Td>
            </tr>
          ))}
        </tbody>
      </Table>
    </>
  )
}
