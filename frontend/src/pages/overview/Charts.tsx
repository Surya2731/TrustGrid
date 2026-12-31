import {
  Bar,
  BarChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { useMfaSummary, usePermissionSummary, useRiskSummary } from '@/api/queries'
import { Card } from '@/components/ui/Card'
import { Skeleton } from '@/components/ui/States'
import { LEVEL_COLOURS, OTHER, STRENGTH_COLOURS } from './colours'

const LEVEL_ORDER = ['critical', 'high', 'medium', 'low', 'none']

interface Part {
  name: string
  value: number
}
const partsOf = (counts: Record<string, number>): Part[] =>
  Object.entries(counts).map(([name, value]) => ({ name, value }))

const tooltip = (
  <Tooltip
    cursor={{ fill: 'var(--surface-2)' }}
    contentStyle={{
      background: 'var(--surface)',
      borderColor: 'var(--border)',
      borderRadius: 6,
      color: 'var(--text)',
    }}
    itemStyle={{ color: 'var(--text)' }}
  />
)

/** The same numbers in words: the chart is a picture, this is what a screen reader gets. */
function Key({ parts, colours }: { parts: Part[]; colours: Record<string, string> }) {
  return (
    <ul className="mt-2 flex flex-wrap gap-3 text-xs text-muted">
      {parts.map((p) => (
        <li key={p.name} className="flex items-center gap-1.5">
          <span
            className="inline-block size-2.5 rounded-sm"
            style={{ background: colours[p.name] ?? OTHER }}
          />
          {p.name.replace('_', ' ')}: {p.value}
        </li>
      ))}
    </ul>
  )
}

function Bars({ parts, label }: { parts: Part[]; label: string }) {
  return (
    <>
      <div className="h-60" role="img" aria-label={label}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={parts} accessibilityLayer={false}>
            <XAxis dataKey="name" stroke="currentColor" fontSize={12} />
            <YAxis allowDecimals={false} stroke="currentColor" fontSize={12} />
            {tooltip}
            <Bar dataKey="value" radius={[4, 4, 0, 0]} isAnimationActive={false}>
              {parts.map((p) => (
                <Cell key={p.name} fill={LEVEL_COLOURS[p.name] ?? OTHER} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
      <Key parts={parts} colours={LEVEL_COLOURS} />
    </>
  )
}

/** A chart drawn from the same answer as a tile above it. When that answer failed, the tile holds
 *  the message and the retry, so one failure is announced once. */
function Waiting({ failed, title, tile }: { failed: boolean; title: string; tile: string }) {
  return failed ? (
    <p className="text-sm text-muted">
      Not shown, because its figures did not load. Load them again on “{tile}”.
    </p>
  ) : (
    <Skeleton rows={5} label={`Loading ${title}`} />
  )
}

export function Charts({
  mfa,
  risk,
  permissions,
}: {
  mfa: ReturnType<typeof useMfaSummary>
  risk: ReturnType<typeof useRiskSummary>
  permissions: ReturnType<typeof usePermissionSummary>
}) {
  const strength = mfa.isSuccess ? partsOf(mfa.data.by_strength) : null
  const levels = risk.isSuccess
    ? LEVEL_ORDER.map((name) => ({ name, value: risk.data.by_level[name] ?? 0 }))
    : null
  const severity = permissions.isSuccess ? partsOf(permissions.data.by_severity) : null
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card title="MFA strength">
        {strength ? (
          <>
            <div className="h-60" role="img" aria-label="MFA strength across identities">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart accessibilityLayer={false}>
                  <Pie
                    data={strength}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={55}
                    outerRadius={85}
                    isAnimationActive={false}
                    stroke="var(--surface)"
                    // Left to itself it writes each figure in the colour of its part.
                    label={{ fill: 'var(--text)' }}
                  >
                    {strength.map((s) => (
                      <Cell key={s.name} fill={STRENGTH_COLOURS[s.name] ?? OTHER} />
                    ))}
                  </Pie>
                  {tooltip}
                </PieChart>
              </ResponsiveContainer>
            </div>
            <Key parts={strength} colours={STRENGTH_COLOURS} />
          </>
        ) : (
          <Waiting failed={mfa.isError} title="MFA strength" tile="MFA coverage" />
        )}
      </Card>
      <Card title="Identities by risk level">
        {levels ? (
          <>
            <Bars parts={levels} label="Identities by risk level" />
            <p className="mt-2 text-xs text-muted">
              The score combines every identity check, so a figure here can always be traced to its
              causes in the identity's drawer.
            </p>
          </>
        ) : (
          <Waiting
            failed={risk.isError}
            title="Identities by risk level"
            tile="Organization risk score"
          />
        )}
      </Card>
      <Card title="Permission findings by severity">
        {severity ? (
          <Bars parts={severity} label="Identities with excess permissions by severity" />
        ) : (
          <Waiting
            failed={permissions.isError}
            title="Permission findings by severity"
            tile="Excess permissions"
          />
        )}
      </Card>
    </div>
  )
}
