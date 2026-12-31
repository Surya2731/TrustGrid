import { CircleCheck, CircleX, PowerOff, Unplug } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import type { TechniqueStatus } from '@/api/detection'
import type { Tone } from '@/components/ui/Badge'
import { useOrganization } from '@/auth/OrganizationProvider'
import { cn } from '@/lib/cn'
import { STATUS } from './text'

const ICON: Record<TechniqueStatus, LucideIcon> = {
  covered: CircleCheck,
  no_data: Unplug,
  off: PowerOff,
  gap: CircleX,
}
const toneText: Record<Tone, string> = {
  ok: 'text-ok',
  warn: 'text-warn',
  danger: 'text-danger',
  info: 'text-info',
  neutral: 'text-muted',
  accent: 'text-accent',
}

/** The status by shape and word. Its colours alone are too close for a colour-blind reader. */
export function StatusMark({ status }: { status: TechniqueStatus }) {
  const Icon = ICON[status]
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium">
      <Icon size={16} aria-hidden className={cn('shrink-0', toneText[STATUS[status].tone])} />
      {STATUS[status].label}
    </span>
  )
}

/** One figure with its name and, under it, what it means. */
export function Figure({
  label,
  value,
  children,
}: {
  label: string
  value: string
  children?: ReactNode
}) {
  return (
    <div
      role="group"
      aria-label={label}
      className="rounded-lg border border-border bg-surface px-4 py-3"
    >
      <p className="text-xs text-muted">{label}</p>
      <p className="text-xl font-semibold">{value}</p>
      {children && <div className="text-xs text-muted">{children}</div>}
    </div>
  )
}

/** Something has to be done first, said before the server has to refuse it. */
export function Notice({ children }: { children: ReactNode }) {
  return (
    <p role="status" className="mb-3 rounded-md bg-info-soft px-3 py-2 text-sm text-info">
      {children}
    </p>
  )
}

export function Values({ values, label }: { values: string[]; label: string }) {
  return (
    <ul aria-label={label} className="flex flex-wrap gap-1">
      {values.map((value) => (
        <li key={value} className="wrap-anywhere rounded bg-surface-2 px-1.5 text-xs">
          {value}
        </li>
      ))}
    </ul>
  )
}

/** Staff looking at everyone at once: one organization's logs can hide another's gap. */
export function AllTogether() {
  const { isStaff, selectedId, organizations } = useOrganization()
  if (!isStaff || selectedId || organizations.length < 2) return null
  return (
    <p className="text-sm text-muted">
      These figures take all organizations together. Choose one at the top to see its own gaps.
    </p>
  )
}
