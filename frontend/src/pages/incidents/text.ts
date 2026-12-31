import type {
  AlertStatus,
  IncidentSeverity,
  IncidentStatus,
  IncidentSummary,
} from '@/api/incidents'
import type { Tone } from '@/components/ui/Badge'

export const SEVERITIES: IncidentSeverity[] = ['critical', 'high', 'medium', 'low']

export const INCIDENT_STATUS: Record<IncidentStatus, { label: string; tone: Tone }> = {
  open: { label: 'open', tone: 'warn' },
  investigating: { label: 'investigating', tone: 'info' },
  contained: { label: 'contained', tone: 'accent' },
  closed: { label: 'closed', tone: 'neutral' },
}

export const ALERT_STATUS: Record<AlertStatus, { label: string; tone: Tone }> = {
  open: { label: 'open', tone: 'warn' },
  acknowledged: { label: 'acknowledged', tone: 'info' },
  dismissed: { label: 'dismissed', tone: 'neutral' },
}

/** What the button that moves an incident says. */
export const moveText = (from: IncidentStatus, to: IncidentStatus): string => {
  if (to === 'closed') return 'Close incident'
  if (to === 'contained') return from === 'closed' ? 'Reopen as contained' : 'Mark as contained'
  if (from === 'closed') return to === 'open' ? 'Reopen' : 'Reopen and investigate'
  if (to === 'investigating')
    return from === 'open' ? 'Start investigating' : 'Back to investigating'
  return 'Back to open'
}

const SURFACE: Record<string, string> = { ai: 'AI', saas: 'SaaS' }
export const surfaceText = (surface: string): string =>
  SURFACE[surface] ?? surface.replaceAll('_', ' ')

/** How many levels being seen on several surfaces added; 0 when it added none. */
export const bonusLevels = (base: IncidentSeverity, severity: IncidentSeverity): number =>
  Math.max(0, SEVERITIES.indexOf(base) - SEVERITIES.indexOf(severity))

/** Minutes in words. Null stays unknown: it is never shown as zero. */
export const durationText = (minutes: number | null | undefined): string => {
  if (minutes === null || minutes === undefined) return 'No data yet'
  const whole = Math.round(minutes)
  if (whole < 1) return 'Under a minute'
  const days = Math.floor(whole / 1440)
  const hours = Math.floor((whole % 1440) / 60)
  const rest = whole % 60
  if (days) return hours ? `${days} d ${hours} h` : `${days} d`
  if (hours) return rest ? `${hours} h ${rest} min` : `${hours} h`
  return `${rest} min`
}

export const LABEL: Record<IncidentSummary['labels'][number], string> = {
  data_extortion: 'data extortion',
  ransomware: 'ransomware',
  fast_exfiltration: 'fast data theft',
}

/** Time to data theft. In minutes as well from an hour on, because the benchmark is in minutes, and
 *  cut off, not rounded: 71.8 is under 72 and must not read as 72. */
export const exfilText = (minutes: number): string => {
  const whole = Math.floor(minutes)
  return whole < 60 ? durationText(whole) : `${durationText(whole)} (${whole.toLocaleString()} min)`
}
