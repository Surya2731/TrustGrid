// What the server concluded, and how it is shown. The page never works out a verdict itself.
import { CircleHelp, Package, PowerOff, SearchX, ShieldAlert, ShieldCheck } from 'lucide-react'

const WARN = { box: 'border-warn/40 bg-warn-soft', ink: 'text-warn' }

export const LOOK = {
  affected: {
    icon: ShieldAlert,
    word: 'Affected',
    box: 'border-danger/40 bg-danger-soft',
    ink: 'text-danger',
  },
  maybe: { icon: ShieldAlert, word: 'May be affected', ...WARN },
  off: { icon: PowerOff, word: 'In use, but switched off', ...WARN },
  in_use: {
    icon: Package,
    word: 'In use, no known problem',
    box: 'border-info/40 bg-info-soft',
    ink: 'text-info',
  },
  // Dashed and grey: not a kind of "no".
  unknown: {
    icon: CircleHelp,
    word: 'We cannot say',
    box: 'border-dashed border-border bg-surface',
    ink: 'text-muted',
  },
  // "clear" for one reading of the text while the other reading is not: only half an answer.
  nothing: {
    icon: SearchX,
    word: 'Nothing found under this reading',
    box: 'border-border bg-surface',
    ink: 'text-muted',
  },
  // The only good news, and the only green.
  clear: {
    icon: ShieldCheck,
    word: 'Not affected',
    box: 'border-ok/40 bg-ok-soft',
    ink: 'text-ok',
  },
} as const

export type Shown = keyof typeof LOOK
/** Most serious first. */
const ORDER = Object.keys(LOOK)
export const seriousness = (shown: Shown): number => ORDER.indexOf(shown)

const SENT: readonly Shown[] = ['affected', 'maybe', 'off', 'in_use', 'unknown', 'clear']
/** A value this page does not know (a newer server) is never good news. */
export const verdictOf = (sent: string): Shown => SENT.find((v) => v === sent) ?? 'unknown'
