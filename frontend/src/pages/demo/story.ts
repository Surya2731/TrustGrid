import type { ReplayAlert, ReplayResult } from '@/api/detection'
import { pluralize } from '@/lib/format'
import { minutesText } from '../detection/text'
import { durationText } from '../incidents/text'

/** What happens in the attack when a rule fires, in words for somebody who does not know the rule.
 *  A rule that is not here, such as one of your own, is told with what its alert says. */
const HAPPENS: Record<string, string> = {
  'DR-001': 'One account signs in from two countries within an hour. Nobody travels that fast.',
  'DR-002':
    'A phone gets one sign-in prompt after another until its owner gives in and approves one.',
  'DR-003':
    'A session that was opened on one device goes on in another one: somebody has a copy of it.',
  'DR-003B': 'A session goes on from a second address. That is common, so the alert is a low one.',
  'DR-004':
    'Somebody gives an app access to mail, files or administration that it should not have.',
  'DR-005': 'A connected app suddenly reads far more records than it ever does.',
  'DR-005B': 'The token of a connected app is used from a country it was never used from.',
  'DR-006':
    'The help desk resets a sign-in, and right after that somebody signs in from a new device.',
  'DR-007': 'Somebody tries one password after another on a single account.',
  'DR-007B': 'Somebody at one address tries a few passwords on many accounts.',
  'DR-008': 'An account whose password is known to have leaked signs in.',
  'DR-009': 'An account gives itself more rights in the cloud by writing a policy or a role.',
  'DR-010': 'A new account is made and becomes an administrator, and nobody approved it.',
  'DR-010B': 'An account is made as an administrator from the start, and nobody approved it.',
  'DR-011': 'An account that belongs to a program signs in the way a person does.',
  'DR-012': 'A powerful key that should have been replaced long ago is used.',
  'DR-013': 'An account reads far more files or objects than it usually does.',
  'DR-013B': 'An account exports far more records than on any day before.',
  'DR-014': 'Files are packed into an archive and sent out of the company.',
  'DR-014B': 'A note that asks for money is left on a computer.',
  'DR-015': 'Backups are deleted or recovery is switched off, so that nothing can be put back.',
  'DR-016': 'Somebody switches logging or protection off, to work unseen.',
  'DR-016B': 'The settings of a virtualization server are changed outside working hours.',
  'DR-017': 'Logs are deleted, and with them the record of what happened.',
  'DR-018': 'A program for remote control that nobody approved is installed or started.',
  'DR-019': 'Somebody signs in to a virtualization server from a place never seen there before.',
  'DR-020': 'A virtualization server connects to an outside address it never used before.',
  'DR-021': 'After a visit to a web page, a person is tricked into running a hidden command.',
  'DR-022': 'An administrator downloads a tool from an unknown site and runs it with full rights.',
  'DR-022B': 'An administrator runs a program from a downloaded disk image with full rights.',
  'DR-023': 'While a package is being installed, its script starts a shell or connects out.',
  'DR-024': 'The software takes in a package from an unknown place, or one with a lookalike name.',
  'DR-025': 'An AI assistant is asked for passwords or for a map of the network.',
  'DR-026': 'An account that runs AI jobs uses far more than it ever does.',
  'DR-026B': 'An account gets the right to run AI jobs, and nobody approved it.',
  'DR-027': 'Two applicants with different names turn out to use the same device.',
  'DR-027B': 'Two applicants with different names turn out to have the same phone number.',
  'DR-027C': 'Two applicants with different names are to be paid into the same account.',
  'DR-027D': 'Two applicants with different names hand in the same resume.',
  'DR-028': 'One account signs in to one device after another in a short time.',
  'DR-029': 'Data has left within 72 minutes, over accounts, computers and the cloud.',
  'DR-030': 'A connected app that nobody had used for months wakes up.',
  'DR-031': 'Files are encrypted one after another by a single program.',
  'DR-031B': 'One program gives many kinds of files the same new ending, as when encrypting them.',
}

/** Whether an alert is about the attack. "Unsure" when the server's figures leave it open. */
type Kind = 'attack' | 'false_alarm' | 'unsure'
export type StoryAlert = ReplayAlert & { kind: Kind }

/** An alert that was "not expected" is not always false: a rule that the plan does not name can see
 *  the attack as well. The server counts the false ones, and that settles nearly every case. */
const judge = (replay: ReplayResult, benign: boolean): StoryAlert[] => {
  const planned = (a: ReplayAlert) =>
    replay.expected_rules.includes(a.rule_id.replace(/[A-Z]$/, ''))
  const odd = replay.alerts.filter((a) => !a.expected)
  const open = odd.filter((a) => !planned(a))
  const falseOnes = replay.false_positives - (odd.length - open.length)
  return replay.alerts.map((a) => {
    let kind: Kind = 'unsure'
    if (benign || (!a.expected && planned(a))) kind = 'false_alarm'
    else if (a.expected || falseOnes <= 0) kind = 'attack'
    else if (falseOnes >= open.length) kind = 'false_alarm'
    return { ...a, kind }
  })
}

export interface Step {
  minutes: number
  /** Empty for the beginning. */
  alerts: StoryAlert[]
}

/** The beginning, and one step for each minute at which something is raised. A false alarm can come
 *  before the attack does. */
export const stepsOf = (replay: ReplayResult, benign: boolean): Step[] => {
  const steps: Step[] = []
  const begin = () => steps.push({ minutes: 0, alerts: [] })
  let begun = false
  for (const alert of judge(replay, benign)) {
    if (!begun && alert.minutes >= 0) begun = begin() > 0
    const last = steps.at(-1)
    if (last?.alerts.length && minutesText(last.minutes) === minutesText(alert.minutes))
      last.alerts.push(alert)
    else steps.push({ minutes: alert.minutes, alerts: [alert] })
  }
  if (!begun) begin()
  return steps
}

export const clockText = (minutes: number): string => {
  if (minutes < 0) return `${durationText(-minutes)} before the attack`
  const text = `Minute ${minutesText(minutes)}`
  return minutes >= 120 ? `${text} (${durationText(minutes)})` : text
}

export const happensText = (alert: ReplayAlert): string =>
  HAPPENS[alert.rule_id] ?? `${alert.rule_name}: ${alert.message}.`

export const doesText = (alert: ReplayAlert): string =>
  `The rule “${alert.rule_name}” sees it and raises a ${alert.severity} alert about ${alert.entity}.`

export const beginsText = (benign: boolean): string =>
  benign ? 'An ordinary week begins' : 'The attack begins'

export const endText = (alerts: number, incidents: number): string => {
  if (alerts === 0 && incidents === 0) return 'No alerts, and no incident.'
  return `${pluralize(alerts, 'alert')}, ${incidents ? pluralize(incidents, 'incident') : 'no incident'}.`
}

/** What a screen reader says when a step comes. */
export const spokenText = (step: Step, benign: boolean): string => {
  const said = step.alerts.map(
    (a) =>
      `${a.kind === 'false_alarm' ? 'False alarm. ' : ''}${a.severity[0]?.toUpperCase()}${a.severity.slice(1)} alert: ${a.rule_name}, about ${a.entity}.`,
  )
  return [`${clockText(step.minutes)}.`, ...(said.length ? said : [`${beginsText(benign)}.`])].join(
    ' ',
  )
}
