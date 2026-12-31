import type { RevocationPlan, RevocationStep } from '@/api/supply'

/** The owner's standing in words. Not checked is never shown as fine. */
export const ownerStateText = (state: string): string | null => {
  if (state === 'ok') return null
  if (state === 'none') return 'Nobody is known to answer for it'
  if (state === 'departed') return 'Has left the organization'
  if (state === 'unverified') return 'Not checked against HR'
  return `State not recognised: ${state}`
}

export const PHASE_LABEL: Record<RevocationStep['phase'], string> = {
  suspend: 'Suspend access',
  disable: 'Disable the connection',
  rotate: 'Rotate secrets',
  verify: 'Check it worked',
}

// Names come from vendors: one line each, so a name cannot add a step of its own to the text.
const line = (text: string) => text.replace(/\s+/g, ' ').trim()

/** The plan as plain text, to paste into a ticket or a chat. */
export const planText = (
  plan: RevocationPlan,
  steps: RevocationStep[],
  nameOf: ((id: string) => string) | null,
): string =>
  [
    `Revocation plan: ${line(plan.vendor)}`,
    line(plan.note),
    '',
    ...steps.flatMap((s) => [
      `${s.order}. ${PHASE_LABEL[s.phase] ?? s.phase}: ${line(s.action)}`,
      `   Target: ${line(s.target)}`,
      ...(nameOf ? [`   Organization: ${line(nameOf(s.organization_id))}`] : []),
      `   Owner: ${line(s.owner)}${s.owner_note ? ` (${line(s.owner_note)})` : ''}`,
      `   What stops working: ${line(s.impact)}`,
    ]),
  ].join('\n')

/** A file name from a vendor's name: letters, digits and dashes only. */
export const planFileName = (vendor: string): string => {
  const safe = vendor
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60)
  return `revocation-plan-${safe || 'vendor'}.md`
}
