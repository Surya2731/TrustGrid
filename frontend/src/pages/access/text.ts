import type { Elevation, Verification } from '@/api/access'
import type { Tone } from '@/components/ui/Badge'

interface Look {
  label: string
  tone: Tone
}
export const ELEVATION: Record<Elevation['status'], Look> = {
  pending: { label: 'Waiting for approval', tone: 'warn' },
  active: { label: 'Active', tone: 'info' },
  rejected: { label: 'Rejected', tone: 'neutral' },
  expired: { label: 'Expired', tone: 'neutral' },
  revoked: { label: 'Ended early', tone: 'neutral' },
}
export const CHECK: Record<Verification['status'], Look> = {
  pending: { label: 'Waiting for the check', tone: 'warn' },
  verified: { label: 'Verified', tone: 'ok' },
  failed: { label: 'Not confirmed', tone: 'danger' },
  expired: { label: 'Expired', tone: 'neutral' },
  used: { label: 'Verified and used', tone: 'neutral' },
}
/** A status this page does not know is shown as it came, and never as good news. */
export const lookOf = (looks: Record<string, Look>, status: string): Look =>
  (Object.hasOwn(looks, status) ? looks[status] : undefined) ?? { label: status, tone: 'neutral' }

export const ELEVATION_STATUSES = Object.keys(ELEVATION) as Elevation['status'][]
export const CHECK_STATUSES = Object.keys(CHECK) as Verification['status'][]

export const REQUEST: Record<Verification['request_type'], string> = {
  password_reset: 'Password reset',
  mfa_reset: 'New MFA device',
  remote_hire: 'Remote hire',
  payment_change: 'Change of payment details',
  access_request: 'Access',
}
export const CHANNEL: Record<Verification['requested_via'], string> = {
  phone_on_file: 'Phone number on file',
  in_person: 'In person',
  video_call: 'Video call',
  manager: 'Their manager',
  email: 'Email',
  chat: 'Chat',
}
export type Channel = Verification['requested_via']
export const CHANNELS = Object.keys(CHANNEL) as Channel[]
/** For use inside a sentence. */
export const CHANNEL_IN_TEXT: Record<Channel, string> = {
  phone_on_file: 'the phone number on file',
  in_person: 'someone in person',
  video_call: 'video call',
  manager: 'their manager',
  email: 'email',
  chat: 'chat',
}

export const scopeText = (scope: string): string => (scope === '*' ? 'everywhere' : `on ${scope}`)
