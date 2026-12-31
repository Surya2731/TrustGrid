import type { LiveKind } from '@/api/live'

export interface Part {
  key: string
  label: string
  hint?: string
  /** What is wrong with a value that was typed, if the page can tell. */
  problem?: (value: string) => string | undefined
}

/** What each system needs. The keys are the server's; a credential is typed once and sent. */
export const SYSTEM: Record<LiveKind, { name: string; settings: Part[]; credential: Part[] }> = {
  entra: {
    name: 'Microsoft Entra ID',
    settings: [
      { key: 'tenant', label: 'Tenant', hint: 'The directory (tenant) id' },
      { key: 'client_id', label: 'Client id', hint: 'The application (client) id' },
    ],
    credential: [{ key: 'client_secret', label: 'Client secret' }],
  },
  okta: {
    name: 'Okta',
    settings: [
      {
        key: 'domain',
        label: 'Domain',
        hint: 'For example company.okta.com',
        problem: (value) =>
          /[/:@\s]/.test(value) ? 'Only the name, without https:// or a path.' : undefined,
      },
    ],
    credential: [{ key: 'token', label: 'API token' }],
  },
  aws: {
    name: 'AWS',
    settings: [
      {
        key: 'account',
        label: 'Account',
        hint: 'The 12 digits of the account',
        problem: (value) =>
          /^\d{12}$/.test(value) ? undefined : 'An AWS account number has 12 digits.',
      },
    ],
    credential: [
      { key: 'access_key_id', label: 'Access key id' },
      { key: 'secret_access_key', label: 'Secret access key' },
    ],
  },
}
export const KINDS = Object.keys(SYSTEM) as LiveKind[]

/** The label of a stored setting; the key itself for one this page does not know. */
export const settingLabel = (kind: LiveKind, key: string): string =>
  SYSTEM[kind].settings.find((s) => s.key === key)?.label ?? key.replaceAll('_', ' ')
