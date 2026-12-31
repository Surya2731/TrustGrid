const dateFormat = new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium' })
const dateTimeFormat = new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium', timeStyle: 'short' })

export const formatDate = (value: string | null | undefined): string =>
  value ? dateFormat.format(new Date(value)) : '—'
export const formatDateTime = (value: string | null | undefined): string =>
  value ? dateTimeFormat.format(new Date(value)) : '—'

/** "3 days ago". The unknown stays unknown: an empty value is "—", never "never". */
export const timeAgo = (value: string | null | undefined, now = Date.now()): string => {
  if (!value) return '—'
  const seconds = Math.round((now - new Date(value).getTime()) / 1000)
  if (seconds < 0) return 'in the future'
  const units: [number, string][] = [
    [86400 * 365, 'year'],
    [86400 * 30, 'month'],
    [86400, 'day'],
    [3600, 'hour'],
    [60, 'minute'],
  ]
  for (const [size, name] of units) {
    if (seconds >= size) {
      const n = Math.floor(seconds / size)
      return `${n} ${name}${n === 1 ? '' : 's'} ago`
    }
  }
  return 'just now'
}

export const pluralize = (n: number, word: string): string =>
  `${n.toLocaleString()} ${word}${n === 1 ? '' : 's'}`
export const percent = (value: number | null | undefined): string =>
  value === null || value === undefined ? '—' : `${value}%`
