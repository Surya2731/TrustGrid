// The server speaks UTC; people read and type local time. Everything that converts is here.

/** "Asia/Kolkata (GMT+5:30)": the zone every time on the page is shown in. */
export const zoneText = (now = new Date()): string => {
  const { timeZone } = Intl.DateTimeFormat().resolvedOptions()
  const offset = new Intl.DateTimeFormat('en-GB', { timeZoneName: 'shortOffset' })
    .formatToParts(now)
    .find((part) => part.type === 'timeZoneName')?.value
  return offset && offset !== timeZone ? `${timeZone} (${offset})` : timeZone
}

const two = (n: number) => String(n).padStart(2, '0')

/** For a datetime-local box. Empty when it is not a time. */
export const toLocalInput = (iso: string): string => {
  const d = new Date(iso)
  if (!iso || Number.isNaN(d.getTime())) return ''
  const year = String(d.getFullYear()).padStart(4, '0')
  return `${year}-${two(d.getMonth() + 1)}-${two(d.getDate())}T${two(d.getHours())}:${two(d.getMinutes())}`
}

/** Back to UTC. The end of a range takes in the whole minute that was typed. */
export const fromLocalInput = (text: string, end = false): string => {
  const d = new Date(text)
  if (!text || Number.isNaN(d.getTime())) return ''
  if (end) d.setSeconds(59, 999)
  return d.toISOString()
}

/** A time from the address bar, or nothing when it is not one. */
export const cleanTime = (text: string | null): string =>
  text && !Number.isNaN(new Date(text).getTime()) ? new Date(text).toISOString() : ''

const day = new Intl.DateTimeFormat('en-GB', {
  weekday: 'long',
  day: 'numeric',
  month: 'long',
  year: 'numeric',
})
const clock = new Intl.DateTimeFormat('en-GB', { timeStyle: 'medium' })

export const clockText = (iso: string): string => clock.format(new Date(iso))

/** Entries in the order given, split where the local day changes. */
export const byDay = <T extends { ts: string }>(items: T[]): { day: string; items: T[] }[] => {
  const groups: { day: string; items: T[] }[] = []
  for (const item of items) {
    const name = day.format(new Date(item.ts))
    const last = groups.at(-1)
    if (last?.day === name) last.items.push(item)
    else groups.push({ day: name, items: [item] })
  }
  return groups
}
