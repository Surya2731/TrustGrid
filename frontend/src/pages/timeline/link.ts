const HOUR = 3_600_000

/** The timeline of an entity around something that happened: an hour before it to an hour after. */
export const timelineLink = ({
  entity,
  type,
  first,
  last = first,
  event,
  organization,
  incident,
}: {
  entity: string
  type?: string
  first?: string
  last?: string
  event?: string
  /** Set when viewing every organization: the same login can exist in several. */
  organization?: string | null
  /** The incident it is opened from: events can then be kept in it. */
  incident?: string
}): string => {
  const params = new URLSearchParams({ entity })
  if (type) params.set('type', type)
  if (first) params.set('from', new Date(new Date(first).getTime() - HOUR).toISOString())
  if (last) params.set('to', new Date(new Date(last).getTime() + HOUR).toISOString())
  if (event) params.set('event', event)
  if (organization) params.set('org', organization)
  if (incident) params.set('incident', incident)
  return `/timeline?${params}`
}
