import { useEffect, useRef, useState } from 'react'
import { useOrganization } from '@/auth/OrganizationProvider'
import { durationText } from '../incidents/text'

/** The time, kept fresh: every half minute, and exactly when the next of these moments passes. */
export const useNow = (moments: (string | null)[]): number => {
  const [now, setNow] = useState(() => Date.now())
  const next = moments.reduce((soonest, moment) => {
    const at = moment ? Date.parse(moment) : NaN
    return at > now && at < soonest ? at : soonest
  }, now + 30_000)
  useEffect(() => {
    const timer = setTimeout(() => setNow(Date.now()), Math.max(50, next - Date.now() + 20))
    return () => clearTimeout(timer)
  }, [next, now])
  return now
}

export const isPast = (moment: string | null, now: number): boolean =>
  moment !== null && Date.parse(moment) <= now

/** Whole minutes, rounded down: never more time than there is. */
export const leftText = (moment: string, now: number): string => {
  const minutes = Math.floor((Date.parse(moment) - now) / 60_000)
  return minutes < 1 ? 'Less than a minute left' : `${durationText(minutes)} left`
}

/** Ask again at once and then every few seconds, while this page is ahead of the server. */
export const useAskUntil = (ahead: boolean, ask: () => unknown): void => {
  const latest = useRef(ask)
  useEffect(() => {
    latest.current = ask
  })
  useEffect(() => {
    if (!ahead) return
    latest.current()
    const timer = setInterval(() => latest.current(), 5000)
    return () => clearInterval(timer)
  }, [ahead])
}

/** What happened, said above the list, and where focus goes: the button used is often gone. */
export const useOutcome = () => {
  const box = useRef<HTMLDivElement>(null)
  const finished = useRef(false)
  const [message, setMessage] = useState('')
  return {
    box,
    message,
    clear: () => setMessage(''),
    finish: (text: string) => {
      finished.current = true
      setMessage(text)
    },
    returnFocus: () => {
      const back = finished.current ? box.current : null
      finished.current = false
      return back
    },
  }
}

/** Platform staff looking at every organization must say which one something new is for. */
export const useNeedsOrganization = (): boolean => {
  const { isStaff, selectedId, organizations } = useOrganization()
  return isStaff && !selectedId && organizations.length > 1
}
