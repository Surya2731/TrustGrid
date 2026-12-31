import { useEffect, useState, useSyncExternalStore } from 'react'

const TICK = 100
const STEP = 4000 // time to read one step
const LONGEST = 120_000 // however many alerts there are

const QUERY = '(prefers-reduced-motion: reduce)'
const useReducedMotion = (): boolean =>
  useSyncExternalStore(
    (changed) => {
      const media = window.matchMedia(QUERY)
      media.addEventListener('change', changed)
      return () => media.removeEventListener('change', changed)
    },
    () => window.matchMedia(QUERY).matches,
  )

export interface Player {
  /** The step that is shown, counted from 0. */
  step: number
  /** The minute of the story. It runs between two steps, or jumps when less movement is asked for. */
  minutes: number
  /** The same for reading: whole minutes while it runs, or the last figure would only flicker. */
  clock: number
  ended: boolean
  playing: boolean
  speed: number
  setSpeed: (speed: number) => void
  toggle: () => void
  next: () => void
  skip: () => void
  again: () => void
}

/** Plays a story: every step gets the same time to be read, so days in which nothing happens pass
 *  as fast as minutes do. It counts its own ticks and not the clock on the wall: a browser slows
 *  them down in a tab that nobody looks at, and then nothing is missed there. */
export const usePlayer = (minutes: number[]): Player => {
  const reduced = useReducedMotion()
  const last = minutes.length - 1
  const each = Math.min(STEP, LONGEST / Math.max(1, last))
  const [ticks, setTicks] = useState(0) // in milliseconds at normal speed
  const [playing, setPlaying] = useState(true)
  const [speed, setSpeed] = useState(1)
  const end = last * each
  const ended = ticks >= end
  const running = playing && !ended

  useEffect(() => {
    if (!running) return
    const timer = setInterval(() => setTicks((t) => Math.min(end, t + TICK * speed)), TICK)
    return () => clearInterval(timer)
  }, [running, speed, end])

  // The small addition undoes floating point: 3 times 0.1 is a hair more than 0.3, or less.
  const at = Math.min(last, ticks / each + 1e-9)
  const step = Math.floor(at)
  const from = minutes[step] ?? 0
  const to = minutes[step + 1] ?? from
  const now = reduced ? from : from + (at - step) * (to - from)
  return {
    step,
    minutes: now,
    clock: Math.max(from, Math.floor(now)),
    ended,
    playing: running,
    speed,
    setSpeed,
    toggle: () => setPlaying(!running),
    next: () => {
      setPlaying(false)
      setTicks(Math.min(end, (step + 1) * each))
    },
    skip: () => {
      setPlaying(false)
      setTicks(end)
    },
    again: () => {
      setTicks(0)
      setPlaying(true)
    },
  }
}
