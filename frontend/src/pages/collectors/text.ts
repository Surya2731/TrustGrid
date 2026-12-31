import type { SourceStatus } from '@/api/types'
import type { Tone } from '@/components/ui/Badge'

export const STATUS: Record<SourceStatus, { label: string; tone: Tone }> = {
  ok: { label: 'healthy', tone: 'ok' },
  silent: { label: 'silent', tone: 'danger' },
  lagging: { label: 'late', tone: 'warn' },
  failing: { label: 'failing', tone: 'danger' },
  blocked: { label: 'blocked', tone: 'warn' },
  paused: { label: 'paused', tone: 'neutral' },
  waiting: { label: 'waiting for data', tone: 'info' },
  unknown: { label: 'unknown', tone: 'neutral' },
}

export const RUN: Record<string, { label: string; tone: Tone }> = {
  running: { label: 'running', tone: 'info' },
  ok: { label: 'ok', tone: 'ok' },
  empty: { label: 'nothing new', tone: 'neutral' },
  partial: { label: 'partly', tone: 'warn' },
  failed: { label: 'failed', tone: 'danger' },
  blocked: { label: 'blocked', tone: 'warn' },
}

export const INTERVALS = [5, 15, 30, 60, 360, 1440]

export const everyText = (minutes: number): string =>
  minutes % 1440 === 0
    ? minutes === 1440
      ? 'every day'
      : `every ${minutes / 1440} days`
    : minutes % 60 === 0
      ? minutes === 60
        ? 'every hour'
        : `every ${minutes / 60} hours`
      : `every ${minutes} minutes`

export const TRANSPORT: Record<string, string> = {
  folder: 'Files',
  api: 'Vendor API (read-only)',
}
