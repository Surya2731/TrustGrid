import { useEffect, useRef, useState } from 'react'
import { messageOf } from '@/api/client'
import { fetchFile } from '@/api/files'
import type { FileRequest } from '@/api/files'
import { download } from './download'

const SLOW_MS = 5000

export type DownloadState =
  | { is: 'idle' }
  | { is: 'busy'; slow: boolean }
  | { is: 'saved'; name: string }
  | { is: 'failed'; message: string }

/** One download at a time: a second press while it runs does nothing. */
export const useFileDownload = () => {
  const running = useRef<AbortController | null>(null)
  const [state, setState] = useState<DownloadState>({ is: 'idle' })
  useEffect(() => () => running.current?.abort(), [])

  const start = async (file: FileRequest): Promise<void> => {
    if (running.current) return
    const mine = new AbortController()
    running.current = mine
    setState({ is: 'busy', slow: false })
    const timer = setTimeout(() => setState({ is: 'busy', slow: true }), SLOW_MS)
    try {
      const { blob, name } = await fetchFile(file, mine.signal)
      if (mine.signal.aborted) return
      download(blob, name)
      setState({ is: 'saved', name })
    } catch (error) {
      if (!mine.signal.aborted) setState({ is: 'failed', message: messageOf(error) })
    } finally {
      clearTimeout(timer)
      if (running.current === mine) running.current = null
    }
  }
  const cancel = () => {
    running.current?.abort()
    running.current = null
    setState({ is: 'idle' })
  }
  return { state, start, cancel }
}
