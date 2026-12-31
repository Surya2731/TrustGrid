import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/api/client'
import type { SessionItem } from '@/api/types'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { ErrorState, Skeleton } from '@/components/ui/States'
import { formatDateTime } from '@/lib/format'

export function Sessions() {
  const queryClient = useQueryClient()
  const list = useQuery({
    queryKey: ['sessions'],
    queryFn: () => api<{ items: SessionItem[] }>('/auth/sessions'),
  })
  const end = useMutation({
    mutationFn: (id: string) => api<void>(`/auth/sessions/${id}`, { method: 'DELETE' }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['sessions'] }),
  })
  if (list.isPending) return <Skeleton rows={2} label="Loading sessions" />
  if (list.isError) return <ErrorState error={list.error} onRetry={() => void list.refetch()} />
  return (
    <ul className="divide-y divide-border rounded-md border border-border">
      {list.data.items.map((s) => (
        <li key={s.id} className="flex items-center justify-between gap-3 px-3 py-2 text-sm">
          <span>
            Signed in {formatDateTime(s.created_at)}{' '}
            {s.current && <Badge tone="accent">this device</Badge>}
          </span>
          {!s.current && (
            <Button onClick={() => end.mutate(s.id)} disabled={end.isPending}>
              End session
            </Button>
          )}
        </li>
      ))}
    </ul>
  )
}
