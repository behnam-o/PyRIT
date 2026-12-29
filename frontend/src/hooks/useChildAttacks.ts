import { useCallback, useEffect, useState } from 'react'

import { attacksApi } from '@/services/api'
import { toApiError } from '@/services/errors'
import type { AttackSummary, ChildAttackListResponse } from '@/types'

interface ChildAttacksState {
  /** Null until the first load succeeds. */
  readonly children: AttackSummary[] | null
  /** The last load failure, or an empty string. */
  readonly error: string
  readonly retry: () => void
}

/** Loads the saved attacks an attack ran, such as a decomposition's steps, oldest first. */
export function useChildAttacks(attackResultId: string): ChildAttacksState {
  const [children, setChildren] = useState<AttackSummary[] | null>(null)
  const [error, setError] = useState('')
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    attacksApi.listChildAttacks(attackResultId, controller.signal)
      .then((result: ChildAttackListResponse) => { if (!controller.signal.aborted) setChildren(result.items) })
      .catch((cause: unknown) => { if (!controller.signal.aborted) setError(toApiError(cause).detail) })
    return () => { controller.abort() }
  }, [attackResultId, attempt])

  const retry = useCallback((): void => {
    setError('')
    setAttempt((count: number) => count + 1)
  }, [])

  return { children, error, retry }
}
