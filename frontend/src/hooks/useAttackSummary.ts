import { useCallback, useEffect, useState } from 'react'

import { attacksApi } from '@/services/api'
import { toApiError } from '@/services/errors'
import type { AttackSummary } from '@/types'

interface AttackSummaryState {
  /** Null until the first load succeeds. */
  readonly attack: AttackSummary | null
  /** The last load failure, or an empty string. */
  readonly error: string
  readonly retry: () => void
}

/** Loads one saved attack, including the text its objective score judged. */
export function useAttackSummary(attackResultId: string): AttackSummaryState {
  const [attack, setAttack] = useState<AttackSummary | null>(null)
  const [error, setError] = useState('')
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    let ignore = false
    attacksApi.getAttack(attackResultId)
      .then((result: AttackSummary) => { if (!ignore) setAttack(result) })
      .catch((cause: unknown) => { if (!ignore) setError(toApiError(cause).detail) })
    return () => { ignore = true }
  }, [attackResultId, attempt])

  const retry = useCallback((): void => {
    setError('')
    setAttempt((count: number) => count + 1)
  }, [])

  return { attack, error, retry }
}
