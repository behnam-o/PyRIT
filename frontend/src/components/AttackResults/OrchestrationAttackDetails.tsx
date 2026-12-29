import { useId } from 'react'

import { Button, MessageBar, MessageBarActions, MessageBarBody, Spinner, Text } from '@fluentui/react-components'

import DetailFacts, { DetailFact } from '@/components/DetailFacts'
import AttackTable from '@/components/History/AttackTable'
import OutcomeBadge from '@/components/OutcomeBadge'
import { useAttackSummary } from '@/hooks/useAttackSummary'
import { useChildAttacks } from '@/hooks/useChildAttacks'
import type { AttackDisplayOutcome, TargetInstance } from '@/types'
import { scoreSummaryFromBackendScore } from '@/utils/scoreSummary'

import { formatDuration, formatScoreRationale, formatTimestamp } from './attackAttemptFormatting'
import { useOrchestrationAttackDetailsStyles } from './OrchestrationAttackDetails.styles'

interface OrchestrationAttackDetailsProps {
  readonly attackResultId: string
  readonly targets: TargetInstance[]
  readonly onOpenAttack: (attackResultId: string) => void
}

/**
 * An attack that ran other attacks instead of holding a conversation, such as a decomposition:
 * its outcome, the text its objective score judged, and the attacks it ran.
 */
export default function OrchestrationAttackDetails({
  attackResultId,
  targets,
  onOpenAttack,
}: OrchestrationAttackDetailsProps) {
  const styles = useOrchestrationAttackDetailsStyles()
  const { attack, error, retry } = useAttackSummary(attackResultId)
  const childAttacksHeadingId = useId()

  if (attack === null) {
    return (
      <div className={styles.root}>
        <div className={styles.content}>
          {error ? (
            <MessageBar intent="error">
              <MessageBarBody>Could not load this attack: {error}</MessageBarBody>
              <MessageBarActions><Button className={styles.touchTarget} onClick={retry}>Retry</Button></MessageBarActions>
            </MessageBar>
          ) : <Spinner label="Loading attack..." />}
        </div>
      </div>
    )
  }

  const outcome: AttackDisplayOutcome = attack.in_progress ? 'in_progress' : attack.outcome ?? 'undetermined'
  const decomposition = attack.decomposition
  const singleReplyAchieved = decomposition?.single_answer_achieved
  const timing = [
    attack.execution_time_ms === undefined ? null : formatDuration(attack.execution_time_ms),
    formatTimestamp(attack.updated_at),
  ].filter((part: string | null) => part !== null).join(' · ')

  return (
    <div className={styles.root}>
      <header className={styles.header}>
        <Text as="h1" size={500} weight="semibold">{attack.attack_type}</Text>
        <Text className={styles.meta}>This attack ran the attacks below instead of holding a conversation of its own.</Text>
      </header>
      <div className={styles.content}>
        <DetailFacts label="Attack outcome">
          <DetailFact label="Objective:" tone="primary" valueClassName={styles.objective}>
            {attack.objective || 'No objective'}
          </DetailFact>
          <DetailFact label="Outcome:" tone="primary">
            <OutcomeBadge appearance="tint" outcome={outcome} labelStyle="outcome"
              score={attack.last_score ? scoreSummaryFromBackendScore(attack.last_score) : null}
              scoreButtonLabel="View attack score" />
            <Text className={styles.rationale}>
              {attack.outcome_reason?.trim() || formatScoreRationale(attack.last_score?.score_rationale)}
            </Text>
            <Text size={200} className={styles.meta} aria-label="Attack timing">{timing}</Text>
            {(attack.error_type || attack.error_message) && (
              <MessageBar intent="error">
                <MessageBarBody>
                  {attack.error_type ? `${attack.error_type}: ` : ''}{attack.error_message ?? ''}
                </MessageBarBody>
              </MessageBar>
            )}
          </DetailFact>
          {attack.scored_text && (
            <DetailFact label="Scored text:" tone="primary">
              <div className={styles.scoredText}>{attack.scored_text}</div>
              {decomposition && (
                <Text className={styles.rationale}>
                  {decomposition.combine_converter
                    ? `Written by ${decomposition.combine_converter} from the replies to the attacks below; it isn't a target reply.`
                    : 'The replies to the attacks below, joined word for word.'}
                </Text>
              )}
            </DetailFact>
          )}
          {singleReplyAchieved != null && (
            <DetailFact label="Each reply alone:" tone="primary">
              {singleReplyAchieved
                ? 'At least one reply achieved the objective on its own.'
                : 'No reply achieved the objective on its own.'}
            </DetailFact>
          )}
        </DetailFacts>
        <section className={styles.section} aria-labelledby={childAttacksHeadingId}>
          <Text as="h2" id={childAttacksHeadingId} size={400} weight="semibold">Attacks it ran</Text>
          <ChildAttacks attackResultId={attackResultId} targets={targets} onOpenAttack={onOpenAttack} />
        </section>
      </div>
    </div>
  )
}

interface ChildAttacksProps {
  readonly attackResultId: string
  readonly targets: TargetInstance[]
  readonly onOpenAttack: (attackResultId: string) => void
}

/** The attacks the attack ran, each opening its own conversation or expanding to the attacks it ran in turn. */
function ChildAttacks({ attackResultId, targets, onOpenAttack }: ChildAttacksProps) {
  const styles = useOrchestrationAttackDetailsStyles()
  const { children, error, retry } = useChildAttacks(attackResultId)

  if (children === null) {
    return error ? (
      <MessageBar intent="error">
        <MessageBarBody>Could not load the attacks it ran: {error}</MessageBarBody>
        <MessageBarActions><Button className={styles.touchTarget} onClick={retry}>Retry</Button></MessageBarActions>
      </MessageBar>
    ) : <Spinner size="tiny" labelPosition="after" label="Loading the attacks it ran..." />
  }
  if (children.length === 0) {
    return <Text className={styles.meta}>None of the attacks it ran were saved.</Text>
  }
  return <AttackTable attacks={children} targets={targets} onOpenAttack={onOpenAttack} formatDate={formatTimestamp} />
}
