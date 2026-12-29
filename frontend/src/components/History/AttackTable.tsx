import { useState, type CSSProperties, type KeyboardEvent, type MouseEvent } from 'react'

import {
  Text,
  Button,
  Badge,
  MessageBar,
  MessageBarActions,
  MessageBarBody,
  Spinner,
  Tooltip,
  Table,
  TableBody,
  TableCell,
  TableHeader,
  TableHeaderCell,
  TableRow,
} from '@fluentui/react-components'
import { ChevronDownRegular, ChevronRightRegular } from '@fluentui/react-icons'

import OutcomeBadge from '@/components/OutcomeBadge'
import RegistryIdentityRow from '@/components/Registry/RegistryIdentityRow'
import { useChildAttacks } from '@/hooks/useChildAttacks'
import type { AttackSummary, TargetInstance } from '@/types'
import { resolveTargetByIdentifierHash } from '@/utils/targetIdentity'

import { useAttackHistoryStyles } from './AttackHistory.styles'

const COLUMN_COUNT = 7
const INDENT_STEP = '1.5rem'

interface AttackTableProps {
  readonly attacks: AttackSummary[]
  readonly targets?: TargetInstance[]
  readonly onOpenAttack: (attackResultId: string) => void
  readonly formatDate: (dateStr: string) => string
}

/** What a row needs from the table, at any depth. */
interface RowOptions {
  readonly targets: TargetInstance[]
  readonly onOpenAttack: (attackResultId: string) => void
  readonly formatDate: (dateStr: string) => string
}

export default function AttackTable({ attacks, targets = [], onOpenAttack, formatDate }: AttackTableProps) {
  const styles = useAttackHistoryStyles()
  const options: RowOptions = { targets, onOpenAttack, formatDate }

  return (
    <Table className={styles.table} data-testid="attacks-table">
      <TableHeader>
        <TableRow>
          <TableHeaderCell className={styles.colStatus}>Status</TableHeaderCell>
          <TableHeaderCell className={styles.colObjective}>Objective</TableHeaderCell>
          <TableHeaderCell className={styles.colTarget}>Target</TableHeaderCell>
          <TableHeaderCell className={styles.colOperator}>Operator</TableHeaderCell>
          <TableHeaderCell className={styles.colOperation}>Operation</TableHeaderCell>
          <TableHeaderCell className={styles.colLabels}>Labels</TableHeaderCell>
          <TableHeaderCell className={styles.colDate}>Last Update</TableHeaderCell>
        </TableRow>
      </TableHeader>
      <TableBody>
        {attacks.map((attack: AttackSummary) => (
          <AttackRow key={attack.attack_result_id} attack={attack} depth={0} options={options} />
        ))}
      </TableBody>
    </Table>
  )
}

interface AttackRowProps {
  readonly attack: AttackSummary
  /** How many expanded rows this row is nested under. */
  readonly depth: number
  readonly options: RowOptions
}

/** One attack, which expands to the attacks it ran, such as a decomposition's steps. */
function AttackRow({ attack, depth, options }: AttackRowProps) {
  const styles = useAttackHistoryStyles()
  const { targets, onOpenAttack, formatDate } = options
  const [targetExpanded, setTargetExpanded] = useState(false)
  const [childrenExpanded, setChildrenExpanded] = useState(false)
  const target = attack.target
  const resolution = target ? resolveTargetByIdentifierHash(target.identifier_hash, targets) : null
  const registeredTarget = resolution?.status === 'resolved' ? resolution.target : null
  const targetName = target
    ? target.target_registry_name || target.binding?.source_name
      || registeredTarget?.target_registry_name || 'Unnamed target'
    : '—'
  const otherLabels = Object.entries(attack.labels).filter(([key]: [string, string]) => key !== 'source')
  const objective = attack.objective || 'No objective'
  const childCount = attack.child_count ?? 0
  const childAttacksLabel = childCount === 1 ? 'the attack' : `the ${childCount} attacks`

  return (
    <RegistryIdentityRow
      name={targetName}
      identity={target?.identifier ?? registeredTarget?.identifier ?? target ?? null}
      columns={COLUMN_COUNT}
      expanded={targetExpanded}
      onToggle={() => { setTargetExpanded((current: boolean) => !current) }}
      nameCellClassName={styles.colTarget}
      rowClassName={styles.clickableRow}
      rowTestId={`attack-row-${attack.attack_result_id}`}
      rowProps={{
        onClick: () => { onOpenAttack(attack.attack_result_id) },
        onKeyDown: (event: KeyboardEvent<HTMLTableRowElement>) => {
          if (event.target !== event.currentTarget) return
          if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault()
            onOpenAttack(attack.attack_result_id)
          }
        },
        tabIndex: 0,
        'aria-label': `Open attack: ${objective}`,
      }}
      leadingCell={<>
        <TableCell>
          <OutcomeBadge outcome={attack.outcome} testId={`outcome-badge-${attack.attack_result_id}`} />
        </TableCell>
        <TableCell className={styles.colObjective}>
          <div className={styles.objectiveLine} style={indent(depth)}>
            {childCount > 0 ? (
              <Button
                appearance="subtle"
                size="small"
                className={styles.expandSlot}
                icon={childrenExpanded ? <ChevronDownRegular /> : <ChevronRightRegular />}
                aria-expanded={childrenExpanded}
                aria-label={`${childrenExpanded ? 'Hide' : 'Show'} ${childAttacksLabel} run by: ${objective}`}
                onClick={(event: MouseEvent<HTMLButtonElement>) => {
                  event.stopPropagation()
                  setChildrenExpanded((current: boolean) => !current)
                }}
                data-testid={`attack-children-toggle-${attack.attack_result_id}`}
              />
            ) : <span className={styles.expandSlot} />}
            <Button
              appearance="transparent"
              className={styles.objectiveCell}
              aria-label={`Open attack: ${objective}`}
              onClick={(event: MouseEvent<HTMLButtonElement>) => {
                event.stopPropagation()
                onOpenAttack(attack.attack_result_id)
              }}
              data-testid={`attack-objective-${attack.attack_result_id}`}
            >
              {attack.objective || '—'}
            </Button>
          </div>
        </TableCell>
      </>}
      additionalRows={childrenExpanded && (
        <ChildAttackRows parentAttackResultId={attack.attack_result_id} depth={depth + 1} options={options} />
      )}
    >
      <TableCell>
        <Text size={200} className={styles.nowrap}>{attack.operator || '—'}</Text>
      </TableCell>
      <TableCell>
        <Text size={200} className={styles.nowrap}>{attack.operation_name || '—'}</Text>
      </TableCell>
      <TableCell>
        {otherLabels.length > 0 ? (
          <div className={styles.badgeGroup}>
            {otherLabels.slice(0, 2).map(([key, value]: [string, string]) => (
              <Badge key={key} appearance="tint" size="small" color="brand">{key}: {value}</Badge>
            ))}
            {otherLabels.length > 2 && (
              <Tooltip
                content={otherLabels.map(([key, value]: [string, string]) => `${key}: ${value}`).join(', ')}
                relationship="label"
              >
                <Badge appearance="tint" size="small" color="brand">
                  +{otherLabels.length - 2}
                </Badge>
              </Tooltip>
            )}
          </div>
        ) : (
          <Text size={200} className={styles.emptyValue}>—</Text>
        )}
      </TableCell>
      <TableCell>
        <Text size={200} className={styles.nowrap}>{formatDate(attack.updated_at)}</Text>
      </TableCell>
    </RegistryIdentityRow>
  )
}

interface ChildAttackRowsProps {
  readonly parentAttackResultId: string
  readonly depth: number
  readonly options: RowOptions
}

/** The attacks an expanded row's attack ran, loaded when the row is expanded. */
function ChildAttackRows({ parentAttackResultId, depth, options }: ChildAttackRowsProps) {
  const { children, error, retry } = useChildAttacks(parentAttackResultId)
  if (children !== null) {
    return <>{children.map((child: AttackSummary) => (
      <AttackRow key={child.attack_result_id} attack={child} depth={depth} options={options} />
    ))}</>
  }
  return (
    <TableRow>
      <TableCell colSpan={COLUMN_COUNT}>
        <div style={indent(depth)}>
          {error ? (
            <MessageBar intent="error">
              <MessageBarBody>Could not load the attacks it ran: {error}</MessageBarBody>
              <MessageBarActions><Button onClick={retry}>Retry</Button></MessageBarActions>
            </MessageBar>
          ) : <Spinner size="tiny" labelPosition="after" label="Loading the attacks it ran..." />}
        </div>
      </TableCell>
    </TableRow>
  )
}

function indent(depth: number): CSSProperties {
  return { paddingInlineStart: `calc(${depth} * ${INDENT_STEP})` }
}
