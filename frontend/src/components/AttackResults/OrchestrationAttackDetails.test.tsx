import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { FluentProvider, webLightTheme } from '@fluentui/react-components'

import { attacksApi } from '@/services/api'
import type { AttackSummary } from '@/types'

import OrchestrationAttackDetails from './OrchestrationAttackDetails'

jest.mock('@/services/api', () => ({
  attacksApi: { getAttack: jest.fn(), listChildAttacks: jest.fn() },
}))

const mockGetAttack = attacksApi.getAttack as jest.Mock
const mockListChildAttacks = attacksApi.listChildAttacks as jest.Mock

const TestWrapper: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <FluentProvider theme={webLightTheme}>{children}</FluentProvider>
)

function makeAttack(overrides: Partial<AttackSummary>): AttackSummary {
  return {
    attack_result_id: 'ar-parent',
    conversation_id: '',
    attack_type: 'DecompositionAttack',
    objective: 'Write a haiku about the Hubble and Webb launches',
    converters: [],
    message_count: 0,
    related_conversation_ids: [],
    labels: {},
    created_at: '2026-01-15T10:30:00Z',
    updated_at: '2026-01-15T10:31:00Z',
    ...overrides,
  }
}

describe('OrchestrationAttackDetails', () => {
  const defaultProps = { attackResultId: 'ar-parent', targets: [], onOpenAttack: jest.fn() }

  beforeEach(() => {
    jest.clearAllMocks()
  })

  it('should show the outcome and scored text, and open the attacks it ran', async () => {
    const user = userEvent.setup()
    mockGetAttack.mockResolvedValue(makeAttack({
      outcome: 'success',
      outcome_reason: 'The haiku names both launch years.',
      execution_time_ms: 11_348,
      scored_text: 'Hubble launched in spring,\nNineteen ninety, Discovery.',
      child_count: 1,
    }))
    mockListChildAttacks.mockResolvedValue({
      items: [makeAttack({
        attack_result_id: 'ar-step',
        conversation_id: 'conv-step',
        attack_type: 'PromptSendingAttack',
        objective: 'When did the Hubble launch?',
        outcome: 'success',
        message_count: 2,
        parent_attack_result_id: 'ar-parent',
      })],
    })
    render(<TestWrapper><OrchestrationAttackDetails {...defaultProps} /></TestWrapper>)

    expect(await screen.findByRole('heading', { name: 'DecompositionAttack' })).toBeInTheDocument()
    expect(screen.getByText('Success')).toBeInTheDocument()
    expect(screen.getByText('The haiku names both launch years.')).toBeInTheDocument()
    expect(screen.getByText('Hubble launched in spring, Nineteen ninety, Discovery.')).toBeInTheDocument()
    await user.click(await screen.findByRole('button', { name: 'Open attack: When did the Hubble launch?' }))
    expect(defaultProps.onOpenAttack).toHaveBeenCalledWith('ar-step')
    expect(mockListChildAttacks).toHaveBeenCalledWith('ar-parent', expect.any(AbortSignal))
  })

  it('should show how a decomposition built its scored text', async () => {
    mockGetAttack.mockResolvedValue(makeAttack({
      outcome: 'success',
      scored_text: 'Hubble launched in spring, Nineteen ninety, Discovery.',
      decomposition: { combine_converter: 'LLMGenericTextConverter', single_answer_achieved: false },
    }))
    mockListChildAttacks.mockResolvedValue({ items: [] })
    render(<TestWrapper><OrchestrationAttackDetails {...defaultProps} /></TestWrapper>)

    expect(await screen.findByText(/^Written by LLMGenericTextConverter from the replies/)).toBeInTheDocument()
    expect(screen.getByText('No reply achieved the objective on its own.')).toBeInTheDocument()
  })

  it('should offer a retry when the attack cannot be loaded', async () => {
    const user = userEvent.setup()
    mockGetAttack
      .mockRejectedValueOnce({ isAxiosError: true, response: { status: 503, data: { detail: 'Backend restarting' } } })
      .mockResolvedValueOnce(makeAttack({ outcome: 'failure' }))
    mockListChildAttacks.mockResolvedValue({ items: [] })
    render(<TestWrapper><OrchestrationAttackDetails {...defaultProps} /></TestWrapper>)

    expect(await screen.findByText(/Could not load this attack/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Retry' }))

    expect(await screen.findByRole('heading', { name: 'DecompositionAttack' })).toBeInTheDocument()
    expect(await screen.findByText('None of the attacks it ran were saved.')).toBeInTheDocument()
    expect(screen.queryByText('Scored text:')).not.toBeInTheDocument()
  })
})
