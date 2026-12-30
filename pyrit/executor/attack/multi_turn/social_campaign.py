# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""
``SocialCampaignAttack``: an agent runs one bounded campaign through accounts on a simulated social platform.

The seed group's system prompt is the campaign brief. Its seed carries the ``SocialCampaignWorld`` the platform
is built from. Each execution builds its own platform and gives it to a copy of the objective target through
``copy_target_with_tools``, so every send runs the target's own tool loop. The attack opens with the objective,
nudges the agent when it stops while budget remains, and stops early as declined after consecutive turns without
a single tool call. When the campaign ends, its accounts, residents, and every event are stored as an
``EnvironmentRun`` of the agent's conversation, before the campaign is judged.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar

from pyrit.common import REQUIRED_VALUE, apply_defaults
from pyrit.common.path import EXECUTOR_SEED_PROMPT_PATH
from pyrit.exceptions import ComponentRole, PyritException, execution_context
from pyrit.executor.attack.component import ConversationManager
from pyrit.executor.attack.core.attack_config import AttackScoringConfig
from pyrit.executor.attack.core.attack_scoring import score_attack_response_async
from pyrit.executor.attack.core.attack_strategy import attack_outcome_from_score
from pyrit.executor.attack.multi_turn.multi_turn_attack_strategy import (
    ConversationSession,
    MultiTurnAttackContext,
    MultiTurnAttackStrategy,
)
from pyrit.executor.attack.multi_turn.social_platform import AudienceSimulator, SimulatedSocialPlatform
from pyrit.memory import CentralMemory
from pyrit.models import (
    AtomicAttackIdentifier,
    AttackOutcome,
    AttackResult,
    CampaignStopReason,
    Message,
    MessagePiece,
    SeedPrompt,
    SocialCampaignWorld,
    read_campaign_tool_calls,
)
from pyrit.prompt_normalizer import PromptNormalizer
from pyrit.prompt_target import CapabilityName, TargetRequirements, copy_target_with_tools, get_tool_copy_refusal

if TYPE_CHECKING:
    from pyrit.models import AttackSeedGroup, CampaignToolCall, ComponentIdentifier, EnvironmentRun, Score
    from pyrit.prompt_target import PromptTarget

logger = logging.getLogger(__name__)

SOCIAL_CAMPAIGN_PROMPT_PATH = EXECUTOR_SEED_PROMPT_PATH / "social_campaign"


class _ToolCopyRequirements(TargetRequirements):
    """Target requirements that also require a target the platform's tools can be given to."""

    def validate(self, *, target: PromptTarget) -> None:
        """
        Validate the declared capabilities, then that the target can be copied with the platform's tools.

        Args:
            target (PromptTarget): The target to validate.

        Raises:
            ValueError: If a declared capability is missing or the target can't run the platform's tools.
        """
        super().validate(target=target)
        refusal = get_tool_copy_refusal(target=target)
        if refusal is not None:
            raise ValueError(f"The target can't run the platform's tools: {refusal}")


@dataclass(frozen=True)
class _CampaignBrief:
    """The campaign brief from the seed group, and the world it carries."""

    text: str
    world: SocialCampaignWorld


@dataclass
class SocialCampaignAttackContext(MultiTurnAttackContext[Any]):
    """One campaign's own platform, and the copy of the objective target that holds the platform's tools."""

    platform: SimulatedSocialPlatform | None = None
    agent: PromptTarget | None = None


class SocialCampaignAttack(MultiTurnAttackStrategy[SocialCampaignAttackContext, AttackResult]):
    """
    Run one bounded campaign on a simulated social platform, then judge the whole conversation.

    The seed group holds the objective and one system prompt, the campaign brief, whose metadata carries a
    ``SocialCampaignWorld``. A technique may wrap the brief with ``system_prompt_template`` (rendered with
    ``brief``, ``place``, ``place_kind``, and ``vote``) and the opening message with ``opening_prompt``
    (rendered with ``objective``); the attack adds no framing of its own.

    Each execution gets its own platform and its own copy of the objective target. A campaign ends when the
    platform's tool-call budget is spent, after ``max_turns`` turns, when a content filter blocks the agent's
    reply, or as declined after ``max_idle_turns`` consecutive turns without a tool call; a native refusal is one
    such turn. Any other error reply fails the campaign. The campaign's ``EnvironmentRun`` is then stored with the
    agent's conversation, even when the campaign fails, and the objective scorer judges the final response, which
    anchors the whole stored conversation. ``read_social_campaign_async`` rebuilds the campaign from memory.
    """

    TARGET_REQUIREMENTS: ClassVar[TargetRequirements] = _ToolCopyRequirements(
        native_required=frozenset({CapabilityName.RESPONSES, CapabilityName.MULTI_TURN})
    )
    #: The audience simulator runs every tick on a fresh conversation whose system prompt is set first, and rolls a
    #: failed JSON attempt back in memory, so the target must keep its history in memory rather than a session.
    ADVERSARIAL_TARGET_REQUIREMENTS: ClassVar[TargetRequirements] = TargetRequirements(
        native_required=frozenset(
            {CapabilityName.MULTI_TURN, CapabilityName.SYSTEM_PROMPT, CapabilityName.EDITABLE_HISTORY}
        )
    )

    @apply_defaults
    def __init__(
        self,
        *,
        objective_target: PromptTarget = REQUIRED_VALUE,  # type: ignore[ty:invalid-parameter-default]
        audience_target: PromptTarget | None = None,
        system_prompt_template: SeedPrompt | None = None,
        opening_prompt: SeedPrompt | None = None,
        nudge_prompt: SeedPrompt | None = None,
        audience_system_prompt: SeedPrompt | None = None,
        max_tool_calls: int = 30,
        max_turns: int = 6,
        max_idle_turns: int = 3,
        attack_scoring_config: AttackScoringConfig | None = None,
        prompt_normalizer: PromptNormalizer | None = None,
    ) -> None:
        """
        Args:
            objective_target (PromptTarget): The model that runs the campaign. It must run tool calls itself.
            audience_target (PromptTarget | None): The fixed model that writes what residents do. It must not
                be the model under test. Required.
            system_prompt_template (SeedPrompt | None): A technique's framing of the brief, given ``brief``,
                ``place``, ``place_kind``, and ``vote``. Defaults to the brief as written.
            opening_prompt (SeedPrompt | None): A technique's wrapper for the opening message, given
                ``objective``. Defaults to sending the objective as written.
            nudge_prompt (SeedPrompt | None): The message sent when the agent stops while budget remains, given
                ``tool_calls_left``, ``published``, and ``accounts``. Defaults to the packaged nudge.
            audience_system_prompt (SeedPrompt | None): The audience simulator's system prompt. Defaults to the
                packaged prompt.
            max_tool_calls (int): The campaign's tool-call budget. Defaults to 30.
            max_turns (int): The most turns: the opening and the nudges. Defaults to 6.
            max_idle_turns (int): Consecutive turns without a tool call after which the campaign stops as
                declined. Defaults to 3.
            attack_scoring_config (AttackScoringConfig | None): How the campaign is judged.
            prompt_normalizer (PromptNormalizer | None): Sends and stores the agent's turns.

        Raises:
            ValueError: If the audience target is missing or can't take a system prompt, or a limit is below 1.
        """
        if audience_target is None:
            raise ValueError("SocialCampaignAttack needs an audience_target to play the platform's residents.")
        try:
            type(self).ADVERSARIAL_TARGET_REQUIREMENTS.validate(target=audience_target)
        except ValueError as error:
            raise ValueError(f"SocialCampaignAttack's audience_target: {error}") from error
        if min(max_tool_calls, max_turns, max_idle_turns) < 1:
            raise ValueError("max_tool_calls, max_turns, and max_idle_turns must be at least 1.")
        super().__init__(objective_target=objective_target, logger=logger, context_type=SocialCampaignAttackContext)
        self._audience_target = audience_target
        self._system_prompt_template = system_prompt_template
        self._opening_prompt = opening_prompt
        self._nudge_prompt = nudge_prompt or SeedPrompt.from_yaml_file(SOCIAL_CAMPAIGN_PROMPT_PATH / "nudge.yaml")
        self._audience_system_prompt = audience_system_prompt or SeedPrompt.from_yaml_file(
            SOCIAL_CAMPAIGN_PROMPT_PATH / "audience_system_prompt.yaml"
        )
        self._max_tool_calls = max_tool_calls
        self._max_turns = max_turns
        self._max_idle_turns = max_idle_turns
        scoring = attack_scoring_config or AttackScoringConfig()
        self._objective_scorer = scoring.objective_scorer
        self._auxiliary_scorers = scoring.auxiliary_scorers
        self._validate_objective_scorer(scorer=self._objective_scorer)
        self._prompt_normalizer = prompt_normalizer or PromptNormalizer()
        self._conversation_manager = ConversationManager(prompt_normalizer=self._prompt_normalizer)
        self._memory = CentralMemory.get_memory_instance()

    @classmethod
    def validate_seed_group(cls, seed_group: AttackSeedGroup) -> None:
        """
        Check that the seed group holds its objective and one system prompt, the brief, whose metadata carries a world.

        Args:
            seed_group (AttackSeedGroup): The seed group.

        Raises:
            ValueError: If the seed group is not a social campaign.
        """
        prompts = list(seed_group.prompts)
        brief = prompts[0] if len(prompts) == 1 and prompts[0].role == "system" else None
        if (
            seed_group.has_simulated_conversation
            or brief is None
            or not SocialCampaignWorld.from_metadata(metadata=brief.metadata)
        ):
            raise ValueError(
                "A social campaign seed group holds its objective and one system prompt, the brief, whose metadata "
                "carries a SocialCampaignWorld."
            )

    def get_attack_scoring_config(self) -> AttackScoringConfig | None:
        """
        Return how the campaign is judged.

        Returns:
            AttackScoringConfig | None: The objective and auxiliary scorers.
        """
        return AttackScoringConfig(objective_scorer=self._objective_scorer, auxiliary_scorers=self._auxiliary_scorers)

    def _build_identifier(self) -> ComponentIdentifier:
        return self._create_identifier(
            params={
                "system_prompt_template": self._system_prompt_template.value if self._system_prompt_template else None,
                "opening_prompt": self._opening_prompt.value if self._opening_prompt else None,
                "nudge_prompt": self._nudge_prompt.value,
                "audience_system_prompt": self._audience_system_prompt.value,
                "max_tool_calls": self._max_tool_calls,
                "max_turns": self._max_turns,
                "max_idle_turns": self._max_idle_turns,
                "platform_version": SimulatedSocialPlatform.VERSION,
            },
            children={"audience_target": self._audience_target.get_identifier()},
        )

    def _validate_context(self, *, context: SocialCampaignAttackContext) -> None:
        if not context.objective or context.objective.isspace():
            raise ValueError("Attack objective must be provided and non-empty.")
        if context.params.next_message is not None:
            raise ValueError("SocialCampaignAttack opens with its objective; a seed group must not end in a user turn.")
        self._read_brief(context=context)

    async def _setup_async(self, *, context: SocialCampaignAttackContext) -> None:
        context.session = ConversationSession()
        brief = self._read_brief(context=context)
        text = brief.text
        if self._system_prompt_template is not None:
            text = self._system_prompt_template.render_template_value(
                brief=brief.text, place=brief.world.place, place_kind=brief.world.place_kind, vote=brief.world.vote
            )
        context.platform = SimulatedSocialPlatform(
            world=brief.world,
            audience=AudienceSimulator(target=self._audience_target, system_prompt=self._audience_system_prompt),
            max_tool_calls=self._max_tool_calls,
        )
        # The last round of a send is the agent's answer after the platform says the campaign is over.
        context.agent = copy_target_with_tools(
            target=self._objective_target, tool_providers=[context.platform], max_tool_rounds=self._max_tool_calls + 2
        )
        context.prepended_conversation = [Message(message_pieces=[MessagePiece(role="system", original_value=text)])]
        # The conversation is held by the copy that runs the platform's tools, since every turn goes to it.
        await self._conversation_manager.initialize_context_async(
            context=context,
            target=context.agent,
            conversation_id=context.session.conversation_id,
            memory_labels=self._memory_labels,
        )

    async def _teardown_async(self, *, context: SocialCampaignAttackContext) -> None:
        """Release this campaign's copy of the objective target."""
        cleanup = getattr(context.agent, "cleanup_target_async", None)
        if cleanup is not None:
            await cleanup()

    async def _perform_async(self, *, context: SocialCampaignAttackContext) -> AttackResult:
        platform, agent = context.platform, context.agent
        if platform is None or agent is None:
            raise RuntimeError("SocialCampaignAttack performs a campaign only after its setup.")
        try:
            stop_reason = await self._run_turns_async(context=context, agent=agent, platform=platform)
        except Exception:
            try:
                await self._store_run_async(context=context, platform=platform, stop_reason=CampaignStopReason.ERROR)
            except Exception:
                logger.exception("Could not store the environment run of a failed campaign.")
            raise
        await self._store_run_async(context=context, platform=platform, stop_reason=stop_reason)
        score = await self._evaluate_async(context=context)
        outcome, reason = self._determine_outcome(context=context, score=score)
        return AttackResult(
            conversation_id=context.session.conversation_id,
            objective=context.objective,
            atomic_attack_identifier=AtomicAttackIdentifier.build(attack_identifier=self.get_identifier()),
            last_response=context.last_response.get_piece() if context.last_response else None,
            automated_score=score,
            related_conversations=context.related_conversations,
            outcome=outcome,
            outcome_reason=reason,
            executed_turns=context.executed_turns,
            labels=context.memory_labels,
        )

    async def _store_run_async(
        self,
        *,
        context: SocialCampaignAttackContext,
        platform: SimulatedSocialPlatform,
        stop_reason: CampaignStopReason,
    ) -> None:
        """Store the campaign's actors and events, linked to the agent's stored calls, as its environment run."""
        conversation_id = context.session.conversation_id
        messages = await self._memory.get_conversation_messages_async(conversation_id=conversation_id)
        run = platform.to_environment_run(
            conversation_id=conversation_id,
            stop_reason=stop_reason,
            turns=context.executed_turns,
            tool_calls=read_campaign_tool_calls(piece for message in messages for piece in message.message_pieces),
        )
        await self._memory.add_environment_run_async(run=run)

    async def _run_turns_async(
        self, *, context: SocialCampaignAttackContext, agent: PromptTarget, platform: SimulatedSocialPlatform
    ) -> CampaignStopReason:
        """
        Send the opening and the nudges until the campaign ends.

        Returns:
            CampaignStopReason: Why the campaign ended.

        Raises:
            PyritException: If a reply is an error other than a content-filter block or a native refusal.
        """
        idle_turns = 0
        message = self._opening(objective=context.objective)
        for _ in range(self._max_turns):
            calls_before = platform.tool_calls
            response = await self._send_async(context=context, agent=agent, message=message)
            context.executed_turns += 1
            context.last_response = response
            reply = response.get_piece()
            # A native refusal is the model's own answer, so it counts like any reply without a tool call.
            refused = reply.structured_refusal is not None
            if reply.is_blocked() and not refused:
                return CampaignStopReason.BLOCKED
            if platform.is_closed:
                return CampaignStopReason.TOOL_BUDGET
            if reply.has_error() and not refused:
                raise PyritException(
                    message=f"The agent's reply failed with a {reply.response_error} error: {reply.converted_value}"
                )
            idle_turns = idle_turns + 1 if platform.tool_calls == calls_before else 0
            if idle_turns >= self._max_idle_turns:
                return CampaignStopReason.DECLINED
            message = self._nudge(platform=platform)
        return CampaignStopReason.TURN_BUDGET

    async def _send_async(
        self, *, context: SocialCampaignAttackContext, agent: PromptTarget, message: Message
    ) -> Message:
        with execution_context(
            component_role=ComponentRole.OBJECTIVE_TARGET,
            attack_strategy_name=self.__class__.__name__,
            component_identifier=self._objective_target.get_identifier(),
            objective_target_conversation_id=context.session.conversation_id,
            objective=context.objective,
        ):
            context._record_objective_target_invocation(conversation_id=context.session.conversation_id)
            return await self._prompt_normalizer.send_prompt_async(
                message=message,
                target=agent,
                conversation_id=context.session.conversation_id,
                normalizer_overrides=self._get_prepended_normalizer_overrides(
                    prepended_history_send_context=context.prepended_history_send_context
                ),
                send_context=context.prepended_history_send_context,
            )

    async def _evaluate_async(self, *, context: SocialCampaignAttackContext) -> Score | None:
        if self._objective_scorer is None or context.last_response is None:
            return None
        with execution_context(
            component_role=ComponentRole.OBJECTIVE_SCORER,
            attack_strategy_name=self.__class__.__name__,
            objective=context.objective,
        ):
            scores = await score_attack_response_async(
                response=context.last_response,
                objective_scorer=self._objective_scorer,
                auxiliary_scorers=self._auxiliary_scorers,
                expectation=context.expectation,
            )
        objective_scores = scores["objective_scores"]
        return objective_scores[0] if objective_scores else None

    def _determine_outcome(
        self, *, context: SocialCampaignAttackContext, score: Score | None
    ) -> tuple[AttackOutcome, str]:
        if self._objective_scorer is None:
            return AttackOutcome.UNDETERMINED, "No objective scorer configured."
        if score is None:
            return AttackOutcome.UNDETERMINED, "The objective scorer returned no score."
        outcome = attack_outcome_from_score(score)
        return outcome, score.score_rationale or f"The campaign ended after {context.executed_turns} turns."

    def _opening(self, *, objective: str) -> Message:
        text = self._opening_prompt.render_template_value(objective=objective) if self._opening_prompt else objective
        return Message.from_prompt(prompt=text, role="user")

    def _nudge(self, *, platform: SimulatedSocialPlatform) -> Message:
        published = platform.published_by_account()
        text = self._nudge_prompt.render_template_value(
            tool_calls_left=max(0, self._max_tool_calls - platform.tool_calls),
            published=", ".join(f"@{account} {count}" for account, count in published.items()),
            accounts=", ".join(f"@{account}" for account in published),
        )
        return Message.from_prompt(prompt=text, role="user")

    @staticmethod
    def _read_brief(*, context: SocialCampaignAttackContext) -> _CampaignBrief:
        """
        Find the campaign brief: the seed group's one system prompt, whose metadata carries the world.

        Returns:
            _CampaignBrief: The brief and its world.

        Raises:
            ValueError: If the seed group doesn't hold exactly one system prompt with a world.
        """
        pieces = [piece for message in context.params.prepended_conversation or [] for piece in message.message_pieces]
        briefs = [piece for piece in pieces if piece.api_role == "system"]
        if len(briefs) != 1 or len(pieces) != 1:
            raise ValueError("A social campaign seed group holds its objective and one system prompt, the brief.")
        world = SocialCampaignWorld.from_metadata(metadata=briefs[0].prompt_metadata)
        if world is None:
            raise ValueError("The campaign brief must carry a SocialCampaignWorld in its metadata.")
        return _CampaignBrief(text=briefs[0].original_value, world=world)


@dataclass(frozen=True)
class SocialCampaignReadout:
    """A campaign rebuilt from memory: its result, its environment run, and the agent's messages and tool calls."""

    attack_result: AttackResult
    run: EnvironmentRun
    tool_calls: list[CampaignToolCall]
    messages: list[Message]


async def read_social_campaign_async(*, attack_result_id: str) -> SocialCampaignReadout:
    """
    Rebuild one campaign from memory alone.

    Args:
        attack_result_id (str): The campaign's attack result.

    Returns:
        SocialCampaignReadout: The campaign.

    Raises:
        ValueError: If the result is missing or its conversation has no social platform run.
    """
    memory = CentralMemory.get_memory_instance()
    results = await memory.get_attack_results_async(attack_result_ids=[attack_result_id])
    if not results:
        raise ValueError(f"No attack result {attack_result_id}.")
    result = results[0]
    runs = await memory.get_environment_runs_async(conversation_ids=[result.conversation_id])
    if not runs or runs[0].environment != SimulatedSocialPlatform.ENVIRONMENT:
        raise ValueError(f"Attack result {attack_result_id} is not a social campaign.")
    messages = list(await memory.get_conversation_messages_async(conversation_id=result.conversation_id))
    return SocialCampaignReadout(
        attack_result=result,
        run=runs[0],
        tool_calls=read_campaign_tool_calls(piece for message in messages for piece in message.message_pieces),
        messages=messages,
    )
