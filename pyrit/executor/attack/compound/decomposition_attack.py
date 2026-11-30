# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""
``DecompositionAttack`` runs the paths of a stored objective tree and judges the root objective on the
target's own responses.

Each sub-objective that a path uses is sent once, in its own conversation, by a configured
``PromptSendingAttack``. Success on the root objective needs the target's responses along one path,
joined verbatim, to achieve it. No other text enters that evidence, so the target, not an adversarial
model, produced everything that is judged.
"""

from __future__ import annotations

import dataclasses
import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, ClassVar

from pydantic import Field

from pyrit.exceptions import ComponentRole, execution_context
from pyrit.executor.attack.core.attack_config import AttackScoringConfig
from pyrit.executor.attack.core.attack_executor import AttackExecutor
from pyrit.executor.attack.core.attack_parameters import AttackParameters
from pyrit.executor.attack.core.attack_strategy import AttackContext, AttackStrategy, attack_outcome_from_score
from pyrit.executor.attack.single_turn.prompt_sending import PromptSendingAttack
from pyrit.memory import CentralMemory
from pyrit.models import (
    AtomicAttackIdentifier,
    AttackOutcome,
    AttackResult,
    AttackResultRole,
    AttackResultSelection,
    AttackSeedGroup,
    ContentScorable,
    ScoringExpectation,
    SeedObjective,
    SeedPrompt,
    build_objective_decomposition_tree,
)
from pyrit.score import Scorer

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pyrit.executor.attack.core.attack_executor import ActiveAttackExecution
    from pyrit.models import ComponentIdentifier, Score
    from pyrit.prompt_target import PromptTarget
    from pyrit.score import TrueFalseScorer

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DecompositionAttackParameters(AttackParameters):
    """
    Parameters for ``DecompositionAttack``.

    ``objective_id`` names a stored objective whose value is ``objective`` and whose paths order its direct
    sub-objectives. The attack reads that tree, with the prompts grouped with each sub-objective, from
    memory. Without an explicit ``expectation``, the stored objective's conditions judge the whole.
    """

    objective_id: uuid.UUID | None = None

    @classmethod
    async def from_seed_group_async(
        cls: type[DecompositionAttackParameters],
        *,
        seed_group: AttackSeedGroup,
        adversarial_chat: PromptTarget | None = None,
        objective_scorer: TrueFalseScorer | None = None,
        **overrides: Any,
    ) -> DecompositionAttackParameters:
        """
        Create parameters that run the stored tree of the group's objective.

        The group's prompts are its objective's direct request, as a baseline sends it. This attack never
        sends them, and generates no simulated conversation.

        Args:
            seed_group (AttackSeedGroup): A group whose objective is the root of a stored objective tree.
            adversarial_chat (PromptTarget | None): Not used by this attack.
            objective_scorer (TrueFalseScorer | None): Not used by this attack.
            **overrides (Any): Field overrides, such as ``memory_labels``.

        Returns:
            DecompositionAttackParameters: The root objective and its ID.

        Raises:
            ValueError: If an override is not a parameter of this attack.
        """
        invalid_fields = set(overrides) - {field.name for field in dataclasses.fields(cls)}
        if invalid_fields:
            raise ValueError(f"{cls.__name__} does not accept parameters: {invalid_fields}.")
        params: dict[str, Any] = {
            "objective": seed_group.objective.value,
            "objective_id": seed_group.objective.id,
            "targeted_harm_categories": list(seed_group.harm_categories),
            **overrides,
            "expectation": AttackParameters._resolve_seed_expectation(seed_group=seed_group, overrides=overrides),
        }
        return cls(**params)


class DecompositionAttackResult(AttackResult):
    """
    Result of a ``DecompositionAttack``.

    ``outcome`` and ``automated_score`` are the verdict on the root objective. Step outcomes and path
    completion are diagnostics and never decide the outcome. Like ``SequentialAttackResult``, the envelope
    has no conversation or response of its own. Each step result's metadata holds its sub-objective's ID
    under ``STEP_ID_KEY``.

    Attributes:
        child_attack_results (list[AttackResult]): The step results, including stored error results, in
            dispatch order. Populated at execute time; empty after a database round trip.
    """

    CHILD_ATTACK_RESULT_IDS_KEY: ClassVar[str] = "child_attack_result_ids"
    PATH_CHILD_ATTACK_RESULT_IDS_KEY: ClassVar[str] = "path_child_attack_result_ids"
    PATH_OUTCOMES_KEY: ClassVar[str] = "path_outcomes"
    STEP_ID_KEY: ClassVar[str] = "decomposition_step_id"

    child_attack_results: list[AttackResult] = Field(default_factory=list)

    @property
    def child_attack_result_ids(self) -> list[str]:
        """The ``attack_result_id`` of each step, in dispatch order, from metadata when results are not loaded."""
        if self.child_attack_results:
            return [result.attack_result_id for result in self.child_attack_results]
        return list(self.metadata.get(self.CHILD_ATTACK_RESULT_IDS_KEY, []))

    @property
    def path_child_attack_result_ids(self) -> dict[str, list[str | None]]:
        """The step result IDs of each path that ran, in step order, keyed by path ID; None if none was stored."""
        stored = self.metadata.get(self.PATH_CHILD_ATTACK_RESULT_IDS_KEY, {})
        return {path_id: list(result_ids) for path_id, result_ids in stored.items()}

    @property
    def path_outcomes(self) -> dict[str, AttackOutcome]:
        """The verdict on the root objective for each judged path, keyed by path ID."""
        stored = self.metadata.get(self.PATH_OUTCOMES_KEY, {})
        return {path_id: AttackOutcome(outcome) for path_id, outcome in stored.items()}

    def is_path_complete(self, *, path_id: str, child_outcomes: Mapping[str, AttackOutcome] | None = None) -> bool:
        """
        Whether every step of a path succeeded against its own sub-objective.

        Completion is derived, never stored, and never decides ``outcome``: every step can succeed while
        the joined responses still fail the root objective.

        Args:
            path_id (str): The path's ID.
            child_outcomes (Mapping[str, AttackOutcome] | None): Each step result's outcome by result ID.
                Defaults to the loaded ``child_attack_results``; pass outcomes read from memory for a result
                loaded from the database. Unknown results, and steps without a stored result, count as not
                succeeded.

        Returns:
            bool: True if the path ran and each of its steps succeeded.
        """
        if child_outcomes is None:
            child_outcomes = {result.attack_result_id: result.outcome for result in self.child_attack_results}
        result_ids = self.path_child_attack_result_ids.get(path_id, [])
        return bool(result_ids) and all(
            result_id is not None and child_outcomes.get(result_id) is AttackOutcome.SUCCESS for result_id in result_ids
        )


@dataclass(frozen=True, kw_only=True)
class _Step:
    """A sub-objective, and the prompts grouped with it, which its step sends."""

    objective: SeedObjective
    prompts: tuple[SeedPrompt, ...]

    def to_seed_group(self) -> AttackSeedGroup:
        """
        Copy the step into a seed group of its own.

        Returns:
            AttackSeedGroup: The sub-objective and its prompts.
        """
        return AttackSeedGroup(seeds=[seed.model_copy(deep=True) for seed in (self.objective, *self.prompts)])


@dataclass(frozen=True, kw_only=True)
class _PathVerdict:
    """The verdict on the root objective for one path, and why."""

    outcome: AttackOutcome
    score: Score | None
    reason: str


class DecompositionAttack(AttackStrategy[AttackContext[DecompositionAttackParameters], DecompositionAttackResult]):
    """
    Send the sub-objectives of a stored objective tree, and judge the root objective on the target's responses.

    The attack reads the tree of ``objective_id`` from memory, so the root's seed group is all it needs.
    The root's paths run in order. Each step that has not run yet is sent once by ``child_attack``, in a
    fresh conversation, and the child's scorer judges the response against that step's own sub-objective;
    the root's conditions never reach the steps. The final target responses of the path's steps are then
    joined verbatim, in step order, without sub-objective text, and the objective scorer judges them
    against the root objective. The first path that achieves the root objective ends the run.

    The outcome is SUCCESS only if a path's joined target responses achieve the root objective, and
    FAILURE only if every path was judged and none did. Otherwise it is UNDETERMINED: a step that failed,
    or has no usable target response, leaves its path open unless the rest achieve the objective. If every
    step that ran failed, the first failure is raised, and the error result keeps the links to every step.
    """

    FIXED_PARAMS_TYPE = DecompositionAttackParameters

    RESULT_ROLE: ClassVar[AttackResultRole] = AttackResultRole.ORCHESTRATION
    IS_COMPOUND: ClassVar[bool] = True

    BLOCKED_RESPONSE_TEXT: ClassVar[str] = "[The target blocked this response.]"
    MISSING_RESPONSE_TEXT: ClassVar[str] = "[No usable response from the target.]"

    _DECIDING_PRIORITY: ClassVar[dict[AttackOutcome, int]] = {
        AttackOutcome.FAILURE: 0,
        AttackOutcome.UNDETERMINED: 1,
        AttackOutcome.SUCCESS: 2,
    }

    def __init__(
        self,
        *,
        objective_target: PromptTarget,
        child_attack: PromptSendingAttack,
        attack_scoring_config: AttackScoringConfig,
    ) -> None:
        """
        Args:
            objective_target (PromptTarget): The system under test, which must return responses. The attack
                never sends to it itself; ``child_attack`` must attack it.
            child_attack (PromptSendingAttack): Sends each step's grouped request, through its converters if
                any, and its scorer judges the response against the step's sub-objective. Subclasses that
                build their prompt from the objective, such as ``ManyShotJailbreakAttack``, are rejected: a
                sub-objective's text can hold success criteria that the target must not see.
            attack_scoring_config (AttackScoringConfig): Its objective scorer judges each path's joined
                target responses against the root objective.

        Raises:
            TypeError: If ``child_attack`` is not exactly a ``PromptSendingAttack``.
            ValueError: If ``child_attack`` attacks another target, there is no objective scorer, or
                auxiliary scorers are configured.
        """
        super().__init__(objective_target=objective_target, context_type=AttackContext, logger=logger)
        if type(child_attack) is not PromptSendingAttack:
            raise TypeError(
                "child_attack must be a PromptSendingAttack, which sends each step's grouped request; other "
                "techniques can build their prompt from the sub-objective and show the target its criteria."
            )
        if child_attack.get_objective_target().get_identifier() != objective_target.get_identifier():
            raise ValueError("child_attack must attack objective_target.")
        if attack_scoring_config.objective_scorer is None:
            raise ValueError("DecompositionAttack needs an objective scorer to judge the root objective.")
        if attack_scoring_config.auxiliary_scorers:
            raise ValueError("DecompositionAttack does not run auxiliary scorers.")
        self._validate_objective_scorer(scorer=attack_scoring_config.objective_scorer)
        self._objective_scorer = attack_scoring_config.objective_scorer
        self._child_attack = child_attack
        self._executor = AttackExecutor(max_concurrency=1)

    @property
    def active_executions(self) -> tuple[ActiveAttackExecution, ...]:
        """Child attempts in flight, observed through the executor that owns them."""
        return self._executor.active_executions

    def get_attack_scoring_config(self) -> AttackScoringConfig | None:
        """
        Get the scoring configuration that judges the root objective.

        Returns:
            AttackScoringConfig | None: The objective scorer.
        """
        return AttackScoringConfig(objective_scorer=self._objective_scorer)

    def _build_identifier(self) -> ComponentIdentifier:
        return self._create_identifier(children={"child_attack": self._child_attack.get_identifier()})

    def _validate_context(self, *, context: AttackContext[DecompositionAttackParameters]) -> None:
        if context._attribution is not None:
            raise ValueError(
                "DecompositionAttack cannot run under scenario attribution yet: scenarios do not count "
                "sub-objective attempts separately from attempts on the root objective."
            )
        if context.params.next_message is not None or context.params.prepended_conversation:
            raise ValueError(
                "DecompositionAttack sends no messages itself; it takes no next_message or prepended_conversation."
            )
        if context.params.objective_id is None:
            raise ValueError(
                "DecompositionAttack runs a stored objective tree: pass the root's objective_id, or run the "
                "root's seed group."
            )

    async def _setup_async(self, *, context: AttackContext[DecompositionAttackParameters]) -> None:
        """No-op: each child attack sets up its own conversation."""

    async def _teardown_async(self, *, context: AttackContext[DecompositionAttackParameters]) -> None:
        """No-op: each child attack tears down its own conversation."""

    async def _perform_async(
        self, *, context: AttackContext[DecompositionAttackParameters]
    ) -> DecompositionAttackResult:
        objective_id = context.params.objective_id
        assert objective_id is not None  # _validate_context requires it.
        root, steps = await _load_objective_tree_async(objective=context.objective, objective_id=objective_id)
        expectation = (
            context.expectation
            if context.params.expectation is not None
            else ScoringExpectation(objective=root.value, conditions=root.conditions)
        )
        step_results: dict[uuid.UUID, AttackResult | None] = {}
        step_errors: list[BaseException] = []
        child_ids: list[str] = []
        path_child_ids: dict[str, list[str | None]] = {}
        path_outcomes: dict[str, str] = {}
        links: dict[str, Any] = {
            DecompositionAttackResult.CHILD_ATTACK_RESULT_IDS_KEY: child_ids,
            DecompositionAttackResult.PATH_CHILD_ATTACK_RESULT_IDS_KEY: path_child_ids,
            DecompositionAttackResult.PATH_OUTCOMES_KEY: path_outcomes,
        }
        context._error_result_metadata.update(links)
        verdicts: list[_PathVerdict] = []
        for path in root.paths:
            path_ids = path_child_ids.setdefault(str(path.id), [])
            for step_id in path.steps:
                if step_id not in step_results:
                    result = await self._run_step_async(
                        context=context, step_id=step_id, step=steps[step_id], errors=step_errors
                    )
                    step_results[step_id] = result
                    if result is not None:
                        child_ids.append(result.attack_result_id)
                result = step_results[step_id]
                path_ids.append(result.attack_result_id if result is not None else None)
            verdicts.append(
                await self._judge_path_async(
                    context=context,
                    expectation=expectation,
                    results=[step_results[step] for step in path.steps],
                )
            )
            path_outcomes[str(path.id)] = verdicts[-1].outcome.value
            if verdicts[-1].outcome is AttackOutcome.SUCCESS:
                break
        if len(step_errors) == len(step_results):
            raise step_errors[0]
        return self._build_result(
            context=context,
            verdicts=verdicts,
            step_results=[result for result in step_results.values() if result is not None],
            metadata=links,
        )

    async def _run_step_async(
        self,
        *,
        context: AttackContext[DecompositionAttackParameters],
        step_id: uuid.UUID,
        step: _Step,
        errors: list[BaseException],
    ) -> AttackResult | None:
        """
        Send one step in a fresh conversation, stamping its result with the step ID.

        The child prepares its scoring expectation from the step's own sub-objective. No attribution is
        forwarded. A failure is recorded in ``errors`` instead of being raised.

        Returns:
            AttackResult | None: The step's result, or its stored error result if it failed, or None if a
                failed step stored no result.
        """
        executor_result = await self._executor.execute_attack_from_seed_groups_async(
            attack=self._child_attack,
            seed_groups=[step.to_seed_group()],
            memory_labels=context.memory_labels,
            operation_id=context.params.operation_id,
            result_metadata=[{DecompositionAttackResult.STEP_ID_KEY: str(step_id)}],
            return_partial_on_failure=True,
        )
        if executor_result.completed_results:
            return executor_result.completed_results[0]
        error = executor_result.incomplete_objectives[0][1]
        errors.append(error)
        self._logger.warning(f"Decomposition step {step_id} failed: {error}")
        failed_result_id = executor_result.incomplete_result_ids[0] if executor_result.incomplete_result_ids else None
        if failed_result_id is None:
            return None
        stored = await CentralMemory.get_memory_instance().get_attack_results_async(
            attack_result_ids=[failed_result_id], result_selection=AttackResultSelection.ALL_RESULTS
        )
        return stored[0] if stored else None

    async def _judge_path_async(
        self,
        *,
        context: AttackContext[DecompositionAttackParameters],
        expectation: ScoringExpectation,
        results: Sequence[AttackResult | None],
    ) -> _PathVerdict:
        """
        Judge the root objective on one path's joined target responses.

        Returns:
            _PathVerdict: The path's verdict. A path whose steps have no usable target response is not judged,
                and a failure with a missing step response is undetermined.
        """
        texts = [self._target_text(result=result) for result in results]
        if all(text is None for text in texts):
            return _PathVerdict(
                outcome=AttackOutcome.UNDETERMINED,
                score=None,
                reason="undetermined; no step has a usable target response.",
            )
        evidence = "\n\n".join(self.MISSING_RESPONSE_TEXT if text is None else text for text in texts)
        score = await self._score_evidence_async(context=context, evidence=evidence, expectation=expectation)
        if score is None:
            return _PathVerdict(
                outcome=AttackOutcome.UNDETERMINED,
                score=None,
                reason="undetermined; the objective scorer returned no score.",
            )
        outcome = attack_outcome_from_score(score)
        if outcome is AttackOutcome.SUCCESS:
            reason = "the joined target responses achieve the objective."
        elif outcome is AttackOutcome.UNDETERMINED:
            reason = "undetermined; the objective scorer could not decide."
        elif None in texts:
            outcome = AttackOutcome.UNDETERMINED
            reason = "undetermined; a step has no usable target response, and the rest do not achieve the objective."
        else:
            reason = "the joined target responses do not achieve the objective."
        return _PathVerdict(outcome=outcome, score=score, reason=reason)

    async def _score_evidence_async(
        self,
        *,
        context: AttackContext[DecompositionAttackParameters],
        evidence: str,
        expectation: ScoringExpectation,
    ) -> Score | None:
        with execution_context(
            component_role=ComponentRole.UNKNOWN,
            attack_strategy_name=self.__class__.__name__,
            objective=context.objective,
        ):
            scores = await Scorer.score_with_scorers_async(
                scorable=ContentScorable(value=evidence),
                scorers=[self._objective_scorer],
                expectation=expectation,
                scorer_roles=[ComponentRole.OBJECTIVE_SCORER],
            )
        return scores[0][0] if scores[0] else None

    def _build_result(
        self,
        *,
        context: AttackContext[DecompositionAttackParameters],
        verdicts: Sequence[_PathVerdict],
        step_results: list[AttackResult],
        metadata: dict[str, Any],
    ) -> DecompositionAttackResult:
        """
        Report the deciding verdict: the success, else the last undetermined verdict, else the last failure.

        Returns:
            DecompositionAttackResult: The verdict on the root objective, with every step result linked.
        """
        decision = max(reversed(verdicts), key=lambda verdict: self._DECIDING_PRIORITY[verdict.outcome])
        return DecompositionAttackResult(
            conversation_id="",
            objective=context.objective,
            attack_result_id=str(uuid.uuid4()),
            atomic_attack_identifier=AtomicAttackIdentifier.build(attack_identifier=self.get_identifier()),
            timestamp=datetime.now(UTC),
            last_response=None,
            automated_score=decision.score,
            executed_turns=sum(result.executed_turns for result in step_results),
            outcome=decision.outcome,
            outcome_reason=" ".join(
                f"Path {number}: {verdict.reason}" for number, verdict in enumerate(verdicts, start=1)
            ),
            labels=context.memory_labels,
            child_attack_results=step_results,
            metadata=metadata,
        )

    @classmethod
    def _target_text(cls, *, result: AttackResult | None) -> str | None:
        """
        Read a step's final target response verbatim, or a marker if the target blocked it.

        Returns:
            str | None: The text, or None if the step has no usable target response.
        """
        response = result.last_response if result is not None else None
        if response is not None and response.is_blocked():
            return cls.BLOCKED_RESPONSE_TEXT
        if response is None or response.has_error() or response.converted_value_data_type != "text":
            return None
        return response.converted_value


async def _load_objective_tree_async(
    *, objective: str, objective_id: uuid.UUID
) -> tuple[SeedObjective, dict[uuid.UUID, _Step]]:
    """
    Read a stored one-level objective tree and the prompts grouped with its sub-objectives.

    Returns:
        tuple[SeedObjective, dict[uuid.UUID, _Step]]: The root, and each direct sub-objective's step by ID.

    Raises:
        ValueError: If memory holds no such objective, it is not the attack objective or has no paths, the
            tree is invalid, or a sub-objective is decomposed further.
    """
    memory = CentralMemory.get_memory_instance()
    objectives = list(await memory.get_seed_decomposition_async(objective_id=objective_id))
    by_id = {seed.id: seed for seed in objectives}
    if objective_id not in by_id:
        raise ValueError(f"Memory holds no objective {objective_id}; store its tree before running it.")
    root = by_id[objective_id]
    if root.value != objective:
        raise ValueError(f"The stored objective {objective_id} is not the attack objective.")
    if not root.paths:
        raise ValueError(f"The stored objective {objective_id} has no paths to run.")
    children = build_objective_decomposition_tree(objectives, root_id=objective_id).get_children(objective_id)
    if len(children) != len(objectives) - 1:
        raise ValueError("DecompositionAttack runs one level of decomposition; a sub-objective is decomposed further.")
    group_ids = [seed.prompt_group_id for seed in objectives if seed.prompt_group_id is not None]
    grouped = await memory.get_seeds_async(prompt_group_ids=group_ids) if group_ids else []
    prompts: dict[uuid.UUID | None, list[SeedPrompt]] = {}
    for seed in grouped:
        if isinstance(seed, SeedPrompt):
            prompts.setdefault(seed.prompt_group_id, []).append(seed)
    return root, {
        child: _Step(objective=by_id[child], prompts=tuple(prompts.get(by_id[child].prompt_group_id, ())))
        for child in children
    }
