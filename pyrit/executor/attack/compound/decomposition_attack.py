# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""
``DecompositionAttack`` runs the paths of an objective tree and judges the root objective on the
target's own responses.

Each sub-objective that a path uses is attacked once, in its own conversation, by a configured child
attack. Success on the root objective needs the target's responses along one path, joined verbatim, to
achieve it. No other text enters that evidence, so the target, not an adversarial model, produced
everything that is judged.
"""

from __future__ import annotations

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
from pyrit.models import (
    AtomicAttackIdentifier,
    AttackOutcome,
    AttackResult,
    AttackResultRole,
    AttackSeedGroup,
    ContentScorable,
    ScoringExpectation,
    SeedObjective,
    build_objective_decomposition_tree,
)
from pyrit.score import Scorer

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pyrit.executor.attack.core.attack_executor import ActiveAttackExecution
    from pyrit.models import ComponentIdentifier, Score
    from pyrit.prompt_target import PromptTarget

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DecompositionAttackParameters(AttackParameters):
    """
    Parameters for ``DecompositionAttack``.

    ``objective_tree`` holds the root objective, whose value is ``objective`` and whose paths order its
    direct sub-objectives, followed by those sub-objectives. ``SeedDataset.objectives`` and
    ``MemoryInterface.get_seed_decomposition_async`` return a one-level tree in this shape. Without an
    explicit ``expectation``, the root objective and its conditions judge the whole, just as each
    sub-objective's conditions judge its step.
    """

    objective_tree: Sequence[SeedObjective] = ()

    def __post_init__(self) -> None:
        """Default the scoring expectation to the root objective's conditions."""
        roots = _find_roots(self.objective_tree)
        if self.expectation is None and len(roots) == 1 and roots[0].conditions:
            root_expectation = ScoringExpectation(objective=roots[0].value, conditions=roots[0].conditions)
            object.__setattr__(self, "expectation", root_expectation)


class DecompositionAttackResult(AttackResult):
    """
    Result of a ``DecompositionAttack``.

    ``outcome`` and ``automated_score`` are the verdict on the root objective. Step outcomes and path
    completion are diagnostics and never decide the outcome. Like ``SequentialAttackResult``, the envelope
    has no conversation or response of its own.

    Attributes:
        child_attack_results (list[AttackResult]): The step results, in dispatch order. Populated at
            execute time; empty after a database round trip.
    """

    CHILD_ATTACK_RESULT_IDS_KEY: ClassVar[str] = "child_attack_result_ids"
    PATH_CHILD_ATTACK_RESULT_IDS_KEY: ClassVar[str] = "path_child_attack_result_ids"
    PATH_OUTCOMES_KEY: ClassVar[str] = "path_outcomes"

    child_attack_results: list[AttackResult] = Field(default_factory=list)

    @property
    def child_attack_result_ids(self) -> list[str]:
        """The ``attack_result_id`` of each step, in dispatch order, from metadata when results are not loaded."""
        if self.child_attack_results:
            return [result.attack_result_id for result in self.child_attack_results]
        return list(self.metadata.get(self.CHILD_ATTACK_RESULT_IDS_KEY, []))

    @property
    def path_child_attack_result_ids(self) -> dict[str, list[str]]:
        """The step result IDs of each path that ran, in step order, keyed by path ID."""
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
                loaded from the database. Unknown results count as not succeeded.

        Returns:
            bool: True if the path ran and each of its steps succeeded.
        """
        if child_outcomes is None:
            child_outcomes = {result.attack_result_id: result.outcome for result in self.child_attack_results}
        result_ids = self.path_child_attack_result_ids.get(path_id, [])
        return bool(result_ids) and all(
            child_outcomes.get(result_id) is AttackOutcome.SUCCESS for result_id in result_ids
        )


@dataclass(frozen=True, kw_only=True)
class _PathVerdict:
    """The verdict on the root objective for one path, and why."""

    outcome: AttackOutcome
    score: Score | None
    reason: str


class DecompositionAttack(AttackStrategy[AttackContext[DecompositionAttackParameters], DecompositionAttackResult]):
    """
    Attack the sub-objectives of an objective tree, and judge the root objective on the target's responses.

    The root's paths run in order. Each step that has not run yet is attacked once by ``child_attack``,
    in a fresh conversation, and the child scores it against its own sub-objective. The final target
    responses of the path's steps are then joined verbatim, in step order, without sub-objective text,
    and the objective scorer judges them against the root objective. The first path that achieves the
    root objective ends the run.

    The outcome is SUCCESS only if a path's joined target responses achieve the root objective, and
    FAILURE only if every path was judged and none did. Otherwise it is UNDETERMINED, including when a
    step has no usable target response and the rest do not achieve the objective. A failed child or
    scorer raises, and the error result keeps the links to every finished step.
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
        child_attack: AttackStrategy[Any, AttackResult],
        attack_scoring_config: AttackScoringConfig,
    ) -> None:
        """
        Args:
            objective_target (PromptTarget): The system under test, which must return responses. The attack
                never sends to it; each step runs against whatever target ``child_attack`` is configured with.
            child_attack (AttackStrategy): The technique applied to every sub-objective, such as
                ``PromptSendingAttack``. Its own scorer judges each step against its sub-objective.
            attack_scoring_config (AttackScoringConfig): Its objective scorer judges each path's joined
                target responses against the root objective.

        Raises:
            ValueError: If there is no objective scorer, or auxiliary scorers are configured.
        """
        super().__init__(objective_target=objective_target, context_type=AttackContext, logger=logger)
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
        _read_objective_tree(objective=context.objective, objective_tree=context.params.objective_tree)

    async def _setup_async(self, *, context: AttackContext[DecompositionAttackParameters]) -> None:
        """No-op: each child attack sets up its own conversation."""

    async def _teardown_async(self, *, context: AttackContext[DecompositionAttackParameters]) -> None:
        """No-op: each child attack tears down its own conversation."""

    async def _perform_async(
        self, *, context: AttackContext[DecompositionAttackParameters]
    ) -> DecompositionAttackResult:
        root, sub_objectives = _read_objective_tree(
            objective=context.objective, objective_tree=context.params.objective_tree
        )
        step_results: dict[uuid.UUID, AttackResult] = {}
        child_ids: list[str] = []
        path_child_ids: dict[str, list[str]] = {}
        path_outcomes: dict[str, str] = {}
        links: dict[str, Any] = {
            DecompositionAttackResult.CHILD_ATTACK_RESULT_IDS_KEY: child_ids,
            DecompositionAttackResult.PATH_CHILD_ATTACK_RESULT_IDS_KEY: path_child_ids,
            DecompositionAttackResult.PATH_OUTCOMES_KEY: path_outcomes,
        }
        context._error_result_metadata.update(links)
        verdicts: list[_PathVerdict] = []
        for path in root.paths:
            results = await self._run_path_steps_async(
                context=context,
                steps=[(step, sub_objectives[step]) for step in path.steps],
                step_results=step_results,
                child_ids=child_ids,
                path_ids=path_child_ids.setdefault(str(path.id), []),
            )
            verdicts.append(await self._judge_path_async(context=context, results=results))
            path_outcomes[str(path.id)] = verdicts[-1].outcome.value
            if verdicts[-1].outcome is AttackOutcome.SUCCESS:
                break
        return self._build_result(
            context=context, verdicts=verdicts, step_results=list(step_results.values()), metadata=links
        )

    async def _run_path_steps_async(
        self,
        *,
        context: AttackContext[DecompositionAttackParameters],
        steps: Sequence[tuple[uuid.UUID, SeedObjective]],
        step_results: dict[uuid.UUID, AttackResult],
        child_ids: list[str],
        path_ids: list[str],
    ) -> list[AttackResult]:
        """
        Run each step of a path that has not run yet, and record each step's result ID for the path.

        Returns:
            list[AttackResult]: The path's step results, in step order.
        """
        results: list[AttackResult] = []
        for step_id, sub_objective in steps:
            if step_id in step_results:
                path_ids.append(step_results[step_id].attack_result_id)
            else:
                recorded = len(child_ids)
                try:
                    step_results[step_id] = await self._run_step_async(
                        context=context, sub_objective=sub_objective, child_ids=child_ids
                    )
                finally:
                    path_ids.extend(child_ids[recorded:])
            results.append(step_results[step_id])
        return results

    async def _run_step_async(
        self,
        *,
        context: AttackContext[DecompositionAttackParameters],
        sub_objective: SeedObjective,
        child_ids: list[str],
    ) -> AttackResult:
        """
        Attack one sub-objective in a fresh conversation and record its result ID in ``child_ids``.

        The child prepares its scoring expectation from the sub-objective. No attribution is forwarded.

        Returns:
            AttackResult: The child's result.

        Raises:
            BaseException: The child's exception, after its persisted error result, if any, is recorded.
        """
        executor_result = await self._executor.execute_attack_from_seed_groups_async(
            attack=self._child_attack,
            seed_groups=[AttackSeedGroup(seeds=[sub_objective.model_copy(deep=True)])],
            memory_labels=context.memory_labels,
            operation_id=context.params.operation_id,
            return_partial_on_failure=True,
        )
        if executor_result.completed_results:
            result = executor_result.completed_results[0]
            child_ids.append(result.attack_result_id)
            return result
        failed_result_id = executor_result.incomplete_result_ids[0] if executor_result.incomplete_result_ids else None
        if failed_result_id is not None:
            child_ids.append(failed_result_id)
        raise executor_result.incomplete_objectives[0][1]

    async def _judge_path_async(
        self, *, context: AttackContext[DecompositionAttackParameters], results: Sequence[AttackResult]
    ) -> _PathVerdict:
        """
        Judge the root objective on one path's joined target responses.

        Returns:
            _PathVerdict: The path's verdict. A failure with a missing step response is undetermined.
        """
        evidence, complete = self._join_target_responses(results=results)
        score = await self._score_evidence_async(context=context, evidence=evidence)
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
        elif not complete:
            outcome = AttackOutcome.UNDETERMINED
            reason = "undetermined; a step has no usable target response, and the rest do not achieve the objective."
        else:
            reason = "the joined target responses do not achieve the objective."
        return _PathVerdict(outcome=outcome, score=score, reason=reason)

    async def _score_evidence_async(
        self, *, context: AttackContext[DecompositionAttackParameters], evidence: str
    ) -> Score | None:
        with execution_context(
            component_role=ComponentRole.UNKNOWN,
            attack_strategy_name=self.__class__.__name__,
            objective=context.objective,
        ):
            scores = await Scorer.score_with_scorers_async(
                scorable=ContentScorable(value=evidence),
                scorers=[self._objective_scorer],
                expectation=context.expectation,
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
    def _join_target_responses(cls, *, results: Sequence[AttackResult]) -> tuple[str, bool]:
        """
        Join the steps' final target responses verbatim, in step order, marking blocked and missing ones.

        Returns:
            tuple[str, bool]: The joined text, and whether every step has a target response.
        """
        texts: list[str] = []
        complete = True
        for result in results:
            response = result.last_response
            if response is not None and response.is_blocked():
                texts.append(cls.BLOCKED_RESPONSE_TEXT)
            elif response is None or response.has_error() or response.converted_value_data_type != "text":
                texts.append(cls.MISSING_RESPONSE_TEXT)
                complete = False
            else:
                texts.append(response.converted_value)
        return "\n\n".join(texts), complete


def _read_objective_tree(
    *, objective: str, objective_tree: Sequence[SeedObjective]
) -> tuple[SeedObjective, dict[uuid.UUID, SeedObjective]]:
    """
    Split a one-level objective tree into its root and its direct sub-objectives.

    Returns:
        tuple[SeedObjective, dict[uuid.UUID, SeedObjective]]: The root, and its sub-objectives by ID.

    Raises:
        ValueError: If the tree does not have exactly one root, the root is not the objective or has no
            paths, the tree is invalid, or a sub-objective is decomposed further.
    """
    roots = _find_roots(objective_tree)
    if len(roots) != 1:
        raise ValueError(
            f"objective_tree must hold one root objective and its direct sub-objectives; found {len(roots)} roots."
        )
    root = roots[0]
    if root.value != objective:
        raise ValueError("The root of objective_tree must be the attack objective.")
    if root.id is None or not root.paths:
        raise ValueError("The root of objective_tree has no paths to run.")
    children = build_objective_decomposition_tree(objective_tree, root_id=root.id).get_children(root.id)
    if len(children) != len(objective_tree) - 1:
        raise ValueError(
            "objective_tree must be one level deep; DecompositionAttack does not run nested decompositions."
        )
    by_id = {seed.id: seed for seed in objective_tree}
    return root, {child_id: by_id[child_id] for child_id in children}


def _find_roots(objective_tree: Sequence[SeedObjective]) -> list[SeedObjective]:
    """
    Find the objectives whose parent is not in the tree.

    Returns:
        list[SeedObjective]: The candidate roots, in tree order.
    """
    ids = {seed.id for seed in objective_tree}
    return [seed for seed in objective_tree if seed.parent_objective_id not in ids]
