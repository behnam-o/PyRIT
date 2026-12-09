# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Attack scoring policy for objective and auxiliary scorer roles."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from pyrit.memory import CentralMemory
from pyrit.models import Message, ScoringExpectation
from pyrit.score import MessageScorer

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyrit.models import AttackResult, Score
    from pyrit.score import Scorer

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class PreparedAttackScoring:
    """The objective input and the auxiliary scorers that apply, with their inputs."""

    objective_expectation: ScoringExpectation | None
    auxiliary_scorers: list[Scorer] = field(default_factory=list)
    auxiliary_expectations: list[ScoringExpectation | None] = field(default_factory=list)


def prepare_attack_scoring(
    *,
    objective_scorer: Scorer | None,
    auxiliary_scorers: Sequence[Scorer] | None,
    expectation: ScoringExpectation | None,
) -> PreparedAttackScoring:
    """
    Apply the attack's scorer-role policy to one scoring input.

    The objective scorer must cover every supplied condition. Each auxiliary scorer receives
    the conditions that it supports. The attack skips an auxiliary scorer when a condition
    that the auxiliary scorer requires is absent.

    Returns:
        PreparedAttackScoring: The validated inputs for each scorer that runs.

    Raises:
        ValueError: If conditions are present without an objective scorer, or a scorer
            rejects its input.
    """
    ScoringExpectation.validate_type(expectation)
    if objective_scorer is None and expectation is not None and expectation.conditions:
        raise ValueError("An objective scorer is required to evaluate the supplied conditions.")
    objective_expectation = (
        objective_scorer.prepare_expectation(expectation=expectation) if objective_scorer is not None else expectation
    )
    scorers, expectations = _prepare_auxiliary_scoring(auxiliary_scorers=auxiliary_scorers, expectation=expectation)
    return PreparedAttackScoring(
        objective_expectation=objective_expectation, auxiliary_scorers=scorers, auxiliary_expectations=expectations
    )


def _prepare_auxiliary_scoring(
    *, auxiliary_scorers: Sequence[Scorer] | None, expectation: ScoringExpectation | None
) -> tuple[list[Scorer], list[ScoringExpectation | None]]:
    """
    Give each auxiliary scorer the conditions it supports, leaving out one whose required condition is absent.

    Returns:
        tuple[list[Scorer], list[ScoringExpectation | None]]: The scorers that apply and their inputs.
    """
    scorers: list[Scorer] = []
    expectations: list[ScoringExpectation | None] = []
    for scorer in auxiliary_scorers or []:
        selected = scorer.select_expectation(expectation=expectation)
        conditions = selected.conditions if selected is not None else ()
        if not all(
            any(isinstance(condition, condition_type) for condition in conditions)
            for condition_type in scorer.get_condition_types()
        ):
            logger.debug("Skipping auxiliary scorer %s: a required condition is absent.", type(scorer).__name__)
            continue
        scorers.append(scorer)
        expectations.append(scorer.prepare_expectation(expectation=selected))
    return scorers, expectations


async def score_attack_response_async(
    *,
    response: Message,
    objective_scorer: Scorer | None,
    auxiliary_scorers: Sequence[Scorer] | None,
    expectation: ScoringExpectation | None,
    side_effect_evidence_only: bool = False,
) -> dict[str, list[Score]]:
    """
    Score an attack response with the objective scorer and the auxiliary scorers that apply.

    Args:
        response (Message): The message that anchors scoring for the turn.
        objective_scorer (Scorer | None): The scorer that decides the attack outcome.
        auxiliary_scorers (Sequence[Scorer] | None): Additional scorers whose results are stored.
        expectation (ScoringExpectation | None): The scoring question.
        side_effect_evidence_only (bool): Run only scorers that judge side effects (see
            ``Scorer.judges_side_effects``). Use this for a target that never replies, so the
            message it handed back is never judged as a response.

    Returns:
        dict[str, list[Score]]: The ``objective_scores`` and ``auxiliary_scores``.
    """
    prepared = prepare_attack_scoring(
        objective_scorer=objective_scorer, auxiliary_scorers=auxiliary_scorers, expectation=expectation
    )
    auxiliary = list(zip(prepared.auxiliary_scorers, prepared.auxiliary_expectations, strict=True))
    if side_effect_evidence_only:
        if objective_scorer is not None and not objective_scorer.judges_side_effects():
            objective_scorer = None
        auxiliary = [(scorer, selected) for scorer, selected in auxiliary if scorer.judges_side_effects()]
        if objective_scorer is None and not auxiliary:
            return {"objective_scores": [], "auxiliary_scores": []}
    return await MessageScorer.score_response_async(
        response=response,
        objective_scorer=objective_scorer,
        auxiliary_scorers=[scorer for scorer, _ in auxiliary],
        expectation=prepared.objective_expectation,
        auxiliary_expectations=[selected for _, selected in auxiliary],
    )


async def score_attack_results_async(
    *,
    attack_results: Sequence[AttackResult],
    scorers: Sequence[Scorer],
    max_concurrency: int = 10,
) -> dict[str, list[Score]]:
    """
    Score the final response of finished attack results with more scorers.

    Each response is scored against its result's recorded expectation: the objective and the
    conditions that its objective score was judged against, or the objective alone when the result
    has no objective score. As auxiliary scorers do during an attack, each scorer receives the
    conditions it supports and is skipped for a result that lacks a condition it requires. The
    scores are stored with each response; outcomes don't change.

    Args:
        attack_results (Sequence[AttackResult]): The results to score, such as a compound attack's
            child results.
        scorers (Sequence[Scorer]): The scorers to apply.
        max_concurrency (int): How many results are scored at once. Defaults to 10.

    Returns:
        dict[str, list[Score]]: The new scores of each result that has a final response, keyed by
            attack result ID.

    Raises:
        ValueError: If no scorer is given.
    """
    if not scorers:
        raise ValueError("At least one scorer is required.")
    memory = CentralMemory.get_memory_instance()
    semaphore = asyncio.Semaphore(max_concurrency)

    async def score_async(result: AttackResult) -> tuple[str, list[Score]] | None:
        response_piece = result.last_response
        if response_piece is None:
            return None
        recorded = result.automated_score.scored_expectation if result.automated_score is not None else None
        applicable, expectations = _prepare_auxiliary_scoring(
            auxiliary_scorers=scorers, expectation=recorded or ScoringExpectation(objective=result.objective)
        )
        async with semaphore:
            pieces = await memory.get_message_pieces_async(conversation_id=response_piece.conversation_id)
            response = Message(message_pieces=[piece for piece in pieces if piece.sequence == response_piece.sequence])
            scores = await MessageScorer.score_response_async(
                response=response, auxiliary_scorers=applicable, auxiliary_expectations=expectations
            )
        return result.attack_result_id, scores["auxiliary_scores"]

    scored = await asyncio.gather(*(score_async(result) for result in attack_results))
    return dict(entry for entry in scored if entry is not None)
