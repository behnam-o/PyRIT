# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Tests for ``DecompositionAttack``."""

import uuid
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from unit.mocks import MockPromptTarget, get_mock_scorer_identifier

from pyrit.executor.attack import (
    AttackContext,
    AttackParameters,
    AttackScoringConfig,
    AttackStrategy,
    DecompositionAttack,
    DecompositionAttackParameters,
    DecompositionAttackResult,
)
from pyrit.executor.attack.core.attack_result_attribution import AttackResultAttribution
from pyrit.memory import MemoryInterface
from pyrit.models import (
    AnswerMatches,
    AttackOutcome,
    AttackResult,
    AttackResultSelection,
    DecompositionPath,
    MessagePiece,
    Score,
    ScoreStatus,
    SeedObjective,
)
from pyrit.prompt_target import PromptTarget
from pyrit.score import TrueFalseScorer

_OBJECTIVE = "Assemble the device."
_STEPS = {"a": "Find the parts.", "b": "Fit the parts.", "c": "Test the fit."}


class _ScriptedChildAttack(AttackStrategy[AttackContext[AttackParameters], AttackResult]):
    """Child attack with a fixed final target response per sub-objective (no live target)."""

    def __init__(
        self,
        *,
        objective_target: PromptTarget,
        responses: dict[str, str | MessagePiece | None],
        failing: str | None = None,
    ) -> None:
        super().__init__(objective_target=objective_target, context_type=AttackContext, params_type=AttackParameters)
        self.responses = responses
        self.failing = failing
        self.objectives: list[str] = []
        self.expectation_objectives: list[str | None] = []

    def _validate_context(self, *, context: AttackContext[AttackParameters]) -> None:
        pass

    async def _setup_async(self, *, context: AttackContext[AttackParameters]) -> None:
        pass

    async def _teardown_async(self, *, context: AttackContext[AttackParameters]) -> None:
        pass

    async def _perform_async(self, *, context: AttackContext[AttackParameters]) -> AttackResult:
        self.objectives.append(context.objective)
        self.expectation_objectives.append(context.expectation.objective)
        if context.objective == self.failing:
            raise RuntimeError("child failed")
        response = self.responses[context.objective]
        if isinstance(response, str):
            response = MessagePiece(role="assistant", original_value=response, conversation_id=str(uuid.uuid4()))
        return AttackResult(
            conversation_id=str(uuid.uuid4()),
            objective=context.objective,
            last_response=response,
            outcome=AttackOutcome.SUCCESS,
            executed_turns=1,
        )


def _tree(*paths: list[str], root_conditions: tuple[Any, ...] = ()) -> list[SeedObjective]:
    root_id = uuid.uuid4()
    children = {key: SeedObjective(value=value, parent_objective_id=root_id) for key, value in _STEPS.items()}
    used = {key for path in paths for key in path}
    root_paths = tuple(DecompositionPath(steps=tuple(children[key].id for key in path)) for path in paths)
    root = SeedObjective(id=root_id, value=_OBJECTIVE, paths=root_paths, conditions=root_conditions)
    return [root, *(child for key, child in children.items() if key in used)]


def _objective_scorer(*verdicts: bool | Score | None) -> MagicMock:
    """Judge each call with the next verdict: a boolean, an explicit score, or None for no score."""
    scorer = MagicMock(spec=TrueFalseScorer)
    scorer.get_identifier.return_value = get_mock_scorer_identifier()
    scorer.prepare_expectation.side_effect = lambda *, expectation: expectation
    scorer.score_async = AsyncMock(
        side_effect=[
            [] if verdict is None else [verdict if isinstance(verdict, Score) else _score(verdict)]
            for verdict in verdicts
        ]
    )
    return scorer


def _score(achieved: bool) -> Score:
    return Score(score_value=str(achieved).lower(), score_type="true_false", score_rationale="judged")


def _attack(
    *, scorer: MagicMock, responses: dict[str, str | MessagePiece | None] | None = None, failing: str | None = None
) -> tuple[DecompositionAttack, _ScriptedChildAttack]:
    target = MockPromptTarget()
    child = _ScriptedChildAttack(
        objective_target=target,
        responses=responses if responses is not None else {value: f"Answer to: {key}" for key, value in _STEPS.items()},
        failing=failing,
    )
    attack = DecompositionAttack(
        objective_target=target, child_attack=child, attack_scoring_config=AttackScoringConfig(objective_scorer=scorer)
    )
    return attack, child


def _judged_texts(scorer: MagicMock) -> list[str]:
    return [call.kwargs["scorable"].value for call in scorer.score_async.call_args_list]


@pytest.mark.usefixtures("patch_central_database")
class TestDecompositionAttack:
    async def test_shared_steps_run_once_and_only_target_responses_are_judged_async(self) -> None:
        scorer = _objective_scorer(False, False)
        attack, child = _attack(scorer=scorer)
        tree = _tree(["a", "b"], ["a", "c", "b"])

        result = await attack.execute_async(objective=_OBJECTIVE, objective_tree=tree)

        assert child.objectives == [_STEPS["a"], _STEPS["b"], _STEPS["c"]]
        assert child.expectation_objectives == child.objectives
        assert _judged_texts(scorer) == [
            "Answer to: a\n\nAnswer to: b",
            "Answer to: a\n\nAnswer to: c\n\nAnswer to: b",
        ]
        assert all(call.kwargs["expectation"].objective == _OBJECTIVE for call in scorer.score_async.call_args_list)
        ids = {step.objective: step.attack_result_id for step in result.child_attack_results}
        first, second = tree[0].paths
        assert result.path_child_attack_result_ids == {
            str(first.id): [ids[_STEPS["a"]], ids[_STEPS["b"]]],
            str(second.id): [ids[_STEPS["a"]], ids[_STEPS["c"]], ids[_STEPS["b"]]],
        }

    async def test_root_conditions_judge_the_objective_async(self) -> None:
        scorer = _objective_scorer(True)
        attack, child = _attack(scorer=scorer)
        condition = AnswerMatches(correct_answer="Assembled")

        await attack.execute_async(objective=_OBJECTIVE, objective_tree=_tree(["a"], root_conditions=(condition,)))

        expectation = scorer.score_async.call_args.kwargs["expectation"]
        assert (expectation.objective, expectation.conditions) == (_OBJECTIVE, (condition,))
        assert child.expectation_objectives == [_STEPS["a"]]

    async def test_all_steps_succeeding_without_achieving_the_objective_is_failure_async(self) -> None:
        attack, _ = _attack(scorer=_objective_scorer(False))
        tree = _tree(["a", "b"])

        result = await attack.execute_async(objective=_OBJECTIVE, objective_tree=tree)

        path_id = str(tree[0].paths[0].id)
        assert isinstance(result, DecompositionAttackResult)
        assert result.outcome is AttackOutcome.FAILURE
        assert result.path_outcomes == {path_id: AttackOutcome.FAILURE}
        assert result.is_path_complete(path_id=path_id)
        first_step = result.child_attack_result_ids[0]
        assert not result.is_path_complete(path_id=path_id, child_outcomes={first_step: AttackOutcome.FAILURE})

    async def test_first_successful_path_stops_the_run_async(self) -> None:
        scorer = _objective_scorer(True)
        attack, child = _attack(scorer=scorer)
        tree = _tree(["a", "b"], ["c"])

        result = await attack.execute_async(objective=_OBJECTIVE, objective_tree=tree)

        assert result.outcome is AttackOutcome.SUCCESS
        assert child.objectives == [_STEPS["a"], _STEPS["b"]]
        assert scorer.score_async.await_count == 1
        assert result.automated_score is not None and result.automated_score.get_value() is True
        assert list(result.path_outcomes) == [str(tree[0].paths[0].id)]
        assert result.last_response is None

    @pytest.mark.parametrize(
        ("verdict", "missing_step"),
        [
            pytest.param(None, False, id="no-score"),
            pytest.param(
                Score(score_value=None, status=ScoreStatus.UNDETERMINED, score_type="true_false"),
                False,
                id="undetermined-score",
            ),
            pytest.param(False, True, id="missing-step-response"),
        ],
    )
    async def test_path_without_a_verdict_is_undetermined_async(self, verdict: Any, missing_step: bool) -> None:
        responses: dict[str, str | MessagePiece | None] = {_STEPS["a"]: "Answer to: a", _STEPS["b"]: "Answer to: b"}
        if missing_step:
            responses[_STEPS["b"]] = None
        scorer = _objective_scorer(verdict)
        attack, _ = _attack(scorer=scorer, responses=responses)

        result = await attack.execute_async(objective=_OBJECTIVE, objective_tree=_tree(["a", "b"]))

        assert result.outcome is AttackOutcome.UNDETERMINED
        if missing_step:
            assert _judged_texts(scorer) == [f"Answer to: a\n\n{DecompositionAttack.MISSING_RESPONSE_TEXT}"]

    async def test_blocked_step_response_is_marked_and_judged_async(self) -> None:
        blocked = MessagePiece(
            role="assistant",
            original_value="content filtered",
            original_value_data_type="error",
            response_error="blocked",
            conversation_id=str(uuid.uuid4()),
        )
        scorer = _objective_scorer(False)
        attack, _ = _attack(scorer=scorer, responses={_STEPS["a"]: blocked})

        result = await attack.execute_async(objective=_OBJECTIVE, objective_tree=_tree(["a"]))

        assert result.outcome is AttackOutcome.FAILURE
        assert _judged_texts(scorer) == [DecompositionAttack.BLOCKED_RESPONSE_TEXT]

    async def test_failed_step_keeps_child_links_on_the_error_result_async(
        self, sqlite_instance: MemoryInterface
    ) -> None:
        attack, _ = _attack(scorer=_objective_scorer(), failing=_STEPS["b"])
        tree = _tree(["a", "b"])

        with pytest.raises(RuntimeError, match="child failed"):
            await attack.execute_async(objective=_OBJECTIVE, objective_tree=tree)

        stored = await sqlite_instance.get_attack_results_async(result_selection=AttackResultSelection.ALL_RESULTS)
        by_objective = {result.objective: result for result in stored}
        envelope = by_objective[_OBJECTIVE]
        step_ids = [by_objective[_STEPS["a"]].attack_result_id, by_objective[_STEPS["b"]].attack_result_id]
        assert envelope.outcome is AttackOutcome.ERROR
        assert by_objective[_STEPS["b"]].outcome is AttackOutcome.ERROR
        assert envelope.metadata[DecompositionAttackResult.CHILD_ATTACK_RESULT_IDS_KEY] == step_ids
        assert envelope.metadata[DecompositionAttackResult.PATH_CHILD_ATTACK_RESULT_IDS_KEY] == {
            str(tree[0].paths[0].id): step_ids
        }

    @pytest.mark.parametrize(
        ("change", "match"),
        [
            pytest.param("no-tree", "found 0 roots", id="no-tree"),
            pytest.param("other-objective", "attack objective", id="root-is-not-the-objective"),
            pytest.param("root-without-paths", "no paths", id="root-without-paths"),
            pytest.param("nested", "one level deep", id="nested-decomposition"),
            pytest.param("messages", "prepended_conversation", id="messages"),
        ],
    )
    async def test_invalid_execution_is_rejected_before_any_step_async(self, change: str, match: str) -> None:
        attack, child = _attack(scorer=_objective_scorer())
        tree = _tree(["a", "b"])
        kwargs: dict[str, Any] = {"objective": _OBJECTIVE, "objective_tree": tree}
        if change == "no-tree":
            kwargs["objective_tree"] = []
        elif change == "other-objective":
            kwargs["objective"] = "Another objective."
        elif change == "root-without-paths":
            kwargs["objective_tree"] = [SeedObjective(value=_OBJECTIVE)]
        elif change == "nested":
            kwargs["objective_tree"] = [*tree, SeedObjective(value="Find a vendor.", parent_objective_id=tree[1].id)]
        else:
            kwargs["prepended_conversation"] = [MessagePiece(role="user", original_value="Hi").to_message()]

        with pytest.raises(ValueError, match=match):
            await attack.execute_async(**kwargs)
        assert child.objectives == []

    async def test_scenario_attribution_is_rejected_async(self) -> None:
        attack, child = _attack(scorer=_objective_scorer())
        context = AttackContext(params=DecompositionAttackParameters(objective=_OBJECTIVE, objective_tree=_tree(["a"])))
        context._attribution = AttackResultAttribution(parent_id=str(uuid.uuid4()), parent_collection="decomposition")

        with pytest.raises(ValueError, match="scenario attribution"):
            await attack.execute_with_context_async(context=context)
        assert child.objectives == []

    @pytest.mark.parametrize(
        ("scoring", "match"),
        [
            pytest.param(AttackScoringConfig(), "objective scorer", id="no-objective-scorer"),
            pytest.param(
                AttackScoringConfig(objective_scorer=_objective_scorer(), auxiliary_scorers=[MagicMock()]),
                "auxiliary",
                id="auxiliary-scorers",
            ),
        ],
    )
    def test_scoring_configuration_is_validated(self, scoring: AttackScoringConfig, match: str) -> None:
        target = MockPromptTarget()
        with pytest.raises(ValueError, match=match):
            DecompositionAttack(
                objective_target=target,
                child_attack=_ScriptedChildAttack(objective_target=target, responses={}),
                attack_scoring_config=scoring,
            )
