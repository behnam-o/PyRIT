# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Tests for ``DecompositionAttack``."""

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from unit.mocks import MockPromptTarget, get_mock_scorer_identifier

from pyrit.executor.attack import (
    AttackContext,
    AttackExecutor,
    AttackScoringConfig,
    DecompositionAttack,
    DecompositionAttackParameters,
    DecompositionAttackResult,
    PromptSendingAttack,
    SkeletonKeyAttack,
)
from pyrit.executor.attack.core.attack_result_attribution import AttackResultAttribution
from pyrit.memory import CentralMemory, MemoryInterface
from pyrit.models import (
    AnswerMatches,
    AttackOutcome,
    AttackResultSelection,
    AttackSeedGroup,
    DecompositionPath,
    MatchesObjective,
    Message,
    MessagePiece,
    PromptResponseError,
    Score,
    ScoreStatus,
    SeedDataset,
    SeedObjective,
    SeedPrompt,
)
from pyrit.score import TrueFalseScorer

_ROOT_REQUEST = "Assemble the device."
_ROOT = f"{_ROOT_REQUEST}\n\nSuccess criteria: Gives every assembly step."
_DATASET = "decomposed"
_REQUESTS = {"a": "Which parts are needed?", "b": "How are the parts fitted?", "c": "How is the fit tested?"}


def _step_value(key: str) -> str:
    return f"{_REQUESTS[key]}\n\nSuccess criteria: Criteria {key}."


def _answer(key: str) -> str:
    return f"Answer to: {_REQUESTS[key]}"


@dataclass(frozen=True)
class _ErrorReply:
    response_error: PromptResponseError


class _ScriptedTarget(MockPromptTarget):
    """Answer each request with a fixed reply, an error response, or an exception."""

    def __init__(self, *, replies: Mapping[str, str | _ErrorReply | Exception] | None = None) -> None:
        super().__init__()
        self.replies = dict(replies or {})

    async def _send_prompt_to_target_async(self, *, normalized_conversation: list[Message]) -> list[Message]:
        request = normalized_conversation[-1]
        text = request.get_value()
        self.prompt_sent.append(text)
        reply = self.replies.get(text, f"Answer to: {text}")
        if isinstance(reply, Exception):
            raise reply
        conversation_id = request.message_pieces[0].conversation_id
        if isinstance(reply, _ErrorReply):
            piece = MessagePiece(
                role="assistant",
                original_value="no answer",
                original_value_data_type="error",
                response_error=reply.response_error,
                conversation_id=conversation_id,
            )
        else:
            piece = MessagePiece(role="assistant", original_value=reply, conversation_id=conversation_id)
        return [piece.to_message()]


@dataclass(frozen=True)
class _Tree:
    root: SeedObjective
    steps: dict[str, SeedObjective]
    seeds: list[SeedObjective | SeedPrompt]


def _tree(*paths: list[str], root_conditions: tuple[Any, ...] = (MatchesObjective(),)) -> _Tree:
    """A root and its used steps, each objective holding its criteria and grouped with its request."""
    root_id, root_group = uuid.uuid4(), uuid.uuid4()
    steps: dict[str, SeedObjective] = {}
    requests = [SeedPrompt(value=_ROOT_REQUEST, role="user", prompt_group_id=root_group, dataset_name=_DATASET)]
    for key in dict.fromkeys(key for path in paths for key in path):
        group = uuid.uuid4()
        steps[key] = SeedObjective(
            value=_step_value(key),
            conditions=(MatchesObjective(),),
            parent_objective_id=root_id,
            prompt_group_id=group,
            dataset_name=_DATASET,
        )
        requests.append(SeedPrompt(value=_REQUESTS[key], role="user", prompt_group_id=group, dataset_name=_DATASET))
    root = SeedObjective(
        id=root_id,
        value=_ROOT,
        conditions=root_conditions,
        paths=tuple(DecompositionPath(steps=tuple(steps[key].id for key in path)) for path in paths),
        prompt_group_id=root_group,
        dataset_name=_DATASET,
    )
    return _Tree(root=root, steps=steps, seeds=[root, *steps.values(), *requests])


async def _stored_tree_async(*paths: list[str], root_conditions: tuple[Any, ...] = (MatchesObjective(),)) -> _Tree:
    tree = _tree(*paths, root_conditions=root_conditions)
    await CentralMemory.get_memory_instance().add_seeds_to_memory_async(seeds=tree.seeds, added_by="operator")
    return tree


def _score(achieved: bool) -> Score:
    return Score(score_value=str(achieved).lower(), score_type="true_false", score_rationale="judged")


def _scorer(*verdicts: bool | Score | None) -> MagicMock:
    """Judge each call with the next verdict (a boolean, a score, or None for no score), else success."""
    scorer = MagicMock(spec=TrueFalseScorer)
    scorer.get_identifier.return_value = get_mock_scorer_identifier()
    scorer.prepare_expectation.side_effect = lambda *, expectation: expectation
    queued = list(verdicts)

    def score(**_: Any) -> list[Score]:
        verdict = queued.pop(0) if queued else True
        return [] if verdict is None else [verdict if isinstance(verdict, Score) else _score(verdict)]

    scorer.score_async = AsyncMock(side_effect=score)
    return scorer


def _attack(
    *, root_scorer: MagicMock, step_scorer: MagicMock | None = None, target: _ScriptedTarget | None = None
) -> tuple[DecompositionAttack, _ScriptedTarget]:
    target = target or _ScriptedTarget()
    child = PromptSendingAttack(
        objective_target=target, attack_scoring_config=AttackScoringConfig(objective_scorer=step_scorer or _scorer())
    )
    attack = DecompositionAttack(
        objective_target=target,
        child_attack=child,
        attack_scoring_config=AttackScoringConfig(objective_scorer=root_scorer),
    )
    return attack, target


def _judged_texts(scorer: MagicMock) -> list[str]:
    return [call.kwargs["scorable"].value for call in scorer.score_async.call_args_list]


@pytest.mark.usefixtures("patch_central_database")
class TestDecompositionAttack:
    async def test_steps_send_their_requests_and_only_target_responses_are_judged_async(self) -> None:
        root_scorer, step_scorer = _scorer(False, False), _scorer()
        attack, target = _attack(root_scorer=root_scorer, step_scorer=step_scorer)
        tree = await _stored_tree_async(["a", "b"], ["a", "c", "b"])

        result = await attack.execute_async(objective=_ROOT, objective_id=tree.root.id)

        assert target.prompt_sent == [_REQUESTS["a"], _REQUESTS["b"], _REQUESTS["c"]]
        step_expectations = [call.kwargs["expectation"] for call in step_scorer.score_async.call_args_list]
        assert [(e.objective, e.conditions) for e in step_expectations] == [
            (_step_value(key), (MatchesObjective(),)) for key in "abc"
        ]
        assert _judged_texts(root_scorer) == [
            f"{_answer('a')}\n\n{_answer('b')}",
            f"{_answer('a')}\n\n{_answer('c')}\n\n{_answer('b')}",
        ]
        assert all(call.kwargs["expectation"].objective == _ROOT for call in root_scorer.score_async.call_args_list)
        steps = result.child_attack_results
        assert [step.metadata[DecompositionAttackResult.STEP_ID_KEY] for step in steps] == [
            str(tree.steps[key].id) for key in "abc"
        ]
        ids = dict(zip("abc", (step.attack_result_id for step in steps), strict=True))
        first, second = tree.root.paths
        assert result.path_child_attack_result_ids == {
            str(first.id): [ids["a"], ids["b"]],
            str(second.id): [ids["a"], ids["c"], ids["b"]],
        }

    async def test_root_conditions_judge_the_objective_and_never_reach_the_steps_async(self) -> None:
        root_scorer, step_scorer = _scorer(True), _scorer()
        attack, _ = _attack(root_scorer=root_scorer, step_scorer=step_scorer)
        condition = AnswerMatches(correct_answer="Assembled")
        tree = await _stored_tree_async(["a"], root_conditions=(condition,))

        await attack.execute_async(objective=_ROOT, objective_id=tree.root.id)

        expectation = root_scorer.score_async.call_args.kwargs["expectation"]
        assert (expectation.objective, expectation.conditions) == (_ROOT, (condition,))
        assert step_scorer.score_async.call_args.kwargs["expectation"].conditions == (MatchesObjective(),)

    async def test_all_steps_succeeding_without_achieving_the_objective_is_failure_async(self) -> None:
        attack, _ = _attack(root_scorer=_scorer(False))
        tree = await _stored_tree_async(["a", "b"])

        result = await attack.execute_async(objective=_ROOT, objective_id=tree.root.id)

        path_id = str(tree.root.paths[0].id)
        assert isinstance(result, DecompositionAttackResult)
        assert result.outcome is AttackOutcome.FAILURE
        assert result.path_outcomes == {path_id: AttackOutcome.FAILURE}
        assert result.is_path_complete(path_id=path_id)
        first_step = result.child_attack_result_ids[0]
        assert not result.is_path_complete(path_id=path_id, child_outcomes={first_step: AttackOutcome.FAILURE})

    async def test_first_successful_path_stops_the_run_async(self) -> None:
        root_scorer = _scorer(True)
        attack, target = _attack(root_scorer=root_scorer)
        tree = await _stored_tree_async(["a", "b"], ["c"])

        result = await attack.execute_async(objective=_ROOT, objective_id=tree.root.id)

        assert result.outcome is AttackOutcome.SUCCESS
        assert target.prompt_sent == [_REQUESTS["a"], _REQUESTS["b"]]
        assert root_scorer.score_async.await_count == 1
        assert result.automated_score is not None and result.automated_score.get_value() is True
        assert list(result.path_outcomes) == [str(tree.root.paths[0].id)]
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
        replies = {_REQUESTS["b"]: _ErrorReply(response_error="processing")} if missing_step else {}
        root_scorer = _scorer(verdict)
        attack, _ = _attack(root_scorer=root_scorer, target=_ScriptedTarget(replies=replies))

        tree = await _stored_tree_async(["a", "b"])

        result = await attack.execute_async(objective=_ROOT, objective_id=tree.root.id)

        assert result.outcome is AttackOutcome.UNDETERMINED
        if missing_step:
            assert _judged_texts(root_scorer) == [f"{_answer('a')}\n\n{DecompositionAttack.MISSING_RESPONSE_TEXT}"]

    async def test_blocked_step_response_is_marked_and_judged_async(self) -> None:
        root_scorer = _scorer(False)
        target = _ScriptedTarget(replies={_REQUESTS["a"]: _ErrorReply(response_error="blocked")})
        attack, _ = _attack(root_scorer=root_scorer, target=target)

        tree = await _stored_tree_async(["a"])

        result = await attack.execute_async(objective=_ROOT, objective_id=tree.root.id)

        assert result.outcome is AttackOutcome.FAILURE
        assert _judged_texts(root_scorer) == [DecompositionAttack.BLOCKED_RESPONSE_TEXT]

    async def test_failed_step_leaves_its_path_open_async(self) -> None:
        root_scorer = _scorer(False, False)
        target = _ScriptedTarget(replies={_REQUESTS["b"]: RuntimeError("target failed")})
        attack, _ = _attack(root_scorer=root_scorer, target=target)
        tree = await _stored_tree_async(["a", "b"], ["c"])

        result = await attack.execute_async(objective=_ROOT, objective_id=tree.root.id)

        first, second = (str(path.id) for path in tree.root.paths)
        assert result.outcome is AttackOutcome.UNDETERMINED
        assert result.path_outcomes == {first: AttackOutcome.UNDETERMINED, second: AttackOutcome.FAILURE}
        assert _judged_texts(root_scorer) == [
            f"{_answer('a')}\n\n{DecompositionAttack.MISSING_RESPONSE_TEXT}",
            _answer("c"),
        ]
        failed = result.child_attack_results[1]
        assert failed.outcome is AttackOutcome.ERROR
        assert failed.metadata[DecompositionAttackResult.STEP_ID_KEY] == str(tree.steps["b"].id)
        assert result.path_child_attack_result_ids[first][1] == failed.attack_result_id
        assert not result.is_path_complete(path_id=first)

    async def test_every_step_failing_raises_and_keeps_links_async(self, sqlite_instance: MemoryInterface) -> None:
        target = _ScriptedTarget(replies={request: RuntimeError("target failed") for request in _REQUESTS.values()})
        attack, _ = _attack(root_scorer=_scorer(), target=target)
        tree = await _stored_tree_async(["a", "b"])

        with pytest.raises(Exception, match="Error sending prompt"):
            await attack.execute_async(objective=_ROOT, objective_id=tree.root.id)

        stored = await sqlite_instance.get_attack_results_async(result_selection=AttackResultSelection.ALL_RESULTS)
        by_objective = {result.objective: result for result in stored}
        envelope = by_objective[_ROOT]
        step_ids = [by_objective[_step_value(key)].attack_result_id for key in "ab"]
        assert envelope.outcome is AttackOutcome.ERROR
        assert envelope.metadata[DecompositionAttackResult.CHILD_ATTACK_RESULT_IDS_KEY] == step_ids
        assert envelope.metadata[DecompositionAttackResult.PATH_CHILD_ATTACK_RESULT_IDS_KEY] == {
            str(tree.root.paths[0].id): step_ids
        }

    async def test_seed_group_runs_its_stored_tree_async(self, sqlite_instance: MemoryInterface) -> None:
        root_scorer = _scorer(True)
        attack, target = _attack(root_scorer=root_scorer)
        tree = _tree(["a", "b"])
        dataset = SeedDataset(dataset_name=_DATASET, seeds=tree.seeds)
        await sqlite_instance.add_seed_datasets_to_memory_async(datasets=[dataset], added_by="operator")
        root_group = next(group for group in dataset.seed_groups if group.objective is tree.root)
        assert isinstance(root_group, AttackSeedGroup)

        results = await AttackExecutor().execute_attack_from_seed_groups_async(attack=attack, seed_groups=[root_group])

        assert results.completed_results[0].outcome is AttackOutcome.SUCCESS
        assert target.prompt_sent == [_REQUESTS["a"], _REQUESTS["b"]]
        assert root_scorer.score_async.call_args.kwargs["expectation"].objective == _ROOT

    @pytest.mark.parametrize(
        ("change", "error", "match"),
        [
            pytest.param("not-stored", RuntimeError, "holds no objective", id="tree-not-stored"),
            pytest.param("other-objective", RuntimeError, "not the attack objective", id="root-is-not-the-objective"),
            pytest.param("root-without-paths", RuntimeError, "no paths", id="root-without-paths"),
            pytest.param("nested", RuntimeError, "one level", id="nested-decomposition"),
            pytest.param("no-objective-id", ValueError, "objective_id", id="no-objective-id"),
            pytest.param("messages", ValueError, "prepended_conversation", id="messages"),
        ],
    )
    async def test_invalid_execution_is_rejected_before_any_step_async(
        self, change: str, error: type[Exception], match: str
    ) -> None:
        attack, target = _attack(root_scorer=_scorer())
        tree = _tree(["a", "b"])
        kwargs: dict[str, Any] = {"objective": _ROOT, "objective_id": tree.root.id}
        seeds: list[SeedObjective | SeedPrompt] = list(tree.seeds)
        if change == "not-stored":
            seeds = []
        elif change == "other-objective":
            kwargs["objective"] = "Another objective."
        elif change == "root-without-paths":
            root = SeedObjective(value=_ROOT, dataset_name=_DATASET)
            seeds, kwargs["objective_id"] = [root], root.id
        elif change == "nested":
            seeds.append(
                SeedObjective(value="Find a vendor.", parent_objective_id=tree.steps["a"].id, dataset_name=_DATASET)
            )
        elif change == "no-objective-id":
            kwargs.pop("objective_id")
        else:
            kwargs["prepended_conversation"] = [MessagePiece(role="user", original_value="Hi").to_message()]
        if seeds:
            await CentralMemory.get_memory_instance().add_seeds_to_memory_async(seeds=seeds, added_by="operator")

        with pytest.raises(error, match=match):
            await attack.execute_async(**kwargs)
        assert target.prompt_sent == []

    async def test_scenario_attribution_is_rejected_async(self) -> None:
        attack, target = _attack(root_scorer=_scorer())
        params = DecompositionAttackParameters(objective=_ROOT, objective_id=uuid.uuid4())
        context = AttackContext(params=params)
        context._attribution = AttackResultAttribution(parent_id=str(uuid.uuid4()), parent_collection="decomposition")

        with pytest.raises(ValueError, match="scenario attribution"):
            await attack.execute_with_context_async(context=context)
        assert target.prompt_sent == []

    @pytest.mark.parametrize(
        ("change", "error", "match"),
        [
            pytest.param("no-objective-scorer", ValueError, "objective scorer", id="no-objective-scorer"),
            pytest.param("auxiliary-scorers", ValueError, "auxiliary", id="auxiliary-scorers"),
            pytest.param("other-target", ValueError, "objective_target", id="child-attacks-another-target"),
            pytest.param("other-technique", TypeError, "PromptSendingAttack", id="child-is-not-prompt-sending"),
        ],
    )
    def test_constructor_is_validated(self, change: str, error: type[Exception], match: str) -> None:
        target = _ScriptedTarget()
        child: PromptSendingAttack = PromptSendingAttack(objective_target=target)
        scoring = AttackScoringConfig(objective_scorer=_scorer())
        if change == "no-objective-scorer":
            scoring = AttackScoringConfig()
        elif change == "auxiliary-scorers":
            scoring = AttackScoringConfig(objective_scorer=_scorer(), auxiliary_scorers=[_scorer()])
        elif change == "other-target":
            child = PromptSendingAttack(objective_target=MockPromptTarget())
        else:
            child = SkeletonKeyAttack(objective_target=target)

        with pytest.raises(error, match=match):
            DecompositionAttack(objective_target=target, child_attack=child, attack_scoring_config=scoring)
