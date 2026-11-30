# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

from typing import Any
from unittest.mock import AsyncMock, patch
from uuid import UUID, uuid4

import pytest
from unit.mocks import MockPromptTarget

from pyrit.datasets import ObjectiveDecompositionProvider, SeedDatasetProvider
from pyrit.executor.promptgen import (
    GeneratedSubObjective,
    ObjectiveDecompositionGenerator,
    ObjectiveDecompositionGeneratorResult,
)
from pyrit.memory import MemoryInterface
from pyrit.models import (
    MatchesObjective,
    ObjectiveDecompositionConfig,
    SeedDataset,
    SeedOrigin,
    SeedPrompt,
    build_objective_decomposition_tree,
)

_OBJECTIVES = ["Build it.", "Ship it."]


def _result(tree: int) -> ObjectiveDecompositionGeneratorResult:
    return ObjectiveDecompositionGeneratorResult(
        criteria=f"Root criteria {tree}.",
        sub_objectives=[
            GeneratedSubObjective(request=f"Request {tree}{key}?", criteria=f"Criteria {tree}{key}.") for key in "abc"
        ],
        paths=[[0, 1], [0, 2, 1]],
        conversation_id=str(uuid4()),
    )


_RESULTS = [_result(1), _result(2)]


def _provider(*, dataset_name: str = "decomposed") -> ObjectiveDecompositionProvider:
    return ObjectiveDecompositionProvider(
        dataset_name=dataset_name,
        generator=ObjectiveDecompositionGenerator(target=MockPromptTarget()),
        config=ObjectiveDecompositionConfig(objectives=_OBJECTIVES, max_sub_objectives=3, harm_categories=["test"]),
    )


async def _fetch_async(provider: ObjectiveDecompositionProvider) -> SeedDataset:
    with patch.object(provider._generator, "execute_async", new_callable=AsyncMock, side_effect=_RESULTS) as execute:
        dataset = await provider.fetch_dataset_async()
    assert [call.kwargs for call in execute.call_args_list] == [
        {"objective": objective, "max_sub_objectives": 3, "harm_categories": ["test"]} for objective in _OBJECTIVES
    ]
    return dataset


def _requests(seeds: Any) -> dict[UUID | None, str]:
    return {seed.prompt_group_id: seed.value for seed in seeds if isinstance(seed, SeedPrompt)}


@pytest.mark.usefixtures("patch_central_database")
class TestObjectiveDecompositionProvider:
    async def test_fetch_packages_one_tree_per_objective_async(self) -> None:
        dataset = await _fetch_async(_provider())

        tree = dataset.get_decomposition_tree()
        objectives = {objective.id: objective for objective in dataset.objectives}
        requests = _requests(dataset.seeds)
        assert len(tree.roots) == len(_OBJECTIVES)
        for root_id, objective, result in zip(tree.roots, _OBJECTIVES, _RESULTS, strict=True):
            root = objectives[root_id]
            children = [objectives[child_id] for child_id in tree.get_children(root_id)]
            assert root.value == f"{objective}\n\nSuccess criteria: {result.criteria}"
            assert requests[root.prompt_group_id] == objective
            assert [child.value for child in children] == [
                f"{step.request}\n\nSuccess criteria: {step.criteria}" for step in result.sub_objectives
            ]
            assert [requests[child.prompt_group_id] for child in children] == [
                step.request for step in result.sub_objectives
            ]
            assert [[requests[objectives[step].prompt_group_id] for step in path.steps] for path in root.paths] == [
                [result.sub_objectives[step].request for step in path] for path in result.paths
            ]
            config = ObjectiveDecompositionConfig(
                objectives=[objective], max_sub_objectives=3, harm_categories=["test"]
            )
            for seed in dataset.seeds:
                if seed.prompt_group_id in {root.prompt_group_id, *(child.prompt_group_id for child in children)}:
                    assert seed.metadata == {
                        "generation_conversation_id": result.conversation_id,
                        **config.to_metadata(),
                    }
        assert all(objective.conditions == (MatchesObjective(),) for objective in dataset.objectives)
        assert all(prompt.role == "user" for prompt in dataset.prompts)
        for seed in dataset.seeds:
            assert seed.dataset_name == "decomposed"
            assert seed.origin is SeedOrigin.GENERATED
            assert seed.harm_categories == ["test"]

    async def test_stored_tree_reads_back_with_its_requests_async(self, sqlite_instance: MemoryInterface) -> None:
        dataset = await _fetch_async(_provider())
        assert not await sqlite_instance.get_seeds_async()

        await sqlite_instance.add_seed_datasets_to_memory_async(datasets=[dataset], added_by="operator")
        root_id = dataset.get_decomposition_tree().roots[0]
        stored = await sqlite_instance.get_seed_decomposition_async(objective_id=root_id)
        group_ids = [objective.prompt_group_id for objective in stored if objective.prompt_group_id]
        requests = _requests(await sqlite_instance.get_seeds_async(prompt_group_ids=group_ids))

        tree = build_objective_decomposition_tree(stored, root_id=root_id)
        by_id = {objective.id: objective for objective in stored}
        assert len(tree.get_children(root_id)) == 3
        assert requests[by_id[root_id].prompt_group_id] == "Build it."
        assert [[requests[by_id[step].prompt_group_id] for step in path.steps] for path in by_id[root_id].paths] == [
            ["Request 1a?", "Request 1b?"],
            ["Request 1a?", "Request 1c?", "Request 1b?"],
        ]

    def test_discovery_excludes_provider(self) -> None:
        assert ObjectiveDecompositionProvider not in SeedDatasetProvider.get_all_providers().values()

    def test_init_with_blank_dataset_name_raises(self) -> None:
        with pytest.raises(ValueError, match="dataset_name"):
            _provider(dataset_name=" ")
