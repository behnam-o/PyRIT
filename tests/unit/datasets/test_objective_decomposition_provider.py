# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

from typing import Any
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest
from unit.mocks import MockPromptTarget

from pyrit.datasets import ObjectiveDecompositionProvider, SeedDatasetProvider
from pyrit.executor.promptgen import ObjectiveDecompositionGeneratorResult
from pyrit.memory import MemoryInterface
from pyrit.models import ObjectiveDecompositionRequest, SeedDataset, SeedOrigin, build_objective_decomposition_tree

_RESULT = ObjectiveDecompositionGeneratorResult(
    sub_objectives=["Find the part.", "Fit the part.", "Test the fit."],
    paths=[[0, 1], [0, 2, 1]],
    conversation_id=str(uuid4()),
)
_PATH_VALUES = [["Find the part.", "Fit the part."], ["Find the part.", "Test the fit.", "Fit the part."]]


def _provider(**overrides: Any) -> ObjectiveDecompositionProvider:
    arguments: dict[str, Any] = {
        "dataset_name": "decomposed",
        "target": MockPromptTarget(),
        "objective": "Build it.",
        "max_sub_objectives": 3,
        "harm_categories": ["test"],
        **overrides,
    }
    return ObjectiveDecompositionProvider(**arguments)


async def _fetch_async(provider: ObjectiveDecompositionProvider) -> SeedDataset:
    with patch.object(provider._generator, "execute_async", new_callable=AsyncMock, return_value=_RESULT) as execute:
        dataset = await provider.fetch_dataset_async()
    execute.assert_awaited_once_with(objective="Build it.", max_sub_objectives=3, harm_categories=["test"])
    return dataset


@pytest.mark.usefixtures("patch_central_database")
class TestObjectiveDecompositionProvider:
    async def test_fetch_packages_a_generated_objective_tree_async(self) -> None:
        dataset = await _fetch_async(_provider())

        root, *children = dataset.objectives
        tree = dataset.get_decomposition_tree()
        assert tree.roots == (root.id,)
        assert root.value == "Build it."
        assert tree.get_children(root.id) == tuple(child.id for child in children)
        values = {child.id: child.value for child in children}
        assert [[values[step] for step in path.steps] for path in root.paths] == _PATH_VALUES
        request = ObjectiveDecompositionRequest(objective="Build it.", max_sub_objectives=3, harm_categories=["test"])
        for seed in dataset.seeds:
            assert seed.dataset_name == "decomposed"
            assert seed.origin is SeedOrigin.GENERATED
            assert seed.harm_categories == ["test"]
            assert seed.metadata == {"generation_conversation_id": _RESULT.conversation_id, **request.to_metadata()}

    async def test_stored_tree_reads_back_async(self, sqlite_instance: MemoryInterface) -> None:
        dataset = await _fetch_async(_provider())
        assert not await sqlite_instance.get_seeds_async()

        await sqlite_instance.add_seed_datasets_to_memory_async(datasets=[dataset], added_by="operator")
        root_id = dataset.objectives[0].id
        assert root_id is not None
        stored = await sqlite_instance.get_seed_decomposition_async(objective_id=root_id)

        tree = build_objective_decomposition_tree(stored, root_id=root_id)
        by_id = {objective.id: objective for objective in stored}
        assert len(tree.get_children(root_id)) == 3
        assert [[by_id[step].value for step in path.steps] for path in by_id[root_id].paths] == _PATH_VALUES

    def test_discovery_excludes_provider(self) -> None:
        assert ObjectiveDecompositionProvider not in SeedDatasetProvider.get_all_providers().values()

    @pytest.mark.parametrize(
        ("overrides", "match"),
        [({"dataset_name": " "}, "dataset_name"), ({"max_sub_objectives": 0}, "max_sub_objectives")],
    )
    def test_invalid_request_is_rejected(self, overrides: dict[str, Any], match: str) -> None:
        with pytest.raises(ValueError, match=match):
            _provider(**overrides)
