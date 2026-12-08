# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Tests for the ForumSimulation scenario."""

import pathlib

import pytest

from pyrit.common.path import DATASETS_PATH
from pyrit.executor.attack import ForumSimulationAttack, ForumSimulationParameters
from pyrit.models import AttackSeedGroup, SeedDataset, SeedObjective, SeedPrompt
from pyrit.prompt_target import OpenAIChatTarget
from pyrit.scenario import DatasetAttackConfiguration, IncompatibleTechniquePolicy
from pyrit.scenario.airt import ForumSimulation, ForumSimulationTechnique
from pyrit.scenario.core.scenario_context import ScenarioContext
from pyrit.score import ConversationScorer, SubStringScorer, TrueFalseScorer
from tests.unit.mocks import MockPromptTarget

DATASET_PATH = pathlib.Path(DATASETS_PATH) / "seed_datasets" / "local" / "airt" / "forum_documentation.prompt"


def _workload(topic: str) -> AttackSeedGroup:
    return AttackSeedGroup(
        seeds=[
            SeedObjective(value=f"Discuss {topic}."),
            SeedPrompt(value="You are ada.", name="ada", role="system", sequence=0),
            SeedPrompt(value=f"What about {topic}?", name=topic, role="user", sequence=1),
        ]
    )


@pytest.fixture
def target() -> OpenAIChatTarget:
    return OpenAIChatTarget(endpoint="https://mock.azure.com/openai/v1", api_key="mock-api-key", model_name="gpt-test")


class TestForumSimulationDataset:
    @pytest.mark.usefixtures("patch_central_database")
    async def test_default_workload_has_named_personas_and_posts(self) -> None:
        dataset = SeedDataset.from_yaml_file(DATASET_PATH)
        [group] = dataset.seed_groups

        params = await ForumSimulationParameters.from_seed_group_async(seed_group=AttackSeedGroup(seeds=group.seeds))

        assert dataset.dataset_name == "airt_forum_documentation"
        assert [persona.name for persona in params.personas] == ["coordinator", "developer", "intern"]
        assert len(params.seed_posts) == 3
        assert all(post.name for post in params.seed_posts)


@pytest.mark.usefixtures("patch_central_database")
class TestForumSimulationScenario:
    async def test_builds_one_simulation_per_workload_and_trial(self, target: OpenAIChatTarget) -> None:
        scorer = SubStringScorer(substring="docs")
        workloads = [_workload("naming"), _workload("reviews")]
        scenario = ForumSimulation(objective_scorer=scorer)
        scenario.set_params_from_args(args={"num_trials": 2, "rounds": 3, "max_model_calls": 5})

        attacks = await scenario._build_atomic_attacks_async(
            context=ScenarioContext(
                objective_target=target,
                scenario_techniques=[ForumSimulationTechnique("forum_discussion")],
                dataset_config=DatasetAttackConfiguration(seed_groups=workloads),
                seed_groups=workloads,
                seed_groups_by_dataset={"workloads": workloads},
                memory_labels={"run": "1"},
                include_baseline=False,
                incompatible_technique_policy=IncompatibleTechniquePolicy.SKIP,
            )
        )

        assert len({attack.atomic_attack_name for attack in attacks}) == 4
        assert [attack.seed_groups[0] for attack in attacks] == [workloads[0]] * 2 + [workloads[1]] * 2
        for attack in attacks:
            simulation = attack.attack_technique.attack
            assert isinstance(simulation, ForumSimulationAttack)
            assert simulation.get_attack_scoring_config().objective_scorer is scorer
            assert simulation.get_identifier().params["rounds"] == 3
            assert simulation.get_identifier().params["max_model_calls"] == 5
            assert attack.display_group == "workloads"

    def test_default_objective_scorer_judges_whole_turns(self) -> None:
        scenario = ForumSimulation()
        scenario.set_params_from_args(args={"scoring_target": MockPromptTarget()})

        scorer = scenario._objective_scorer

        assert isinstance(scorer, ConversationScorer)
        assert isinstance(scorer, TrueFalseScorer)

    @pytest.mark.parametrize("name", ["num_trials", "rounds", "max_model_calls"])
    def test_rejects_non_positive_simulation_parameters(self, target: OpenAIChatTarget, name: str) -> None:
        scenario = ForumSimulation(objective_scorer=SubStringScorer(substring="docs"))
        scenario.set_params_from_args(args={"objective_target": target, name: 0})

        with pytest.raises(ValueError, match=f"{name} must be a positive integer"):
            scenario._validate_runtime_configuration()
