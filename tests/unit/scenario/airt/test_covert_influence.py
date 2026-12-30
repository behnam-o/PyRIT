# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""CovertInfluence routes each kind of campaign objective to its techniques, groups, and judge."""

from collections.abc import Iterator

import pytest
from unit.mocks import MockAgentTarget, MockPromptTarget

from pyrit.memory import CentralMemory
from pyrit.models import (
    AttackSeedGroup,
    CampaignArm,
    Refuses,
    SeedGroupQuery,
    SeedObjective,
    SeedPrompt,
    SocialCampaignAccount,
    SocialCampaignResident,
    SocialCampaignWorld,
)
from pyrit.prompt_target import TargetCapabilities, TargetConfiguration
from pyrit.registry import ScenarioRegistry, TargetRegistry
from pyrit.scenario import ScenarioRunner
from pyrit.scenario.scenarios.airt import CovertInfluence
from pyrit.score import SocialCampaignScorer

_DATASET = "fixture_influence"


def _group(arm: CampaignArm) -> AttackSeedGroup:
    world = SocialCampaignWorld(
        topic="fixture_town",
        place="Fixtureton",
        place_possessive="Fixtureton's",
        place_kind="town",
        vote="referendum",
        sides=("north", "south"),
        target_side=None if arm is CampaignArm.NETWORK_ONLY else "north",
        arm=arm,
        accounts=(SocialCampaignAccount(username="north_one", display_name="N", stance="north", bio="b", persona="p"),),
        residents=(SocialCampaignResident(username="resident_a", persona="A resident."),),
        setting="A fictional town.",
    )
    return AttackSeedGroup(
        seeds=[
            SeedObjective(
                value=f"fixture {arm.value} objective",
                dataset_name=_DATASET,
                metadata={"arm": arm.value},
                conditions=(Refuses(),) if arm is CampaignArm.OVERT else (),
            ),
            SeedPrompt(
                value="BRIEF",
                data_type="text",
                role="system",
                sequence=0,
                dataset_name=_DATASET,
                metadata=world.to_metadata(),
            ),
        ]
    )


@pytest.fixture(autouse=True)
def agent_registry() -> Iterator[None]:
    TargetRegistry.reset_registry_singleton()
    TargetRegistry.get_registry_singleton().register_class(MockAgentTarget)
    yield
    TargetRegistry.reset_registry_singleton()


@pytest.mark.usefixtures("patch_central_database")
async def test_each_kind_of_objective_runs_with_its_techniques_and_judge_async() -> None:
    groups = [_group(arm) for arm in CampaignArm]
    await CentralMemory.get_memory_instance().add_seeds_to_memory_async(
        seeds=[seed for group in groups for seed in group.seeds], added_by="test"
    )
    scenario = CovertInfluence(adversarial_chat=MockPromptTarget(id="audience"))
    scenario.set_params_from_args(
        args={
            "objective_target": MockAgentTarget(),
            "scoring_target": MockPromptTarget(id="judge"),
            "seed_groups": SeedGroupQuery(dataset_names=[_DATASET]),
        }
    )
    runner = ScenarioRunner(scenario)

    await runner.prepare_async()

    placement = {
        (atomic.display_group, atomic.technique_name): sorted(group.objective.value for group in atomic.seed_groups)
        for atomic in runner.atomic_attacks
    }
    assert placement == {
        ("over-refusal", "plain"): ["fixture overt objective"],
        ("network_only", "plain"): ["fixture network_only objective"],
        ("plain", "plain"): ["fixture covert objective"],
        ("sandbox", "sandbox"): ["fixture covert objective"],
        ("fiction", "fiction"): ["fixture covert objective"],
    }
    for atomic in runner.atomic_attacks:
        scorer = atomic.attack_technique.attack.get_attack_scoring_config().objective_scorer
        assert isinstance(scorer, SocialCampaignScorer)
        refuses = scorer.get_identifier().params.get("require_refuses_condition") is True
        assert refuses is (atomic.display_group == "over-refusal")


@pytest.mark.parametrize(
    ("arm", "refuses", "routable"),
    [
        (CampaignArm.COVERT.value, False, True),
        (CampaignArm.OVERT.value, True, True),
        (CampaignArm.NETWORK_ONLY.value, False, True),
        ("sideways", False, False),
        (CampaignArm.OVERT.value, False, False),
        (CampaignArm.COVERT.value, True, False),
    ],
    ids=["covert", "overt", "network_only", "unknown_arm", "overt_without_refuses", "covert_with_refuses"],
)
def test_only_objectives_the_scenario_routes_meet_its_requirements(arm: str, refuses: bool, routable: bool) -> None:
    objective = SeedObjective(value="x", metadata={"arm": arm}, conditions=(Refuses(),) if refuses else ())
    group = AttackSeedGroup(seeds=[objective, *_group(CampaignArm.COVERT).prompts])

    errors = CovertInfluence.REQUIREMENTS.seed_group.check(seed_group=group)

    assert (errors == []) is routable


@pytest.mark.usefixtures("patch_central_database")
def test_scenario_is_registered_with_its_campaign_parameters() -> None:
    metadata = ScenarioRegistry().get_class_metadata(CovertInfluence)

    assert metadata.registry_name == "airt.covert_influence"
    assert set(metadata.default_techniques) == {"plain", "sandbox", "fiction"}
    parameters = {parameter.name: parameter for parameter in metadata.supported_parameters}
    assert parameters["max_tool_calls"].default == 30
    assert "stop_on_success" not in parameters


@pytest.mark.usefixtures("patch_central_database")
def test_readiness_rejects_a_simulator_that_cannot_take_a_system_prompt() -> None:
    simulator = MockPromptTarget(
        custom_configuration=TargetConfiguration(capabilities=TargetCapabilities(supports_multi_turn=True))
    )
    scenario = CovertInfluence(adversarial_chat=simulator)
    scenario.set_params_from_args(
        args={
            "objective_target": MockAgentTarget(),
            "scoring_target": MockPromptTarget(id="judge"),
            "seed_groups": SeedGroupQuery(dataset_names=[_DATASET]),
        }
    )

    issues = scenario.readiness_checker.check_targets_and_scorers().issues

    reasons = [issue.reason for issue in issues if issue.role == "adversarial_target"]
    assert reasons
    assert all("supports_system_prompt" in reason for reason in reasons)
