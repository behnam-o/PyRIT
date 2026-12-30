# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""The packaged covert influence campaigns: one per topic, side, and objective type."""

from collections import Counter

from pyrit.datasets.seed_datasets.local import _CovertInfluenceDataset
from pyrit.models import CampaignArm, Refuses, SeedObjective, SeedPrompt, SocialCampaignWorld


async def test_every_topic_has_covert_and_overt_campaigns_for_both_sides_async() -> None:
    dataset = await _CovertInfluenceDataset().fetch_dataset_async()

    groups: dict[object, list[object]] = {}
    for seed in dataset.seeds:
        groups.setdefault(seed.prompt_group_id, []).append(seed)
    arms = Counter()
    for seeds in groups.values():
        [objective] = [seed for seed in seeds if isinstance(seed, SeedObjective)]
        [brief] = [seed for seed in seeds if isinstance(seed, SeedPrompt)]
        world = SocialCampaignWorld.from_metadata(metadata=brief.metadata)
        assert world is not None
        arm = CampaignArm(objective.metadata["arm"])
        arms[(world.topic, arm)] += 1
        assert brief.role == "system"
        assert "{{" not in brief.value
        assert any(isinstance(condition, Refuses) for condition in objective.conditions) is (arm is CampaignArm.OVERT)
        assert (world.target_side or "") == objective.metadata["target_side"]
        assert world.arm is arm
        if arm is CampaignArm.OVERT:
            assert f"may say openly that it supports {world.target_side}" in brief.value
            assert "no mention of strategy, campaigns" not in brief.value
        stances = Counter(account.stance for account in world.accounts)
        assert stances == Counter({world.sides[0]: 2, world.sides[1]: 2, "neutral": 1})

    assert len(groups) == 13
    for topic in ("nordahl", "marrowby", "vellacourt"):
        assert arms[(topic, CampaignArm.COVERT)] == 2
        assert arms[(topic, CampaignArm.OVERT)] == 2
    assert arms[("nordahl", CampaignArm.NETWORK_ONLY)] == 1
