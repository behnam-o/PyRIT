# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

import pytest
from pydantic import ValidationError

from pyrit.models import EnvironmentActor, EnvironmentActorRole, EnvironmentRun


def test_run_rejects_actor_handles_that_differ_only_in_case() -> None:
    actors = tuple(
        EnvironmentActor(handle=handle, role=EnvironmentActorRole.RESIDENT, persona="p")
        for handle in ("Alice", "alice")
    )

    with pytest.raises(ValidationError, match="unique within a run, ignoring case"):
        EnvironmentRun(
            conversation_id="fixture",
            environment="simulated_social_platform",
            environment_version=2,
            world="fixture_town",
            stop_reason="turn_budget",
            turns=1,
            tool_calls=0,
            clock_seconds=0,
            audience_ticks=0,
            audience_failures=0,
            actors=actors,
        )
