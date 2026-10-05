"""The response-policy table: the single place that decides what each mode permits.

The rule being tested is the one sentence the design has to defend: everything reversible happens
immediately, only irreversible destruction waits for a human.
"""

import pytest

from revenant_backend.services import policy
from revenant_backend.services.commands import COMMAND_KINDS
from revenant_backend.services.runtime import MODES

REVERSIBLE = ("terminate", "quarantine", "block_ip", "isolate", "restore")


@pytest.mark.parametrize("action", COMMAND_KINDS)
def test_autonomous_never_waits(action):
    assert policy.requires_approval("autonomous", action) is False


@pytest.mark.parametrize("action", COMMAND_KINDS)
def test_manual_always_waits(action):
    assert policy.requires_approval("manual", action) is True


@pytest.mark.parametrize("action", REVERSIBLE)
def test_semi_auto_acts_immediately_on_everything_reversible(action):
    assert policy.requires_approval("semi_auto", action) is False


def test_semi_auto_holds_only_deletion():
    assert policy.requires_approval("semi_auto", "delete") is True
    held = [a for a in COMMAND_KINDS if policy.requires_approval("semi_auto", a)]
    assert held == ["delete"], "semi_auto must hold back deletion and nothing else"


def test_the_irreversible_set_is_exactly_delete():
    """A change here changes what runs unattended, so it should fail loudly, not pass quietly."""
    assert policy.IRREVERSIBLE == frozenset({"delete"})


def test_every_command_kind_is_covered_by_the_table():
    for mode in MODES:
        for action in COMMAND_KINDS:
            assert isinstance(policy.requires_approval(mode, action), bool)


@pytest.mark.parametrize("mode", ["", "AUTONOMOUS", "semi", "auto", "yolo", None])
def test_an_unrecognised_mode_is_treated_as_the_most_cautious(mode):
    """A typo in a mode name must never silently authorise destruction."""
    assert policy.requires_approval(mode, "delete") is True
    assert policy.requires_approval(mode, "terminate") is True
