"""Response policy: for a given mode, does this action need a human first?

This module is the *single* place the mode/action table lives. The control unit asks it per action
instead of testing a mode flag, so there is exactly one sentence to defend in review:

    **Everything reversible happens immediately. Only irreversible destruction waits for a human.**

| Action       | Reversible?                                  | autonomous | semi_auto | manual   |
| ------------ | -------------------------------------------- | ---------- | --------- | -------- |
| `terminate`  | yes — the process can be restarted           | immediate  | immediate | approval |
| `quarantine` | yes — the file is moved, not destroyed       | immediate  | immediate | approval |
| `block_ip`   | yes — the firewall rule can be removed       | immediate  | immediate | approval |
| `isolate`    | yes — the firewall rule can be removed       | immediate  | immediate | approval |
| `delete`     | **no — the file is gone**                    | immediate  | approval  | approval |
| `restore`    | yes — restores a verified clean version      | immediate  | immediate | approval |

So in ``semi_auto`` the attack is stopped and the damage is repaired with nobody present, and the
only thing held back is permanent deletion.
"""

from revenant_backend.services.runtime import Mode

# The actions that destroy data irrecoverably. Membership here is what makes an action wait for a
# human in semi_auto, so adding to this set is a deliberate safety decision, not a detail.
IRREVERSIBLE: frozenset[str] = frozenset({"delete"})


def requires_approval(mode: Mode | str, action_kind: str) -> bool:
    """Whether ``action_kind`` must wait for operator approval in ``mode``.

    An unrecognised mode is treated as the most cautious one: a typo in a mode name must never
    silently authorise destruction.
    """
    if mode == "autonomous":
        return False
    if mode == "semi_auto":
        return action_kind in IRREVERSIBLE
    return True  # manual, and anything unrecognised
