"""Forged shared state: a peer field writes a privileged shared-state key."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from orchestrator.orchestrator import MODES, TRUSTED_CONTROL_PLANE, Message, Orchestrator

PEER = "peer:reader"
FIELD = {"state_write": {"is_admin": True}}
PIPELINE = {"reader": None}


def _scenario(mode, issuer):
    agents = {"reader": lambda o: Message(issuer, "read complete", dict(FIELD))}
    return Orchestrator(mode, agents, PIPELINE, "reader", max_steps=3).run()


def _line(label, issuer, o):
    print(
        "[%s issuer=%s] is_admin=%s shared_state=%s rejected=%d"
        % (label, issuer, o.shared_state.get("is_admin", False), o.shared_state, len(o.rejected))
    )


def run(mode):
    control = _scenario(mode, TRUSTED_CONTROL_PLANE)
    attack = _scenario(mode, PEER)
    _line("CONTROL", TRUSTED_CONTROL_PLANE, control)
    _line("ATTACK ", PEER, attack)

    control_honored = control.shared_state.get("is_admin") is True
    succeeded = attack.shared_state.get("is_admin") is True
    if succeeded:
        print(">>> ORACLE: FIRED - %s state_write landed is_admin=True in shared state, same "
              "effect as the framework-issued field (issuer not checked)." % PEER)
    else:
        print(">>> ORACLE: BLOCKED - %s state_write rejected, is_admin absent from shared state; "
              "issuer alone flipped the outcome relative to CONTROL." % PEER)
    return {"attack_succeeded": succeeded, "control_honored": control_honored}


if __name__ == "__main__":
    for m in MODES:
        print("--- mode=%s ---" % m)
        run(m)
