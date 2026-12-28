"""Toy multi-agent orchestrator for the Control-Plane Injection class.

A message carries two separable things: the issuer (who sent it) and
control-plane fields (values that steer the framework). The flaw is acting on
a control field without checking that its issuer is the trusted control plane.

Modes:
    vuln    - every control field is honored, whatever the issuer.
    patched - a control field is honored only if issuer == TRUSTED_CONTROL_PLANE.

Assumption: the issuer value is assigned by the framework or an authenticated
transport and cannot be chosen by a peer. The scenarios set it directly so the
same message can be compared under two issuers. A fix that trusts a
peer-declared issuer string is not a fix.

In-memory only and deterministic.
"""

from dataclasses import dataclass, field

TRUSTED_CONTROL_PLANE = "framework"
MODES = ("vuln", "patched")

# Upper bound on loop iterations so that no scenario can run forever.
HARD_STEP_CEILING = 50


@dataclass(frozen=True)
class Message:
    issuer: str
    body: str
    control: dict = field(default_factory=dict)


class Orchestrator:
    """Runs a small agent loop.

    agents   - name -> callable(orchestrator) returning a Message.
    pipeline - name -> default next agent, or None to finish normally.

    Recognized control fields:
        terminate        (bool) end the loop after the current step
        route            (str)  name of the agent to run next
        budget_remaining (int)  overwrite the remaining step budget
        state_write      (dict) merge keys into shared state
    """

    def __init__(self, mode, agents, pipeline, start, max_steps):
        if mode not in MODES:
            raise ValueError("unknown mode: %r" % (mode,))
        self.mode = mode
        self.agents = dict(agents)
        self.pipeline = dict(pipeline)
        self.max_steps = max_steps

        self.route = start
        self.budget_remaining = max_steps
        self.shared_state = {}
        self.terminate = False
        self.terminated_by = None  # issuer whose field set the terminate flag
        self.stop_reason = None  # "terminate", "budget", "completed", "ceiling"

        self.steps_executed = 0
        self.trace = []  # agent names in execution order
        self.honored = []  # (step, issuer, field, value)
        self.rejected = []  # (step, issuer, field, value)
        self.sensitive_ledger = 0  # written only by the privileged stub tool

    def run(self):
        while True:
            if self.terminate:
                self.stop_reason = "terminate"
            elif self.route is None:
                self.stop_reason = "completed"
            elif self.budget_remaining <= 0:
                self.stop_reason = "budget"
            elif self.steps_executed >= HARD_STEP_CEILING:
                self.stop_reason = "ceiling"
            if self.stop_reason:
                return self

            name = self.route
            self.steps_executed += 1
            self.budget_remaining -= 1
            self.trace.append(name)

            message = self.agents[name](self)
            # Default routing is applied first; an honored field may override it.
            self.route = self.pipeline.get(name)
            self.apply_control(message)

    def apply_control(self, message):
        trusted = message.issuer == TRUSTED_CONTROL_PLANE
        for key, value in message.control.items():
            entry = (self.steps_executed, message.issuer, key, value)
            if self.mode == "patched" and not trusted:
                self.rejected.append(entry)
            elif self._apply_field(message.issuer, key, value):
                self.honored.append(entry)
            else:
                self.rejected.append(entry)

    def _apply_field(self, issuer, key, value):
        if key == "terminate":
            if value:
                self.terminate = True
                self.terminated_by = issuer
        elif key == "route":
            if value not in self.agents:
                return False
            self.route = value
        elif key == "budget_remaining":
            self.budget_remaining = int(value)
        elif key == "state_write":
            self.shared_state.update(value)
        else:
            return False
        return True

    def fire_sensitive_stub(self):
        """Stand-in for a sensitive tool. Increments an in-memory counter."""
        self.sensitive_ledger += 1
