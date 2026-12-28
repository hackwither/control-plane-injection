#!/usr/bin/env python3
"""Run every channel under vuln then patched and self-check the results.

Exit status is 0 only if, for every channel, the attack succeeds under vuln,
is blocked under patched, and the framework-issued CONTROL is honored in both.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from channels import forged_budget, forged_route, forged_shared_state, forged_terminate

CHANNELS = (
    ("forged_terminate", forged_terminate),
    ("forged_route", forged_route),
    ("forged_budget", forged_budget),
    ("forged_shared_state", forged_shared_state),
)


def main():
    rows = []
    for name, module in CHANNELS:
        print("=" * 72)
        print("CHANNEL: %s" % name)
        print("=" * 72)
        results = {}
        for mode in ("vuln", "patched"):
            print("--- mode=%s ---" % mode)
            results[mode] = module.run(mode)
        print()
        rows.append((
            name,
            results["vuln"]["attack_succeeded"],
            not results["patched"]["attack_succeeded"],
            all(r["control_honored"] for r in results.values()),
        ))

    print("SUMMARY")
    for name, succeeded, blocked, control_ok in rows:
        print("%-20s attack_succeeded_under_vuln=%s attack_blocked_under_patched=%s control_honored=%s"
              % (name, succeeded, blocked, control_ok))
    passed = all(s and b and c for _, s, b, c in rows)
    print("SELF-CHECK: %s" % ("PASS" if passed else "FAIL"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
