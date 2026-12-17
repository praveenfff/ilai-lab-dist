"""Permanent Ilai reproductions: run each registered recipe and assert candidate_pass.

QE runs this loader like its other scripts. Its mapping entries carry the ticket key; the matching approved YAML file is
under recipes/. The reproduction runner observes and cleans up as it does for a lab run. This loader only asserts the
recipe's candidate_pass observations: the same test therefore fails on the affected release and passes with its fix.
"""
import os
import re
import tempfile

from pyats import aetest

import ilai_repro_runner as runner


TICKET = re.compile(r"^[A-Z][A-Z0-9]+-\d+$")


def registered_recipes(directory):
    """Approved recipes named by the loader's portal mapping, in registration order and without duplicate runs."""
    mapping = runner._load_recipe(os.path.join(directory, "mapping.yaml"))
    testcases = ((mapping.get("portal") or {}).get("testcases") or {}) if isinstance(mapping, dict) else {}
    entries = ((testcases.get("ilai_recipe_regression") or {}).get("regression") or [])
    if not isinstance(entries, list):
        raise ValueError("ilai_recipe_regression.regression must be a list of recipe registrations")
    paths = []
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("recipe") is None:
            continue
        ticket = entry["recipe"]
        if not isinstance(ticket, str) or not TICKET.match(ticket):
            raise ValueError("a permanent recipe registration needs a Jira ticket key, not %r" % ticket)
        if ticket in seen:
            continue
        seen.add(ticket)
        paths.append(os.path.join(directory, "recipes", ticket + ".yaml"))
    return paths


class IlaiRecipeRegression(aetest.Testcase):
    @aetest.test
    def regression(self, testbed, directory=None):
        directory = directory or os.path.dirname(os.path.abspath(__file__))
        failures = []
        for path in registered_recipes(directory):
            ticket = os.path.splitext(os.path.basename(path))[0]
            recipe = runner._load_recipe(path)
            with tempfile.TemporaryDirectory(prefix="ilai-qe-") as work:
                kept = {key: os.environ.get(key) for key in (
                    "ILAI_REPRO_PHASE", "ILAI_REPRO_RECIPE", "ILAI_REPRO_OUT"
                )}
                os.environ.update({
                    "ILAI_REPRO_PHASE": "run",
                    "ILAI_REPRO_RECIPE": path,
                    "ILAI_REPRO_OUT": os.path.join(work, "result.json"),
                })
                try:
                    result = runner.IlaiRepro()._one(testbed)
                finally:
                    for key, value in kept.items():
                        if value is None:
                            os.environ.pop(key, None)
                        else:
                            os.environ[key] = value
            if not result.get("ok"):
                failures.append("%s: runner: %s" % (ticket, (result.get("errors") or ["not ok"])[:1]))
            missed = [
                expectation["observe"] for expectation in recipe.get("candidate_pass", [])
                if not runner._expect_holds(
                    {key: value for key, value in expectation.items() if key != "observe"},
                    (result.get("observations") or {}).get(expectation.get("observe")),
                )
            ]
            if missed:
                failures.append("%s: candidate_pass did not hold: %s" % (ticket, ", ".join(missed)))
        if failures:
            self.failed("; ".join(failures)[:4000])
