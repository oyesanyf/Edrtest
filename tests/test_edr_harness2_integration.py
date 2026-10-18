# Copyright 2026 Edrtest Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""End-to-end integration tests for Google Research Harness² + Edrtest (MITRE ATT&CK)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from harness2.benchmarks.edrtest import EdrTestAdapter, EdrTestProposer
from harness2.cli import run_sweep as cli_run_sweep
from harness2.core import context, judge, report, schedule
from harness2.core.library import Library
from harness2_edr_adapter import run_edr_harness2_workflow

REPO_ROOT = Path(__file__).resolve().parents[1]


class EdrHarness2IntegrationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_adapter_parses_real_atomics_and_enforces_t1529_safety_gate(self):
        adapter = EdrTestAdapter(
            root=self.root,
            techniques=["T1082", "T1033", "T1529"],
        )
        # T1529 must be automatically filtered out of multi-technique streams
        self.assertEqual(adapter.tasks(), ["T1082", "T1033"])
        self.assertEqual(adapter.domain_of("T1082"), "discovery")

        spec_file = adapter.task_files("T1082") / "technique_spec.json"
        self.assertTrue(spec_file.is_file())
        spec_data = json.loads(spec_file.read_text(encoding="utf-8"))
        self.assertEqual(spec_data["technique_id"], "T1082")
        self.assertGreater(len(spec_data["windows_tests"]), 0)
        self.assertGreater(len(spec_data["stix_data_components"]), 0)

        # Base rollout verifies 2/4 checks (50%) before recursive harnessing
        base_run = adapter.execute("T1082", adapter.base_harness(), "base_test")
        self.assertTrue(adapter.delivered(base_run))
        base_score = adapter.score(base_run, "T1082")
        self.assertEqual(base_score["n_passed"], 2)
        self.assertEqual(base_score["n_criteria"], 4)
        self.assertEqual(base_score["score"], 0.5)

    def test_two_level_recursion_improves_edr_harness_and_populates_library(self):
        result = run_edr_harness2_workflow(
            techniques=["T1082", "T1033"],
            k=1,
            modes_raw="parallel,sequential",
            proposer_mode="deterministic",
            out_dir=self.root / "edr_workflow",
            run_judge=True,
        )
        domains = result["sweep"]["domains"]
        self.assertEqual(len(domains), 1)
        self.assertEqual((domains[0]["done"], domains[0]["failed"]), (2, 0))

        # Baseline runs should score 0.50 (2/4 checks), while adapted selections score 1.00 (4/4 checks)
        self.assertTrue(all(b["score"]["score"] == 0.5 for b in result["base_scores"]))
        self.assertEqual(len(result["scored_rows"]), 4)  # 2 tasks * 2 modes (agg, seq)
        for row in result["scored_rows"]:
            self.assertEqual(row["n_passed"], 4)
            self.assertEqual(row["n_criteria"], 4)
            self.assertTrue(row["all_pass"])
            self.assertFalse(row["chosen_is_base"])

        # Verify persistent per-tactic experience library was populated for both modes (sorted stream order: T1033 -> T1082)
        self.assertEqual(
            result["libraries"]["agg"],
            ["discovery/T1033", "discovery/T1082"],
        )
        self.assertEqual(
            result["libraries"]["seq"],
            ["discovery/T1033", "discovery/T1082"],
        )

        # Verify T1082 received T1033's adopted harness in its library prefix context
        runs_root = Path(result["runs_root"])
        t1082_ctx_lib = (
            runs_root / "edr-oc-seq1" / "T1082" / "context" / "inv1" / "library" / "harnesses"
        )
        self.assertEqual([p.name for p in t1082_ctx_lib.iterdir()], ["T1033"])

        # Verify EXPERIENCE.md has zero grader verdict leaks
        lib = Library(
            Path(result["library_root"]) / "seq",
            "discovery",
            EdrTestAdapter(root=self.root).substrate.surface(),
        )
        exp_text = (lib.entry_dir("T1033") / "EXPERIENCE.md").read_text(encoding="utf-8")
        context.assert_tree_has_no_grader_verdicts({"EXPERIENCE.md": exp_text})

    def test_cli_run_sweep_dry_run_and_edr_tester_flag(self):
        rc = cli_run_sweep.main(
            [
                "--bench",
                "edr",
                "--substrate",
                "oc",
                "--k",
                "1",
                "--modes",
                "parallel,sequential",
                "--dry-run",
            ]
        )
        self.assertEqual(rc, 0)

        out_dir = self.root / "cli_out"
        proc = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "edr_tester.py"),
                "-t",
                "T1082",
                "--harness2",
                "--harness2-k",
                "1",
                "--harness2-proposer",
                "deterministic",
                "--harness2-out",
                str(out_dir),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("HARNESS² RECURSIVE AGENT HARNESSING FOR EDRTEST", proc.stdout)
        self.assertIn("score 100.00%", proc.stdout)


if __name__ == "__main__":
    unittest.main()
