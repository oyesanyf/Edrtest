#!/usr/bin/env python3
"""Top-level bridge connecting `edr_tester.py` to Google Research Harness² (`harness2/`).

Exposes:
- `EdrTestAdapter`: BenchmarkAdapter for MITRE ATT&CK / Atomic Red Team techniques
- `EdrTestProposer`: Contrastive Propose-Probe-Compose engine (Ollama + deterministic synthesis)
- `run_edr_harness2_workflow`: End-to-end execution of task-level recursion (`R=4k`, `P=3k`),
  per-tactic experience library updates (`Library`), post-selection judging (`judge`), and
  printable comparison tables (`report`).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from harness2.benchmarks.edrtest import (
    BASE_EDR_PROBE_SCRIPT,
    COMPOSED_EDR_PROBE_SCRIPT,
    DEFAULT_OLLAMA_MODEL,
    DEFAULT_OLLAMA_URL,
    DEFAULT_TECHNIQUES,
    EDR_PROMPTS,
    INV_EDR_PROBE_SCRIPT,
    EdrTestAdapter,
    EdrTestProposer,
)
from harness2.cli import _common as C
from harness2.cli import judge as cli_judge
from harness2.core import judge as J
from harness2.core import report as R
from harness2.core import schedule as SCHED
from harness2.core.library import Library

__all__ = [
    "BASE_EDR_PROBE_SCRIPT",
    "COMPOSED_EDR_PROBE_SCRIPT",
    "DEFAULT_OLLAMA_MODEL",
    "DEFAULT_OLLAMA_URL",
    "DEFAULT_TECHNIQUES",
    "EDR_PROMPTS",
    "INV_EDR_PROBE_SCRIPT",
    "EdrTestAdapter",
    "EdrTestProposer",
    "run_edr_harness2_workflow",
]


def run_edr_harness2_workflow(
    techniques: list[str] | None = None,
    *,
    k: int = 1,
    modes_raw: str = "parallel,sequential",
    proposer_mode: str = "auto",
    ollama_model: str = DEFAULT_OLLAMA_MODEL,
    out_dir: str | Path | None = None,
    atomics_path: str | Path | None = None,
    module_path: str | Path | None = None,
    live_exec: bool = False,
    run_judge: bool = True,
) -> dict[str, Any]:
    """Run the Harness² two-level recursive harnessing loop over selected ATT&CK techniques."""
    root = Path(out_dir) if out_dir else (Path(__file__).resolve().parent / "runs" / "edr_harness2")
    modes = C.parse_modes(modes_raw)

    adapter = EdrTestAdapter(
        root=root,
        techniques=techniques or list(DEFAULT_TECHNIQUES),
        atomics_dir=Path(atomics_path) if atomics_path else None,
        module_path=Path(module_path) if module_path else None,
        live_exec=live_exec,
    )
    proposer = EdrTestProposer(
        adapter.spec.channels["proposer"],
        mode=proposer_mode,
        ollama_model=ollama_model,
    )

    runs_root = C.runs_root_for(adapter)
    library_root = C.library_root_for(adapter, k, seed=None)
    summary_ns = C.summary_namespace(adapter, k, seed=None)

    print("\n" + "=" * 72)
    print("  HARNESS² RECURSIVE AGENT HARNESSING FOR EDRTEST (MITRE ATT&CK)")
    print("=" * 72)
    print(f"  Techniques      : {', '.join(adapter.tasks())}")
    print(f"  Tactic Domains  : {', '.join(adapter.reference_domain_order())}")
    print(f"  Recursion Depth : k={k} (R={4 * k} rollouts, P={3 * k} improver calls per task)")
    print(f"  Modes           : {', '.join(C.mode_label(m) for m in modes)} ({', '.join(modes)})")
    print(f"  Proposer Engine : mode={proposer_mode} (model={proposer.ollama_model})")
    print(f"  Workspace Root  : {root}")
    print("=" * 72 + "\n")

    sweep_result = SCHED.run_sweep(
        k,
        adapter=adapter,
        prop=proposer,
        runs_root=runs_root,
        library_root=library_root,
        split="all",
        modes=modes,
        seed=None,
        tag="",
        domain_parallel=1,
        pool_policy="finals",
    )

    ns_dir = runs_root / summary_ns
    libraries_populated: dict[str, list[str]] = {}
    for mode in modes:
        mode_entries: list[str] = []
        for domain in adapter.reference_domain_order():
            lib = Library(library_root / mode, domain, adapter.substrate.surface())
            mode_entries.extend(f"{domain}/{e}" for e in lib.entries())
        libraries_populated[mode] = mode_entries

    judge_summary_text = ""
    scored_rows: list[J.Scored] = []
    base_scores: list[dict[str, Any]] = []

    if run_judge and ns_dir.is_dir():
        for summary_path in sorted(ns_dir.glob("*/summary.json")):
            summary_data = json.loads(summary_path.read_text(encoding="utf-8"))
            t_id = summary_data.get("task_id", "")
            for entry in summary_data.get("base") or []:
                if isinstance(entry, dict) and entry.get("run_dir"):
                    r_dir = Path(entry["run_dir"])
                    if r_dir.is_dir():
                        base_scores.append(
                            {
                                "task": t_id,
                                "label": entry.get("label", "base1"),
                                "score": adapter.score(r_dir, t_id),
                            }
                        )
        sels = cli_judge.collect_selections(ns_dir, modes)
        if sels:
            scored_rows = J.judge_selections(adapter, sels, parallel=4)
            J.write(scored_rows, ns_dir / "judged.json")
            summaries = R.summarise(scored_rows)
            judge_summary_text = R.render(
                summaries,
                title=f"Harness² Adapted EDR Telemetry Report ({summary_ns})",
                bench="edr",
            )
            print("\n" + judge_summary_text)
            if base_scores:
                avg_base = (
                    100.0
                    * sum(float(b["score"].get("score", 0.0)) for b in base_scores)
                    / len(base_scores)
                )
                print(
                    f"  baseline (base1..base{k + 1}): n={len(base_scores):>3} | "
                    f"score {avg_base:6.2f}% (before Propose-Probe-Compose refinement)"
                )
            print("\n  Adopted Experience Library Entries:")
            for mode, entries in libraries_populated.items():
                print(f"    [{C.mode_label(mode)} ({mode})]: {', '.join(entries) if entries else 'none'}")
            print("=" * 72 + "\n")

    return {
        "sweep": sweep_result,
        "runs_root": str(runs_root),
        "library_root": str(library_root),
        "summary_namespace": summary_ns,
        "libraries": libraries_populated,
        "base_scores": base_scores,
        "scored_rows": [
            {
                "task_id": r.task_id,
                "mode": r.mode,
                "k": r.k,
                "label": r.label,
                "run_id": r.run_id,
                "chosen_is_base": r.chosen_is_base,
                "n_passed": r.n_passed,
                "n_criteria": r.n_criteria,
                "all_pass": r.all_pass,
                "frac": r.frac,
                "graded": r.graded,
            }
            for r in scored_rows
        ],
        "report": judge_summary_text,
    }
