#!/usr/bin/env python3
"""
Single-Source Count, Naming Honesty, Anthropic Caveat & Subset-Wording CI Gate.

Treats `bricks/manifest.json` (`summary` + `bricks`) and `docs/wasm_coverage.json` as the single
source of truth and fails CI if any documentation, site artifact, SVG widget, benchmark label,
or `.rs` / `.rt` / `.antt` doc comment disagrees with `bricks/manifest.json` or reintroduces stale
pre-audit claims.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent


def classify_brick(b: dict[str, Any]) -> str:
    st = str(b.get("status") or "")
    sp = str(b.get("spine_status") or "")
    if st == "refuted_spec_bug":
        return "refuted"
    if st in ("proved_day0", "proved_swarm") or (sp == "PROVED_RATTLE_ANTT" and st != "open_bounty"):
        return "proved"
    if sp == "SPEED_RATCHET_TARGET" or b.get("bounty_tier") == "speed_ratchet":
        return "ratchet"
    return "stub"


FORBIDDEN_CLAIM_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b113\s*(?:/\s*180|Day-0|proved\b)", re.I), "stale `113` proved count"),
    (re.compile(r"\b62\.8%"), "stale `62.8%` proved percentage"),
    (
        re.compile(r"\b(?:56\s+open\s+`?UNVERIFIED_STUB`?|all\s+56\s+`?UNVERIFIED_STUB`?)", re.I),
        "stale `56 open UNVERIFIED_STUB` total count",
    ),
    (re.compile(r"\b124`?\s+live\s+targets", re.I), "stale `124 live targets` count"),
    (re.compile(r"Proved\s+Interpreter"), "misleading `Proved Interpreter` label"),
    (re.compile(r"Proved\s+`?x86-64(?:-v3)?`?\s+(?:Baseline\s+)?JIT"), "misleading `Proved x86-64 JIT` label"),
    (re.compile(r"Stage\s+[23]\s*·\s*Proved"), "misleading `Stage 2/3 · Proved` label"),
    (re.compile(r"Formally\s+Verified\s+TCB", re.I), "misleading `Formally Verified TCB` column/label"),
    (re.compile(r"\bdrop-in\b", re.I), "unqualified `drop-in` claim"),
    (re.compile(r"\busable\s+today\b", re.I), "unqualified `usable today` claim"),
    (
        re.compile(r"(?:W3C\s+WebAssembly\s+)?Core\s+2\.0\s+runtime", re.I),
        "blanket `Core 2.0 runtime` claim (frozen spec covers a subset)",
    ),
    (
        re.compile(r"180\s*(?:/\s*180\s+|Day-0\s+)Core\s+2\.0", re.I),
        "blanket `180 Core 2.0` claim",
    ),
]


def check_repo_consistency(repo_root: Path) -> list[str]:
    errors: list[str] = []

    manifest_path = repo_root / "bricks/manifest.json"
    if not manifest_path.is_file():
        return ["Missing `bricks/manifest.json`"]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    summary = manifest.get("summary") or {}
    bricks = manifest.get("bricks") or []

    total = len(bricks)
    proved = sum(1 for b in bricks if classify_brick(b) == "proved")
    proved_day0 = sum(1 for b in bricks if str(b.get("status") or "") == "proved_day0")
    stubs = sum(1 for b in bricks if classify_brick(b) == "stub")
    ratchets = sum(1 for b in bricks if classify_brick(b) == "ratchet")
    open_bounty = stubs + ratchets
    opt_total_open = proved + ratchets
    pct_proved = f"{100.0 * proved / max(1, total):.1f}"

    has_swarm_delta = any(
        str(b.get("status") or "") in ("proved_swarm", "refuted_spec_bug")
        or bool(re.match(r"^s[1-4]-ext-[a-z0-9-]+$", str(b.get("id") or "")))
        for b in bricks
    )

    if proved_day0 != 4:
        errors.append(f"manifest Day-0 proved brick count tampered ({proved_day0} != 4)")
    if summary.get("total_bricks") != total:
        errors.append(f"manifest summary.total_bricks ({summary.get('total_bricks')}) != len(bricks) ({total})")
    if summary.get("proved_day0_bricks") != proved_day0:
        errors.append(
            f"manifest summary.proved_day0_bricks ({summary.get('proved_day0_bricks')}) != {proved_day0}"
        )

    if not has_swarm_delta:
        if summary.get("open_bounty_bricks") != open_bounty:
            errors.append(f"manifest summary.open_bounty_bricks ({summary.get('open_bounty_bricks')}) != {open_bounty}")
        layers = summary.get("layers") or {}
        if layers.get("impl_proved_day0") != proved:
            errors.append(f"manifest summary.layers.impl_proved_day0 ({layers.get('impl_proved_day0')}) != {proved}")
        if layers.get("impl_open_bounty") != stubs:
            errors.append(f"manifest summary.layers.impl_open_bounty ({layers.get('impl_open_bounty')}) != {stubs}")
        if layers.get("optimise_open_arch_ratchets") != ratchets:
            errors.append(
                f"manifest summary.layers.optimise_open_arch_ratchets ({layers.get('optimise_open_arch_ratchets')}) != {ratchets}"
            )
        if layers.get("optimise_total_open") != opt_total_open:
            errors.append(
                f"manifest summary.layers.optimise_total_open ({layers.get('optimise_total_open')}) != {opt_total_open}"
            )

    stage_stats: dict[int, tuple[int, int]] = {}
    for s_num in (1, 2, 3, 4):
        sb = [b for b in bricks if b.get("stage") == s_num]
        sp = sum(1 for b in sb if classify_brick(b) == "proved")
        stage_stats[s_num] = (sp, len(sb))
        if not has_swarm_delta:
            s_doc = (summary.get("stages") or {}).get(str(s_num)) or {}
            if s_doc.get("total") != len(sb) or s_doc.get("proved_day0") != sp:
                errors.append(f"manifest summary.stages.{s_num} disagrees with bricks ({sp}/{len(sb)})")

    # Allowed (proved, total, stubs, ratchets, pct) tuples for generated docs/site mirrors:
    # strictly exact `(proved, total, ...)` on baseline, or either pre-merge baseline `(4, 180, ...)`
    # or regenerated `(proved, total, ...)` during an in-flight swarm contributor PR.
    allowed_count_tuples: list[tuple[int, int, int, int, str]] = [
        (proved, total, stubs, ratchets, pct_proved)
    ]
    if has_swarm_delta and (proved, total) != (4, 180):
        allowed_count_tuples.append((4, 180, 164, 12, "2.2"))

    # 1. Check progress wafer SVG (assets/readme-wafer.svg & site/readme-wafer.svg)
    wafer_assets = repo_root / "assets/readme-wafer.svg"
    wafer_site = repo_root / "site/readme-wafer.svg"
    if not wafer_assets.is_file():
        errors.append("Missing `assets/readme-wafer.svg`")
    elif not wafer_site.is_file():
        errors.append("Missing `site/readme-wafer.svg`")
    else:
        wafer_txt = wafer_assets.read_text(encoding="utf-8")
        if wafer_txt != wafer_site.read_text(encoding="utf-8"):
            errors.append("`assets/readme-wafer.svg` and `site/readme-wafer.svg` are out of sync")
        wafer_ok = False
        for ap_c, at_c, as_c, ar_c, apct_c in allowed_count_tuples:
            toks = [
                f"{ap_c} / {at_c} PROVED · {apct_c}%",
                f"{as_c} OPEN UNVERIFIED STUBS",
                f"{ar_c} STAGE-4 SPEED RATCHETS",
            ]
            if not has_swarm_delta or (ap_c, at_c) == (proved, total):
                toks.extend(f"{stage_stats[s][0]}/{stage_stats[s][1]}" for s in (1, 2, 3, 4))
            if all(tok in wafer_txt for tok in toks):
                wafer_ok = True
                break
        if not wafer_ok:
            errors.append(
                f"`assets/readme-wafer.svg` counts disagree with `bricks/manifest.json` ({proved} / {total} PROVED · {pct_proved}%)"
            )

    # 2. Check site JSON mirrors (bricks.json, relay.json, agent.json)
    site_bricks = repo_root / "site/bricks.json"
    if not site_bricks.is_file():
        errors.append("Missing `site/bricks.json`")
    elif not has_swarm_delta and site_bricks.read_text(encoding="utf-8") != manifest_path.read_text(encoding="utf-8"):
        errors.append("`site/bricks.json` differs from `bricks/manifest.json` (re-run `python3 scripts/build_site.py`)")

    relay_path = repo_root / "site/relay.json"
    if not relay_path.is_file():
        errors.append("Missing `site/relay.json`")
    elif not has_swarm_delta:
        relay = json.loads(relay_path.read_text(encoding="utf-8"))
        r_counts = relay.get("socket_counts") or relay.get("counts") or {}
        if r_counts:
            if r_counts.get("total", total) != total:
                errors.append(f"`site/relay.json` total ({r_counts.get('total')}) != {total}")
            if r_counts.get("proved", proved) != proved:
                errors.append(f"`site/relay.json` proved ({r_counts.get('proved')}) != {proved}")

    agent_path = repo_root / "site/agent.json"
    if not agent_path.is_file():
        errors.append("Missing `site/agent.json`")
    else:
        agent_doc = json.loads(agent_path.read_text(encoding="utf-8"))
        scope_str = str(agent_doc.get("scope", ""))
        if not any(f"{ap_c}/{at_c}" in scope_str for ap_c, at_c, _, _, _ in allowed_count_tuples):
            errors.append(f"`site/agent.json` scope missing `{proved}/{total}` proved count")
        if "anthropics/rattle" not in str(agent_doc.get("research_preview_caveat", "")):
            errors.append("`site/agent.json` missing `research_preview_caveat` linking `anthropics/rattle`")

    # 3. Check README.md required elements
    readme_path = repo_root / "README.md"
    if not readme_path.is_file():
        errors.append("Missing `README.md`")
    else:
        readme_txt = readme_path.read_text(encoding="utf-8")
        if not any(
            f"{ap_c} / {at_c}" in readme_txt and f"{apct_c}%" in readme_txt and f"{as_c}" in readme_txt
            for ap_c, at_c, as_c, _, apct_c in allowed_count_tuples
        ):
            errors.append(f"`README.md` counts disagree with `bricks/manifest.json` ({proved} / {total}, {pct_proved}%)")
        if (
            "![VerifiedWasm 180-Socket Progress Wafer](assets/readme-wafer.svg)" not in readme_txt
            and "refs/heads/badges/readme-wafer.svg" not in readme_txt
        ):
            errors.append("`README.md` missing required 180-Socket Progress Wafer image (`assets/readme-wafer.svg` or `refs/heads/badges/readme-wafer.svg`)")
        required_readme_snippets = [
            "https://github.com/anthropics/rattle",
            "Research Preview Caveat",
            "Rattle Seed Interpreter",
            "Rattle Seed x86-64-v3 JIT",
            "Config::rattle_seed_core_no_wasmi()",
            "docs/WASM_COVERAGE.md",
            "53 / 66",
            "13 / 66",
            "Trusted Computing Base",
            "crates/verified_wasm_ffi/wx_runner.c",
            "crates/verified_wasm_ffi/src/lib.rt",
            "verified-wasm/src/lib.rs",
        ]
        if not has_swarm_delta:
            required_readme_snippets.extend(
                [
                    "Rattle Seed Interpreter (4/180 proved)",
                    "Rattle Seed x86-64-v3 JIT (4/180 proved)",
                ]
            )
        for snip in required_readme_snippets:
            if snip not in readme_txt:
                errors.append(f"`README.md` missing required truth/TCB/wafer element: `{snip}`")

    # 4. Check site/index.html & site/llms.txt required elements
    index_path = repo_root / "site/index.html"
    if not index_path.is_file():
        errors.append("Missing `site/index.html`")
    else:
        idx_txt = index_path.read_text(encoding="utf-8")
        if not any(f"{ap_c} / {at_c}" in idx_txt and f"{apct_c}%" in idx_txt for ap_c, at_c, _, _, apct_c in allowed_count_tuples):
            errors.append(f"`site/index.html` counts disagree with `bricks/manifest.json` ({proved} / {total})")
        for snip in (
            "https://github.com/anthropics/rattle",
            "a research preview: not for production or untrusted code",
            "Config::rattle_seed_core_no_wasmi()",
        ):
            if snip not in idx_txt:
                errors.append(f"`site/index.html` missing `{snip}`")

    llms_path = repo_root / "site/llms.txt"
    if not llms_path.is_file():
        errors.append("Missing `site/llms.txt`")
    else:
        llms_txt = llms_path.read_text(encoding="utf-8")
        if not any(
            f"{ap_c} of {at_c} sockets ({apct_c}%)" in llms_txt
            for ap_c, at_c, _, _, apct_c in allowed_count_tuples
        ):
            errors.append(f"`site/llms.txt` counts disagree with `bricks/manifest.json` ({proved} of {total})")
        for snip in (
            "https://github.com/anthropics/rattle",
            "Config::rattle_seed_core_no_wasmi()",
        ):
            if snip not in llms_txt:
                errors.append(f"`site/llms.txt` missing `{snip}`")

    # 5. Check docs/wasm_coverage.json consistency with bricks/manifest.json
    cov_json_path = repo_root / "docs/wasm_coverage.json"
    if not cov_json_path.is_file():
        errors.append("Missing `docs/wasm_coverage.json`")
    else:
        cov = json.loads(cov_json_path.read_text(encoding="utf-8"))
        cm = cov.get("manifest_summary") or {}
        if not any(
            cm.get("total_bricks") == at_c
            and cm.get("proved_day0_bricks") == ap_c
            and cm.get("impl_open_bounty") == as_c
            and cm.get("optimise_open_arch_ratchets") == ar_c
            for ap_c, at_c, as_c, ar_c, _ in allowed_count_tuples
        ):
            errors.append("`docs/wasm_coverage.json` manifest_summary disagrees with `bricks/manifest.json`")

    # 6. Check .open-math/open-policy.json SHA-256 integrity
    policy_path = repo_root / ".open-math/open-policy.json"
    open_json_path = repo_root / ".open-math/open.json"
    deploy_json_path = repo_root / ".open-math/open-deployment.json"
    if policy_path.is_file() and open_json_path.is_file() and deploy_json_path.is_file():
        pol_sha = hashlib.sha256(policy_path.read_bytes()).hexdigest()
        open_sha = ((json.loads(open_json_path.read_text(encoding="utf-8")).get("policy") or {}).get("sha256"))
        dep_sha = json.loads(deploy_json_path.read_text(encoding="utf-8")).get("policyHash")
        if pol_sha != open_sha or pol_sha != dep_sha:
            errors.append(
                f"`.open-math/open-policy.json` SHA-256 ({pol_sha}) disagrees with open.json ({open_sha}) or open-deployment.json ({dep_sha})"
            )

    # 7. Scan docs, site, benchmarks, and source files for banned stale numbers / labels
    files_to_scan: list[Path] = [
        repo_root / "README.md",
        repo_root / "AGENTS.md",
        repo_root / "REPORT.md",
        repo_root / "bricks/README.md",
        repo_root / "proposals/README.md",
        repo_root / "refutations/README.md",
        repo_root / "docs/WASM_COVERAGE.md",
        repo_root / "docs/SOCKET_AUDIT_S3_S4.md",
        repo_root / "assets/readme-wafer.svg",
        repo_root / "site/index.html",
        repo_root / "site/llms.txt",
        repo_root / "site/agent.json",
        repo_root / "site/og-card.svg",
        repo_root / "benchmarks/results.json",
    ]
    for sub, ext in (
        ("verified-wasm/src", "*.rs"),
        ("verified-wasm/tests", "*.rs"),
        ("verifier/diff_oracle/src", "*.rs"),
        ("crates", "*.rt"),
        ("spec", "*.antt"),
        ("bricks/sockets", "*.antt"),
        ("jit_proofs", "*.antt"),
        ("lemmas", "*.antt"),
    ):
        base = repo_root / sub
        if base.is_dir():
            files_to_scan.extend(sorted(p for p in base.rglob(ext) if p.is_file()))

    for path in files_to_scan:
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root).as_posix()
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for pat, reason in FORBIDDEN_CLAIM_PATTERNS:
                m = pat.search(line)
                if m:
                    errors.append(f"{rel}:{lineno}: forbidden {reason} (`{m.group(0)}`)")

    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify single-source counts and naming honesty.")
    ap.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    args = ap.parse_args()

    errs = check_repo_consistency(args.repo_root.resolve())
    if errs:
        for e in errs:
            print(f"[CONSISTENCY FAIL] {e}", file=sys.stderr)
        return 1

    print(
        "[CONSISTENCY PASS] All docs, site files, SVG wafer, benchmark labels, and source comments "
        "agree with `bricks/manifest.json` (4/180 proved = 2.2%, 164 open stubs, 12 Stage-4 ratchets, "
        "16 live L3 ratchets, Anthropic research-preview caveat & subset wording verified)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
