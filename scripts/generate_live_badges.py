#!/usr/bin/env python3
"""
Generate live auto-updating VerifiedWasm swarm progress artifacts for the orphan `badges` branch:
  1. `readme-wafer.svg` — 180-socket Ship-of-Theseus progress wafer SVG embedded at top of `README.md`
  2. `live-state.json`  — compact live telemetry JSON fetched by `verifiedwasm.org` (`site/index.html`)

Reads baseline `bricks/manifest.json` and overlays finalized accepted claims from `origin/evidence`
(`index.json` + `reports/*.json`) and merged artifacts from `origin/research` (`research/artifacts/*.json`).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import html
import json
from pathlib import Path
import subprocess
import sys
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
ACCEPTED_STATUSES = frozenset({"accepted", "merged", "credited", "finalized"})


def esc(s: Any) -> str:
    return html.escape(str(s), quote=True)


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


def _git_show_json(repo_root: Path, ref_path: str) -> Any | None:
    cp = subprocess.run(
        ["git", "show", ref_path],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if cp.returncode != 0 or not cp.stdout.strip():
        return None
    try:
        return json.loads(cp.stdout)
    except ValueError:
        return None


def _git_list_research_artifacts_ordered(repo_root: Path, research_ref: str) -> list[str]:
    """Return merged `research/artifacts/*.json` paths on `research_ref` in chronological merge order."""
    cp = subprocess.run(
        [
            "git",
            "log",
            "--reverse",
            "--diff-filter=AM",
            "--name-only",
            "--pretty=format:",
            research_ref,
            "--",
            "research/artifacts",
        ],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    ordered: list[str] = []
    seen: set[str] = set()
    if cp.returncode == 0:
        for raw in cp.stdout.splitlines():
            p = raw.strip()
            if p.startswith("research/artifacts/") and p.endswith(".json"):
                if p in seen:
                    ordered.remove(p)
                else:
                    seen.add(p)
                ordered.append(p)
    cp_tree = subprocess.run(
        ["git", "ls-tree", "-r", "--name-only", research_ref, "research/artifacts"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if cp_tree.returncode == 0:
        present = {
            ln.strip()
            for ln in cp_tree.stdout.splitlines()
            if ln.strip().startswith("research/artifacts/") and ln.strip().endswith(".json")
        }
        ordered = [p for p in ordered if p in present]
        for p in sorted(present):
            if p not in ordered:
                ordered.append(p)
    return ordered


def compute_live_state(
    repo_root: Path,
    evidence_ref: str | None = None,
    research_ref: str | None = None,
    in_flight_by_brick: dict[str, list[int]] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    manifest = json.loads((repo_root / "bricks/manifest.json").read_text(encoding="utf-8"))
    bricks: list[dict[str, Any]] = json.loads(json.dumps(manifest.get("bricks") or []))
    by_id: dict[str, dict[str, Any]] = {str(b["id"]): b for b in bricks if isinstance(b, dict) and "id" in b}

    bench_p = repo_root / "benchmarks/results.json"
    bench = json.loads(bench_p.read_text(encoding="utf-8")) if bench_p.is_file() else {}
    u_cfg = bench.get("universal_ratchet_stage2") or manifest.get("universal_ratchet_stage2") or {}
    standing_universal = int(u_cfg.get("day0_universal_score") or 34514)
    standing_s1 = 3473
    standing_s3 = 27972
    standing_lemmas = 4
    standing_defs = 0

    accepted_entries: list[dict[str, Any]] = []
    rejected_count = 0
    unique_wallets: set[str] = set()
    accepted_artifact_paths: list[str] = []

    if evidence_ref:
        idx_doc = _git_show_json(repo_root, f"{evidence_ref}:index.json")
        if isinstance(idx_doc, dict) and isinstance(idx_doc.get("entries"), list):
            for entry in idx_doc["entries"]:
                if not isinstance(entry, dict):
                    continue
                st = str(entry.get("status") or "").lower()
                pts_raw = str(entry.get("points") or "0")
                try:
                    pts_val = int(pts_raw)
                except ValueError:
                    pts_val = 0
                if st == "rejected":
                    rejected_count += 1
                    continue
                if st in ACCEPTED_STATUSES or pts_val > 0:
                    w = str(entry.get("wallet") or "").lower()
                    if w:
                        unique_wallets.add(w)
                    rep_rel = entry.get("report")
                    rep_doc = _git_show_json(repo_root, f"{evidence_ref}:{rep_rel}") if isinstance(rep_rel, str) else None
                    rat_id = ""
                    rat_val: int | None = None
                    art_path = ""
                    if isinstance(rep_doc, dict):
                        rec_ev = (rep_doc.get("record") or {}).get("evidence") or {}
                        art_path = str(rec_ev.get("artifact_path") or "")
                        rat = rec_ev.get("ratchet") or {}
                        if isinstance(rat, dict):
                            rat_id = str(rat.get("id") or "")
                            if isinstance(rat.get("metric_value"), int):
                                rat_val = int(rat["metric_value"])
                    if rat_id == "wasm-core20-x86-64-universal-9w-v2" and rat_val and rat_val > 0:
                        standing_universal = min(standing_universal, rat_val)
                    elif rat_id == "verified-wasm-stage1-validator-x86" and rat_val and rat_val > 0:
                        standing_s1 = min(standing_s1, rat_val)
                    elif rat_id == "verified-wasm-stage3-core-jit-x86" and rat_val and rat_val > 0:
                        standing_s3 = min(standing_s3, rat_val)
                    elif rat_id == "verified-wasm-lemmas" and rat_val is not None:
                        standing_lemmas = max(standing_lemmas, rat_val)
                    elif rat_id == "verified-wasm-def-extensions" and rat_val is not None:
                        standing_defs = max(standing_defs, rat_val)

                    if art_path:
                        accepted_artifact_paths.append(art_path)

                    accepted_entries.append(
                        {
                            "id": str(entry.get("id") or ""),
                            "pr": entry.get("pr"),
                            "title": str(entry.get("title") or ""),
                            "target": rat_id,
                            "metric_value": rat_val,
                            "points": pts_raw,
                            "decided_at": str(entry.get("decidedAt") or entry.get("updatedAt") or ""),
                        }
                    )

    if research_ref:
        merged_paths = _git_list_research_artifacts_ordered(repo_root, research_ref)
        for p in merged_paths:
            if p not in accepted_artifact_paths:
                accepted_artifact_paths.append(p)

        for art_rel in accepted_artifact_paths:
            art_doc = _git_show_json(repo_root, f"{research_ref}:{art_rel}")
            if not isinstance(art_doc, dict):
                continue
            files = art_doc.get("files")
            if not isinstance(files, dict):
                continue
            t_id = str(art_doc.get("target") or "")
            if t_id == "verified-wasm-def-extensions":
                prop_ids = {
                    rel.split("/")[1]
                    for rel in files
                    if isinstance(rel, str) and rel.startswith("proposals/") and rel.endswith("/def.json")
                }
                standing_defs = max(standing_defs, len(prop_ids))
            if "lemmas/manifest.json" in files:
                try:
                    lm = json.loads(files["lemmas/manifest.json"])
                    mods = [m for m in (lm.get("modules") or []) if isinstance(m, dict)]
                    standing_lemmas = max(standing_lemmas, len(mods))
                except ValueError:
                    pass
            if "bricks/manifest.json" in files:
                try:
                    bm = json.loads(files["bricks/manifest.json"])
                    for b_up in bm.get("bricks") or []:
                        if not isinstance(b_up, dict):
                            continue
                        bid = str(b_up.get("id") or "")
                        if bid not in by_id:
                            continue
                        st_up = str(b_up.get("status") or "")
                        cur = by_id[bid]
                        if cur.get("status") == "proved_day0":
                            continue
                        if st_up in ("proved_swarm", "refuted_spec_bug"):
                            cur["status"] = st_up
                            if b_up.get("spine_status"):
                                cur["spine_status"] = b_up["spine_status"]
                            if isinstance(b_up.get("lifecycle"), dict):
                                cur["lifecycle"] = b_up["lifecycle"]
                except ValueError:
                    pass
            for rel in files:
                if isinstance(rel, str) and rel.startswith("refutations/") and rel.endswith("/refutation.json"):
                    rid = rel.split("/")[1]
                    if rid in by_id and by_id[rid].get("status") != "proved_day0":
                        by_id[rid]["status"] = "refuted_spec_bug"

    if in_flight_by_brick:
        for bid, prs in in_flight_by_brick.items():
            if bid in by_id and classify_brick(by_id[bid]) in ("stub", "ratchet"):
                by_id[bid]["inFlightPRs"] = sorted(set(prs))

    total = len(bricks)
    proved_bricks = [b for b in bricks if classify_brick(b) == "proved"]
    swarm_proved_ids = [str(b["id"]) for b in proved_bricks if str(b.get("status")) == "proved_swarm"]
    day0_proved_ids = [str(b["id"]) for b in proved_bricks if str(b.get("status")) == "proved_day0"]
    refuted_ids = [str(b["id"]) for b in bricks if classify_brick(b) == "refuted"]
    proved = len(proved_bricks)
    stubs = sum(1 for b in bricks if classify_brick(b) == "stub")
    ratchets = sum(1 for b in bricks if classify_brick(b) == "ratchet")
    l3_open_total = proved + ratchets
    pct_proved = f"{100.0 * proved / max(1, total):.1f}"

    stage_counts: dict[str, dict[str, Any]] = {}
    for s_num in (1, 2, 3, 4):
        sb = [b for b in bricks if b.get("stage") == s_num]
        sp = sum(1 for b in sb if classify_brick(b) == "proved")
        sr = sum(1 for b in sb if classify_brick(b) == "ratchet")
        ss = sum(1 for b in sb if classify_brick(b) == "stub")
        srf = sum(1 for b in sb if classify_brick(b) == "refuted")
        stage_counts[str(s_num)] = {
            "total": len(sb),
            "proved": sp,
            "ratchets": sr,
            "stubs": ss,
            "refuted": srf,
            "pct_proved": round(100.0 * sp / max(1, len(sb)), 1),
        }

    state = {
        "schema": "verifiedwasm-live-state-v1",
        "repository": "MuncleUscles/verified-wasm",
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_bricks": total,
        "proved_count": proved,
        "proved_day0_count": len(day0_proved_ids),
        "proved_swarm_count": len(swarm_proved_ids),
        "refuted_count": len(refuted_ids),
        "open_stubs": stubs,
        "stage4_ratchets": ratchets,
        "l3_open_ratchets": l3_open_total,
        "pct_proved": pct_proved,
        "day0_proved_brick_ids": day0_proved_ids,
        "swarm_proved_brick_ids": swarm_proved_ids,
        "refuted_brick_ids": refuted_ids,
        "in_flight_by_brick": in_flight_by_brick or {},
        "stage_counts": stage_counts,
        "ratchet_standings": {
            "wasm-core20-x86-64-universal-9w-v2": standing_universal,
            "verified-wasm-stage1-validator-x86": standing_s1,
            "verified-wasm-stage3-core-jit-x86": standing_s3,
            "verified-wasm-lemmas": standing_lemmas,
            "verified-wasm-def-extensions": standing_defs,
            "verified-wasm-bricks-180": proved + len(refuted_ids),
        },
        "swarm_activity": {
            "accepted_count": len(accepted_entries),
            "rejected_on_merit_count": rejected_count,
            "unique_contributor_wallets": len(unique_wallets),
            "recent_accepted": list(reversed(accepted_entries[-10:])),
        },
    }
    return state, bricks


def render_wafer_svg(state: dict[str, Any], bricks: list[dict[str, Any]]) -> str:
    total = int(state["total_bricks"])
    proved = int(state["proved_count"])
    stubs = int(state["open_stubs"])
    ratchets = int(state["stage4_ratchets"])
    l3_open_total = int(state["l3_open_ratchets"])
    pct_proved = str(state["pct_proved"])
    swarm_ids = set(state.get("swarm_proved_brick_ids") or [])
    day0_ids = list(state.get("day0_proved_brick_ids") or [])
    standing_u = int((state.get("ratchet_standings") or {}).get("wasm-core20-x86-64-universal-9w-v2", 34514))
    acc_cnt = int((state.get("swarm_activity") or {}).get("accepted_count", 0))

    stage_meta = [
        (1, "S1 · Binary Decoder & Bytecode Validator"),
        (2, "S2 · Deterministic Interpreter & C-ABI"),
        (3, "S3 · Single-Pass x86-64 Baseline JIT"),
        (4, "S4 · v128 SIMD & Cycle-Count Speed Ratchets"),
    ]
    bar_w = 888
    p_px = max(4, int(round(bar_w * proved / max(1, total)))) if proved > 0 else 0
    r_px = int(round(bar_w * ratchets / max(1, total)))

    band_svgs: list[str] = []
    y_cursor = 148
    cell_w, cell_h, gap = 11, 13, 3
    for s_num, s_label in stage_meta:
        sb = [b for b in bricks if b.get("stage") == s_num]
        s_tot = max(1, len(sb))
        s_prv = sum(1 for b in sb if classify_brick(b) == "proved")
        s_rat = sum(1 for b in sb if classify_brick(b) == "ratchet")
        s_stb = sum(1 for b in sb if classify_brick(b) == "stub")
        s_pct = round(100.0 * s_prv / s_tot, 1)
        detail = (
            f"{s_rat} ratchets + {s_stb} SIMD stubs"
            if s_rat > 0 and s_stb > 0
            else (f"{s_rat} speed ratchets" if s_rat > 0 else f"{s_stb} open stubs")
        )
        band_svgs.append(
            f'  <text x="36" y="{y_cursor}" fill="#f1d7a9" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="12" font-weight="700">{esc(s_label)}</text>'
        )
        band_svgs.append(
            f'  <text x="924" y="{y_cursor}" text-anchor="end" fill="#b3a892" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="12">'
            f'S{s_num}: <tspan fill="#4ec982" font-weight="700">{s_prv}/{len(sb)}</tspan> ({s_pct}%) · {esc(detail)}</text>'
        )
        cy = y_cursor + 8
        for idx, b in enumerate(sb):
            cx = 36 + idx * (cell_w + gap)
            bk = classify_brick(b)
            bid = str(b.get("id") or "")
            if bk == "proved":
                if bid in swarm_ids:
                    fill, stroke = "#34d399", "#a7f3d0"
                else:
                    fill, stroke = "#4ec982", "#6ee7a0"
            elif bk == "refuted":
                fill, stroke = "#e879f9", "#f5d0fe"
            elif bk == "ratchet":
                fill, stroke = "#4b6bcb", "#7d9cf5"
            else:
                fill, stroke = "#2a2214", "#b5832e"
            band_svgs.append(
                f'  <rect x="{cx}" y="{cy}" width="{cell_w}" height="{cell_h}" rx="2" fill="{fill}" stroke="{stroke}" stroke-width="1"/>'
            )
        y_cursor += 46

    all_proved_preview = day0_ids + sorted(swarm_ids)
    if len(all_proved_preview) <= 5:
        proved_line = " · ".join(all_proved_preview) + " (0 axioms · ExecutesOnModel)"
    else:
        proved_line = " · ".join(all_proved_preview[:5]) + f" +{len(all_proved_preview) - 5} swarm-proved (0 axioms · ExecutesOnModel)"

    if acc_cnt > 0 or standing_u < 34514:
        footer_right = f"Live Studionet 61999: {acc_cnt} ratified · 9-WL score {standing_u:,} cyc · {l3_open_total} L3 ratchets"
    else:
        footer_right = f"Source of truth: bricks/manifest.json ({l3_open_total} live L3 ratchets · 9-WL {standing_u:,} cyc)"

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="960" height="364" viewBox="0 0 960 364" role="img" aria-label="VerifiedWasm 180-Socket Ship-of-Theseus Progress Wafer: {proved} of {total} proved ({pct_proved}%), {stubs} open unverified stubs, {ratchets} Stage-4 speed ratchets">
  <rect width="960" height="364" rx="10" fill="#12110e"/>
  <rect x="1" y="1" width="958" height="362" rx="9" fill="none" stroke="#343027" stroke-width="2"/>
  <text x="36" y="34" fill="#b3a892" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11" font-weight="700" letter-spacing="1.6">VERIFIEDWASM.ORG · SHIP-OF-THESEUS 180-SOCKET PROGRESS WAFER</text>
  <text x="924" y="34" text-anchor="end" fill="#e8aa42" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11" font-weight="700">RESEARCH PREVIEW · RATTLE + DUAL-KERNEL ANTT</text>
  <text x="36" y="70" fill="#4ec982" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="26" font-weight="700">{proved} / {total} PROVED · {pct_proved}%</text>
  <rect x="378" y="48" width="252" height="26" rx="4" fill="#231c11" stroke="#b5832e" stroke-width="1"/>
  <text x="504" y="65" text-anchor="middle" fill="#f2c46d" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="12" font-weight="700">{stubs} OPEN UNVERIFIED STUBS</text>
  <rect x="642" y="48" width="282" height="26" rx="4" fill="#172038" stroke="#7d9cf5" stroke-width="1"/>
  <text x="783" y="65" text-anchor="middle" fill="#9fb6ff" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="12" font-weight="700">{ratchets} STAGE-4 SPEED RATCHETS</text>
  <rect x="36" y="90" width="{bar_w}" height="14" rx="3" fill="#231d14" stroke="#3c3528" stroke-width="1"/>
  <rect x="36" y="90" width="{p_px}" height="14" rx="3" fill="#4ec982"/>
  <rect x="{36 + p_px}" y="90" width="{r_px}" height="14" fill="#5c7ee6"/>
  <text x="36" y="121" fill="#b3a892" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11">Proved sockets: {esc(proved_line)}</text>
{chr(10).join(band_svgs)}
  <line x1="36" y1="334" x2="924" y2="334" stroke="#2c2820" stroke-width="1"/>
  <rect x="36" y="343" width="10" height="10" rx="2" fill="#4ec982" stroke="#6ee7a0"/>
  <text x="52" y="352" fill="#d8ceb8" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11">Proved ({proved})</text>
  <rect x="148" y="343" width="10" height="10" rx="2" fill="#2a2214" stroke="#b5832e"/>
  <text x="164" y="352" fill="#d8ceb8" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11">Open UNVERIFIED_STUB ({stubs})</text>
  <rect x="372" y="343" width="10" height="10" rx="2" fill="#4b6bcb" stroke="#7d9cf5"/>
  <text x="388" y="352" fill="#d8ceb8" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11">Stage-4 Speed Ratchet ({ratchets})</text>
  <text x="924" y="352" text-anchor="end" fill="#8f8571" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11">{esc(footer_right)}</text>
</svg>
"""


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate live VerifiedWasm README wafer SVG and live-state.json.")
    ap.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    ap.add_argument("--evidence-ref", default=None, help="Git ref for evidence branch (e.g. origin/evidence)")
    ap.add_argument("--research-ref", default=None, help="Git ref for research branch (e.g. origin/research)")
    ap.add_argument("--in-flight-json", type=Path, default=None, help="Optional JSON mapping brick_id -> [pr_numbers]")
    ap.add_argument("--svg-out", type=Path, required=True)
    ap.add_argument("--json-out", type=Path, required=True)
    args = ap.parse_args()

    in_flight: dict[str, list[int]] = {}
    if args.in_flight_json and args.in_flight_json.is_file():
        raw_if = json.loads(args.in_flight_json.read_text(encoding="utf-8"))
        if isinstance(raw_if, dict):
            for k, v in raw_if.items():
                if isinstance(k, str) and isinstance(v, list):
                    in_flight[k] = [int(x) for x in v if isinstance(x, int)]

    state, bricks = compute_live_state(
        args.repo_root.resolve(),
        evidence_ref=args.evidence_ref,
        research_ref=args.research_ref,
        in_flight_by_brick=in_flight,
    )
    svg_txt = render_wafer_svg(state, bricks)

    args.svg_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.svg_out.write_text(svg_txt, encoding="utf-8")
    args.json_out.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    print(
        f"Generated live wafer ({state['proved_count']}/{state['total_bricks']} proved, "
        f"9-WL={state['ratchet_standings']['wasm-core20-x86-64-universal-9w-v2']}) -> {args.svg_out} & {args.json_out}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
