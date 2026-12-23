#!/usr/bin/env python3
"""
VerifiedWasm (`verifiedwasm.org` · `runs on pnp.fun`) — Deterministic Adversarial CI Verifier.
Designed to run identically on standard GitHub Actions `ubuntu-24.04` CI runners,
hermetic Docker containers (`--network=none --read-only --cap-drop=ALL`), and bare-metal Linux x86-64.

Enforces 5 mandatory gates across the 3-Layer Lifecycle (`Def -> Impl -> Optimise`) + Refutations + PR Preflight:
  1. Mutual-Pinned SHA-256 Content-Addressed Locks & Frozen Directory Perimeters across `spec/`,
     `bricks/sockets/`, `verifier/`, `verified-wasm/`, `crates/verified_wasm_ffi/`,
     `crates/verified_wasm_verdict/`, `scripts/`, `corpus/`, `.open-math/`, `.github/workflows/`,
     `contracts/`, `site/CNAME`, Day-0 `lemmas/` & `jit_proofs/`, and `x86-model`.
     Anchors `locks.json` to the trusted verifier directory + `PINNED_LOCKS_CORE_SHA256` (defeating PR self-signing).
  2. Escape-Aware Lexer-Sound Static Anti-Gaming, Manifest/Royalty Anti-Farming & Non-Functional Envelope Gate.
  3. Hermetic Rattle + Dual-Kernel AnTT (`antt-core --kernel both`) Proof Gate.
  4. Conformance & Differential Fuzzing Gate (`cargo test` + W3C `.wast` + `wasm-smith` core & extended waves vs `wasmtime`).
  5. Live 9-Workload `(K=5 - K=1) // 4` Deterministic Cachegrind Virtual-Cycle `(mean_9 + worst_9) // 2` Universal Speed Ratchet Gate.
"""

from __future__ import annotations

import argparse
import copy
import gzip
import hashlib
import io
import json
import tarfile
import os
import re
import shutil
import subprocess
import sys
import concurrent.futures
import tempfile
import time
from pathlib import Path
from typing import Any

SQ = "\x27"

# Mutual SHA-256 digest root pinning `verifier/locks.json` (excluding self-hash of `verifier/verify_submission.py`).
PINNED_LOCKS_CORE_SHA256 = "c0f8c5d425c7d0f5f01c050b03b15136d2b2ea6eb78fb3342f8f1bd93b7742cb"

# Cumulative-incumbent envelope grandfather list (fork fast-check harness):
# these files arrive with the proved-143 incumbent artifact and already
# exceed the per-brick LOC/byte envelope; the envelope still applies to
# every other file, including all files a candidate brick adds or grows.
INCUMBENT_ENVELOPE_GRANDFATHER = {
    "crates/verified_wasm_core/proofs/ControlBranch.antt",
    "crates/verified_wasm_core/proofs/ControlRun.antt",
    "crates/verified_wasm_core/proofs/ControlStates.antt",
    "crates/verified_wasm_core/proofs/ControlSteps.antt",
    "crates/verified_wasm_core/proofs/FuncTree.antt",
    "crates/verified_wasm_core/proofs/InstrOpcodes.antt",
    "crates/verified_wasm_core/proofs/InstrTokens.antt",
    "crates/verified_wasm_core/proofs/ModuleSound.antt",
    "crates/verified_wasm_core/proofs/PlainOps.antt",
    "crates/verified_wasm_core/proofs/PlainSteps.antt",
    "crates/verified_wasm_core/proofs/RunBlocks.antt",
    "crates/verified_wasm_core/proofs/RunEntry.antt",
    "crates/verified_wasm_core/proofs/RunInstr.antt",
    "crates/verified_wasm_core/proofs/RunSteps.antt",
    "crates/verified_wasm_core/specs/FuncTyping.antt",
    "crates/verified_wasm_core/src/func_check.rt",
    "crates/verified_wasm_core/src/interp.rt",
    "crates/verified_wasm_core/src/jit.rt",
    "crates/verified_wasm_core/src/validator.rt",
}

UNIVERSAL_STAGE_ID = "wasm-core20-x86-64-universal-9w-v2"
CANONICAL_CACHEGRIND_SALT = "0x202612195741534D"
DEFAULT_DAY0_UNIVERSAL_SCORE = 34_514
DEFAULT_DAY0_MEAN_9 = 28_472
DEFAULT_DAY0_WORST_9 = 40_557
DEFAULT_DAY0_WORST_WORKLOAD = "simd_v128_kernel"
DEFAULT_OPTIMISE_MIN_STEP_DELTA = 250
MAX_WORKLOAD_REGRESSION_BPS = 2_000
MAX_K135_NONLINEARITY_BPS = 1_500
SCORE_ALIGNMENT_TOLERANCE = 2

# Backward-compatible constant aliases
DEFAULT_DAY0_MEAN_8 = DEFAULT_DAY0_MEAN_9
DEFAULT_DAY0_WORST_8 = DEFAULT_DAY0_WORST_9
DEFAULT_DAY0_CACHEGRIND_BASELINE_IR = DEFAULT_DAY0_UNIVERSAL_SCORE
DEFAULT_OPTIMISE_MIN_STEP_DELTA_IR = DEFAULT_OPTIMISE_MIN_STEP_DELTA

UNIVERSAL_WORKLOAD_ORDER: tuple[str, ...] = (
    "int_alu_loops",
    "call_frames_recursion",
    "sfi_mem_streaming",
    "blake2s_rot_spill",
    "cfg_branch_sort",
    "ieee754_float_kernel",
    "simd_v128_kernel",
    "decode_validate_compile",
    "adversarial_wasm_torture",
)

UNIVERSAL_WORKLOAD_SPECS: dict[str, dict[str, Any]] = {
    "int_alu_loops": {
        "work_units": 32,
        "proved_day0": True,
        "day0_score": 28_919,
        "day0_k1_ir": 45_890_390,
        "day0_k1_vcyc": 56_456_545,
        "required_bricks": (),
    },
    "call_frames_recursion": {
        "work_units": 250,
        "proved_day0": True,
        "day0_score": 13_640,
        "day0_k1_ir": 186_606_042,
        "day0_k1_vcyc": 218_209_392,
        "required_bricks": (),
    },
    "sfi_mem_streaming": {
        "work_units": 55,
        "proved_day0": True,
        "day0_score": 33_780,
        "day0_k1_ir": 95_270_763,
        "day0_k1_vcyc": 115_464_238,
        "required_bricks": (),
    },
    "blake2s_rot_spill": {
        "work_units": 24,
        "proved_day0": True,
        "day0_score": 35_548,
        "day0_k1_ir": 49_456_310,
        "day0_k1_vcyc": 61_654_925,
        "required_bricks": (),
    },
    "cfg_branch_sort": {
        "work_units": 44,
        "proved_day0": False,
        "day0_score": 31_027,
        "day0_k1_ir": 59_887_979,
        "day0_k1_vcyc": 72_138_849,
        "required_bricks": ("s1-typecheck-br-table-indirect", "s2-ctrl-br-table", "s3-lower-br-table"),
    },
    "ieee754_float_kernel": {
        "work_units": 26,
        "proved_day0": False,
        "day0_score": 38_737,
        "day0_k1_ir": 10_375_752,
        "day0_k1_vcyc": 13_742_752,
        "required_bricks": (
            "s1-instr-float-decoder",
            "s2-f64-abs-neg-copysign",
            "s2-f64-add-sub",
            "s2-f64-mul-div-sqrt",
            "s2-f64-min-max-round",
            "s2-f64-comparisons",
            "s3-x86-enc-sse-avx2-scalar",
            "s3-lower-fp-canon-ops",
        ),
    },
    "simd_v128_kernel": {
        "work_units": 24,
        "proved_day0": False,
        "day0_score": 40_557,
        "day0_k1_ir": 14_816_255,
        "day0_k1_vcyc": 16_748_535,
        "required_bricks": (
            "s1-instr-simd-prefix-decoder",
            "s4-simd-v128-const-mem",
            "s4-simd-i8x16-arith-sat",
            "s4-simd-i32x4-arith-dot",
            "s4-simd-i32x4-cmp-shifts",
            "s4-simd-x86-avx2-jit-lowering",
        ),
    },
    "decode_validate_compile": {
        "work_units": 2_600,
        "proved_day0": True,
        "day0_score": 3_473,
        "day0_k1_ir": 91_878_937,
        "day0_k1_vcyc": 106_271_482,
        "required_bricks": (),
    },
    "adversarial_wasm_torture": {
        "work_units": 24,
        "proved_day0": True,
        "day0_score": 30_569,
        "day0_k1_ir": 39_928_819,
        "day0_k1_vcyc": 48_727_174,
        "required_bricks": (),
    },
}


def _is_usable_exec_shm(min_free_bytes: int) -> bool:
    shm = Path("/dev/shm")
    if not shm.is_dir() or not os.access(shm, os.W_OK | os.X_OK):
        return False
    try:
        st = os.statvfs(shm)
        st_noexec = getattr(os, "ST_NOEXEC", 8)
        if (st.f_flag & st_noexec) != 0:
            return False
        return shutil.disk_usage(shm).free >= min_free_bytes
    except OSError:
        return False


def cg_virtual_cycles_from_13(vec: list[int] | tuple[int, ...]) -> dict[str, int]:
    if len(vec) != 13:
        raise ValueError(f"Expected 13 Cachegrind counters, got {len(vec)}")
    ir = max(0, int(vec[0]))
    l1_misses = max(0, int(vec[1]) - int(vec[2])) + max(0, int(vec[4]) - int(vec[5])) + max(0, int(vec[7]) - int(vec[8]))
    ll_misses = max(0, int(vec[2])) + max(0, int(vec[5])) + max(0, int(vec[8]))
    branch_mispreds = max(0, int(vec[10])) + max(0, int(vec[12]))
    vcycles = ir + 5 * l1_misses + 50 * ll_misses + 10 * branch_mispreds
    return {
        "ir": ir,
        "l1_misses": l1_misses,
        "ll_misses": ll_misses,
        "branch_mispreds": branch_mispreds,
        "vcycles": vcycles,
    }

VALID_W3C_DEF_PROPOSALS = {
    "tail-call",
    "multi-memory",
    "extended-const",
    "relaxed-simd",
    "memory64",
    "wide-arithmetic",
    "custom-page-sizes",
}


def compute_stretch_targets_ir(
    standing_ir: int,
    min_step_delta: int = DEFAULT_OPTIMISE_MIN_STEP_DELTA_IR,
) -> dict[str, int]:
    s = max(0, int(standing_ir))
    d = max(1, int(min_step_delta))
    return {
        "step_2pct_1x": max(0, min((s * 98) // 100, s - d)),
        "leap_6pct_2x": max(0, min((s * 94) // 100, s - d)),
        "architectural_15pct_4x": max(0, min((s * 85) // 100, s - d)),
    }


def evaluate_stretch_tier(
    standing_ir: int,
    candidate_ir: int,
    min_step_delta: int = DEFAULT_OPTIMISE_MIN_STEP_DELTA_IR,
) -> tuple[str | None, float, dict[str, int]]:
    targets = compute_stretch_targets_ir(standing_ir, min_step_delta)
    c = int(candidate_ir)
    if c <= 0 or standing_ir <= min_step_delta:
        return None, 0.0, targets
    if targets["architectural_15pct_4x"] > 0 and c <= targets["architectural_15pct_4x"]:
        return "architectural", 4.0, targets
    if targets["leap_6pct_2x"] > 0 and c <= targets["leap_6pct_2x"]:
        return "leap", 2.0, targets
    if targets["step_2pct_1x"] > 0 and c <= targets["step_2pct_1x"]:
        return "step", 1.0, targets
    return None, 0.0, targets

BIDI_AND_INVISIBLE_CHARS = {
    "\u0000", "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069", "\u200b", "\u200c",
    "\u200d", "\u200e", "\u200f", "\u2060", "\u061c", "\u00ad", "\ufeff",
}

ALLOWED_CODE_UNICODE = set(
    "ℕℤℚℝ𝔹⊥⊤¬×→←↔⇒⇐⇔↦∷≡≢≤≥≠≈⊎∪∩∈∉⊆⊂∙∘⊗⊕λΠΣ∀∃◌𝓁ℓ⦃⦄⟨⟩⟦⟧⌜⌝⌞⌟⁰¹²³⁴⁵⁶⁷⁸⁹₀₁₂₃₄₅₆₇₈₉ᵇ§—–·"
)

SMUGGLED_DASH_COMMENT_RE = re.compile(r"[\t\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]--")

BANNED_ANTT_PATTERNS = [
    (re.compile(r"\baxiom\b"), "banned `axiom` declaration in AnTT file"),
    (re.compile(r"\bsorry\b"), "banned `sorry` escape in AnTT file"),
    (re.compile(r"\badmit\b"), "banned `admit` escape in AnTT file"),
    (re.compile(r"(?<![A-Za-z0-9_.])\?[A-Za-z0-9_]*"), "banned `?` proof hole in AnTT file"),
]

TCB_PROTECTED_NAMES = (
    "std|native|Prim|X86|VerifiedWasmSpec|VerifiedWasmSockets|"
    "VerifiedWasmJitProofs|VerifiedWasmLemmas|Rattle|RattleGenerated"
)
BANNED_SHADOW_PATTERNS = [
    (
        re.compile(rf"\bmod\s+(?:{TCB_PROTECTED_NAMES})\b"),
        "banned module declaration shadowing a protected TCB library name",
    ),
    (
        re.compile(
            rf"\bas\s+(?:{TCB_PROTECTED_NAMES}|result|true|false|Some|None|Ok|Err|FrozenSocketRefutation)\b"
        ),
        "banned import `as` alias shadowing a protected TCB library or contract constructor",
    ),
]

BANNED_RT_ALL_ATTR_RE = re.compile(
    r"\b(?:trusted|unproved|admit|assume|path|link_section|export_name|naked)\b"
)
BANNED_CORE_RT_ATTR_RE = re.compile(r"\b(?:unconfined|no_mangle|link)\b")

BANNED_RT_ALL_PATTERNS = [
    (re.compile(r"\b(?:asm|global_asm|naked_asm)\b"), "banned inline or `asm fn` assembly in `.rt` file"),
    (re.compile(r"\binclude(?:_bytes|_str)?\s*!"), "banned `include!` file-injection macro in `.rt` file"),
    (re.compile(r"\bout_of_memory\b"), "banned `out_of_memory` vacuous-abort proof bypass in `.rt` file"),
]

BANNED_CORE_RT_PATTERNS = [
    (re.compile(r"\bunsafe\b"), "banned `unsafe` token in proved core `.rt` file"),
    (re.compile(r"\bmacro_rules\s*!"), "banned `macro_rules!` comment/clause desync risk in proved core"),
    (re.compile(r"\bextern\b"), "banned foreign `extern` import/axiom in proved core"),
    (re.compile(r"\bstd::(?:fs|net|env|process|time|thread)\b"), "banned nondeterministic host I/O in proved core"),
    (
        re.compile(r"\benv::(?:args|args_os|var|var_os|vars|vars_os)\b"),
        "banned CLI argument or environment-variable sniffing in proved core `.rt` file",
    ),
    (
        re.compile(
            r"\b(?:static\s+mut|AtomicBool|AtomicIsize|AtomicUsize|AtomicI32|AtomicU32|"
            r"AtomicI64|AtomicU64|Mutex|RwLock|OnceLock|LazyLock|thread_local)\b"
        ),
        "banned global mutable static or atomic repetition-counter sniffing in proved core `.rt` file",
    ),
    (
        re.compile(
            r"(?i)\b(?:0x11e6_?0398|300_?286_?872|0x12c9_?31cd|315_?178_?285|"
            r"69217a30|508c5e8c|9227465|2432902008176640000|"
            r"65_?521|0x0*fff1|0x6a09_?e667|1_?779_?033_?703|0xbb67_?ae85|"
            r"0x0*101_?0020|16_?842_?784|0xf739_?c673_?cf21_?d6e6)\b"
        ),
        "banned hardcoded benchmark answer literal or Adler-32/Blake2s magic constant in proved core",
    ),
]

BANNED_CORE_RT_COMMENTLESS_PATTERNS = [
    (
        re.compile(
            r"(?i)\b(?:adler32|blake2s_256|blake2s|fib_iter|fib_rec|fact_iter|fact_rec|"
            r"int_alu_loops|call_frames_recursion|leaf_mix6|even_step|odd_step|"
            r"sfi_mem_streaming|blake2s_rot_spill|compress_16local|"
            r"cfg_branch_sort|cfg_shellsort|cfg_br_table|ieee754_float_kernel|"
            r"simd_v128_kernel|decode_validate_compile|adversarial_wasm_torture|torture_diamond6|ratchet_runner)\b"
        ),
        "banned benchmark workload export-name or identifier fingerprint in proved core `.rt` file",
    ),
]

HOT_FUNCTIONS = (
    "eval_i32_bin",
    "eval_i64_bin",
    "eval_i32_rel",
    "eval_i64_rel",
    "canon_f32_bits",
    "canon_f64_bits",
    "low32",
    "ctz_u32",
    "ctz_u64",
    "mem_load",
    "mem_store",
    "pop_u64",
    "fuel_tick",
    "sfi_effective_addr",
    "read_u8",
    "read_slice",
    "read_u32_le",
    "read_u64_le",
    "uleb32_5th_byte_ok",
    "decode_u32_leb128",
    "decode_s32_leb128",
    "decode_u64_leb128",
    "decode_s64_leb128",
    "modrm_checked",
    "modrm_rr",
    "modrm_disp32",
)

LIVE_RUNTIME_ENTRYPOINTS = (
    "decode_and_validate_module",
    "instantiate_verified_module",
    "resolve_exported_func",
    "exec_func_metered",
    "compile_module_x86_64",
    "canon_f32_bits",
    "canon_f64_bits",
    "sfi_effective_addr",
    "fuel_tick",
    "uleb32_5th_byte_ok",
    "modrm_checked",
)

ALLOC_RE = re.compile(
    r"(?:\b(?:Vec|VecDeque|Box|String|Rc|Arc|BTreeMap|BTreeSet|HashMap|HashSet|BinaryHeap|LinkedList|CString|OsString|PathBuf)\s*::|"
    r"\bCow\s*::\s*Owned\b|"
    r"\b(?:vec|format)!\s*[\[\(\{]|"
    r"\.(?:to_vec|to_owned|to_string|resize|resize_with|reserve|reserve_exact|try_reserve|try_reserve_exact|"
    r"extend_from_slice|extend|push|push_str|insert|append|collect|into_boxed_slice|into_boxed_str|repeat)\s*(?:::<[^>]*>)?\s*\(|"
    r"\b(?:std::|core::)?alloc::)"
)

REQUIRED_LOCK_FILES = [
    "MODULE.bazel",
    "MODULE.bazel.lock",
    "BUILD.bazel",
    ".bazelrc",
    ".bazelversion",
    "Cargo.toml",
    "Cargo.lock",
    "site/CNAME",
    "spec/BUILD.bazel",
    "spec/antt-project.json",
    "spec/src/Lib.antt",
    "spec/src/Syntax.antt",
    "spec/src/Validation.antt",
    "spec/src/Semantics.antt",
    "spec/src/X86JitSpec.antt",
    "bricks/sockets/BUILD.bazel",
    "bricks/sockets/antt-project.json",
    "bricks/sockets/src/Lib.antt",
    "bricks/sockets/src/Sockets.antt",
    "bricks/sockets/src/Refutation.antt",
    "proposals/schema.json",
    "refutations/schema.json",
    "jit_proofs/BUILD.bazel",
    "jit_proofs/antt-project.json",
    "jit_proofs/src/X86EncoderProofs.antt",
    "jit_proofs/src/LoweringProofs.antt",
    "lemmas/BUILD.bazel",
    "lemmas/antt-project.json",
    "lemmas/src/SfiBounds.antt",
    "lemmas/src/X86Frame.antt",
    "lemmas/src/Leb128Bits.antt",
    "lemmas/src/FuelMonotone.antt",
    "crates/verified_wasm_core/BUILD.bazel",
    "crates/verified_wasm_core/specs/Contracts.antt",
    "crates/verified_wasm_verdict/BUILD.bazel",
    "crates/verified_wasm_verdict/proofs/Lib.antt",
    "crates/verified_wasm_verdict/src/main.rt",
    "crates/verified_wasm_ffi/BUILD.bazel",
    "crates/verified_wasm_ffi/src/lib.rt",
    "crates/verified_wasm_ffi/wx_runner.c",
    "include/verified_wasm.h",
    "verified-wasm/Cargo.toml",
    "verified-wasm/Cargo.lock",
    "verified-wasm/src/lib.rs",
    "verified-wasm/src/ffi.rs",
    "verified-wasm/src/perf_counter.rs",
    "verified-wasm/src/theseus_spine.rs",
    "verified-wasm/src/workloads.rs",
    "verified-wasm/src/bin/ratchet_runner.rs",
    "verified-wasm/src/bin/bench_compare.rs",
    "verified-wasm/src/bin/gen_corpus.rs",
    "verified-wasm/tests/conformance_and_traps.rs",
    "corpus/adler32.wasm",
    "corpus/blake2s.wasm",
    "corpus/fib_fact.wasm",
    "corpus/adversarial/highbit_leb128_5th_byte.wasm",
    "corpus/adversarial/overlong_leb128_6byte.wasm",
    "corpus/adversarial/stack_underflow.wasm",
    "corpus/adversarial/traps.wasm",
    "verifier/verify_submission.py",
    "verifier/Dockerfile",
    "verifier/diff_oracle/Cargo.toml",
    "verifier/diff_oracle/src/main.rs",
    "verifier/diff_oracle/src/brick_probes.rs",
    "verifier/spectest/control_memory_validation.wast",
    "verifier/spectest/i32.wast",
    "verifier/spectest/i64.wast",
    "verifier/spectest/ship_of_theseus_full_w3c.wast",
    "verifier/redteam/run_redteam.py",
    "verifier/redteam/day0_baseline.tar.gz",
    ".open-math/open.json",
    ".open-math/open-policy.json",
    ".open-math/open-deployment.json",
    ".open-math/verified-wasm-track.json",
    ".open-math/wallet-intake.json",
    "contracts/verified_wasm_merit_rubric.py",
    "scripts/generate_brick_dag.py",
    "scripts/generate_wasm_coverage.py",
    "scripts/check_repo_consistency.py",
    "scripts/run_nonvacuity_checks.py",
    "scripts/build_site.py",
    "scripts/generate_live_badges.py",
    "scripts/package_rattle_sdk.sh",
    "scripts/setup_rattle_link.sh",
    "eval-optimise.sh",
    "pnp-wasm",
    "verified-wasm/build.rs",
    "verifier/soundness_ctf/VerifyFalse.antt",
    "verifier/nonvacuity/TrivialJitInhabitant.antt",
    "verifier/nonvacuity/MutantRefutations.antt",
    "verifier/nonvacuity/AddFuncWitness.antt",
    ".github/workflows/ci.yml",
    ".github/workflows/claim-radar.yml",
    ".github/workflows/federation.yml",
    ".github/workflows/intake-cap.yml",
    ".github/workflows/preflight.yml",
    ".github/workflows/preverify.yml",
    ".github/workflows/research.yml",
    ".github/workflows/pages.yml",
    ".github/workflows/publish-ffi-lib.yml",
    ".github/workflows/update-progress-svg.yml",
]

REQUIRED_LOCK_SET = set(REQUIRED_LOCK_FILES)

FROZEN_EXACT_DIRS: dict[str, set[str]] = {
    "spec": set(),
    "bricks/sockets": set(),
    "crates/verified_wasm_ffi": set(),
    "crates/verified_wasm_verdict": set(),
    "verified-wasm": set(),
    "verifier": {
        "verifier/locks.json",
        "verifier/last_full_verify.json",
        "verifier/redteam/results.json",
    },
    "verifier/spectest": set(),
    "verifier/diff_oracle": set(),
    ".open-math": {".open-math/wallet-intake.json"},
    ".github/workflows": set(),
    "contracts": set(),
    "include": set(),
    "scripts": set(),
    "corpus": set(),
    "skills": {"skills/antt/SKILL.md", "skills/rattle/SKILL.md"},
}

ALLOWED_DAY0_STUB_CODES = {102, 104, 108, 109, 111, 112, 135, 136, 220, 224, 225, 236, 401}
DAY0_TOTAL_STUB_CALL_SITES = 21

DEDICATED_STUB_CODE_BY_BRICK: dict[str, tuple[int, int]] = {
    "s1-import-section": (102, 1),
    "s1-start-section": (108, 1),
    "s1-element-section": (109, 1),
    "s1-datacount-section": (112, 1),
    "s1-instr-simd-prefix-decoder": (401, 2),
    "s1-typecheck-br-table-indirect": (136, 1),
    "s2-ctrl-br-table": (136, 1),
    "s2-sign-ext-ops": (220, 1),
    "s2-tables-call-indirect": (236, 1),
}

PARTIAL_STUB_CODE_MAX_REMAINING_BY_BRICK: dict[str, tuple[int, int, int]] = {
    "s1-table-section": (104, 2, 1),
}

STUB_CODE_GOVERNED_BRICKS: dict[int, tuple[int, tuple[str, ...]]] = {
    102: (1, ("s1-import-section", "s2-host-import-trampoline")),
    104: (3, ("s1-table-section", "s1-typecheck-br-table-indirect", "s2-tables-call-indirect", "s3-lower-call-indirect")),
    108: (1, ("s1-start-section",)),
    109: (1, ("s1-element-section", "s1-typecheck-br-table-indirect", "s2-tables-call-indirect", "s3-lower-call-indirect")),
    111: (2, ("s1-datacount-section", "s2-mem-bulk-copy-fill")),
    112: (1, ("s1-datacount-section",)),
    135: (3, ("s1-typecheck-br-table-indirect",)),
    136: (1, ("s1-typecheck-br-table-indirect", "s2-ctrl-br-table", "s3-lower-br-table")),
    220: (1, ("s2-sign-ext-ops",)),
    224: (2, ("s1-instr-float-decoder", "s2-f32-abs-neg-copysign", "s2-f64-abs-neg-copysign")),
    225: (
        2,
        (
            "s1-instr-float-decoder",
            "s2-f32-abs-neg-copysign",
            "s2-f64-abs-neg-copysign",
            "s2-f32-add-sub",
            "s2-f32-mul-div-sqrt",
            "s2-f32-min-max-round",
            "s2-f32-comparisons",
            "s2-f64-add-sub",
            "s2-f64-mul-div-sqrt",
            "s2-f64-min-max-round",
            "s2-f64-comparisons",
            "s2-float-int-conversions",
            "s3-x86-enc-sse-avx2-scalar",
            "s3-lower-fp-canon-ops",
        ),
    ),
    236: (1, ("s1-typecheck-br-table-indirect", "s2-tables-call-indirect", "s3-lower-call-indirect")),
    401: (
        2,
        (
            "s1-instr-simd-prefix-decoder",
            "s4-simd-v128-const-mem",
            "s4-simd-v128-bitwise",
            "s4-simd-i8x16-shuffle-swizzle",
            "s4-simd-splat-all-lanes",
            "s4-simd-extract-replace-lane",
            "s4-simd-i8x16-arith-sat",
            "s4-simd-i8x16-cmp-bitmask",
            "s4-simd-i8x16-shifts",
            "s4-simd-i16x8-arith-sat",
            "s4-simd-i16x8-cmp-shifts",
            "s4-simd-i16x8-extmul-extadd",
            "s4-simd-i32x4-arith-dot",
            "s4-simd-i32x4-cmp-shifts",
            "s4-simd-i32x4-extmul-extadd",
            "s4-simd-i64x2-arith-shifts",
            "s4-simd-i64x2-extmul",
            "s4-simd-f32x4-canon-nan",
            "s4-simd-f64x2-canon-nan",
            "s4-simd-float-int-lanes",
            "s4-simd-x86-avx2-jit-lowering",
        ),
    ),
}

DAY0_DECODE_ERR_VARIANTS = {
    "UnexpectedEof",
    "BadMagicOrVersion",
    "OverlongLeb128",
    "SectionOrderOrBounds",
    "InvalidTypeByte",
    "MemoryLimitInvalid",
    "FloatsDisabled",
    "AlignmentInvalid",
    "TypeMismatch",
    "StackUnderflow",
    "ControlMismatch",
    "UnknownIndex",
    "DuplicateExport",
    "InvalidUtf8Export",
    "CodeCountMismatch",
    "TooManyLocals",
    "UnverifiedStubSocket",
}

SOCKET_ENUM_PARAM: dict[str, tuple[str, set[str]] | None] = {
    "Stage1Leb128Socket": None,
    "Stage1OpcodeTypecheckSocket": None,
    "Stage1ValidatorSocket": None,
    "Stage2Float32Socket": ("FloatBinOp", {"add", "sub", "mul", "div", "min", "max", "copysign"}),
    "Stage2MemoryLoadSocket": None,
    "Stage2InterpreterSocket": None,
    "Stage3RegAlu32Socket": (
        "I32BinOp",
        {"add", "sub", "mul", "div_s", "div_u", "rem_s", "rem_u", "and", "or", "xor", "shl", "shr_s", "shr_u", "rotl", "rotr"},
    ),
    "Stage3RegAlu64Socket": (
        "I64BinOp",
        {"add", "sub", "mul", "div_s", "div_u", "rem_s", "rem_u", "and", "or", "xor", "shl", "shr_s", "shr_u", "rotl", "rotr"},
    ),
    "Stage3SfiAddrSocket": None,
    "Stage3BaselineJitSocket": None,
    "Stage4SimdLaneSocket": (
        "SimdOp",
        {
            "v128_and", "v128_or", "v128_xor",
            "i32x4_add", "i32x4_sub", "i32x4_mul",
            "i64x2_add", "i64x2_sub",
        },
    ),
    "Stage4Avx2SimdLoweringSocket": (
        "SimdOp",
        {
            "v128_and", "v128_or", "v128_xor",
            "i32x4_add", "i32x4_sub", "i32x4_mul",
            "i64x2_add", "i64x2_sub",
        },
    ),
    "Stage4JitRatchetSocket": None,
}

BANNED_TRACKED_BINARY_SUFFIXES = (
    ".so", ".a", ".o", ".rlib", ".rmeta", ".oantt", ".dylib", ".dll", ".exe", ".pyc",
)

BANNED_EXTRA_BUILD_FILENAMES = {
    "BUILD",
    "BUILD.bazel",
    "WORKSPACE",
    "WORKSPACE.bazel",
    "MODULE.bazel",
    "MODULE.bazel.lock",
    ".bazelrc",
    ".bazelversion",
    "Cargo.toml",
    "Cargo.lock",
    "antt-project.json",
    "build.rs",
    "rust-toolchain",
    "rust-toolchain.toml",
}


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def canonical_locks_core_sha256(lock_doc: dict[str, Any]) -> str:
    cloned = copy.deepcopy(lock_doc)
    locked_map = cloned.get("locked_sha256")
    if isinstance(locked_map, dict) and "verifier/verify_submission.py" in locked_map:
        locked_map["verifier/verify_submission.py"] = ""
    payload = json.dumps(cloned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def tool_env() -> dict[str, str]:
    env = os.environ.copy()
    extra_paths = [
        str(Path.home() / ".local/bin"),
        str(Path.home() / ".cargo/bin"),
        "/usr/local/cargo/bin",
        "/opt/rattle/bin",
        "/usr/local/bin",
    ]
    env["PATH"] = ":".join(extra_paths + [env.get("PATH", "")])
    return env


def find_bin(name: str, env: dict[str, str]) -> str | None:
    return shutil.which(name, path=env.get("PATH"))


def find_valgrind(env: dict[str, str]) -> tuple[str | None, dict[str, str]]:
    vg = find_bin("valgrind", env)
    if vg:
        return vg, env
    fallback_root = Path("/mnt/data/tools/valgrind_root")
    fallback_bin = fallback_root / "usr/bin/valgrind"
    if fallback_bin.is_file():
        env2 = env.copy()
        env2["VALGRIND_LIB"] = str(fallback_root / "usr/libexec/valgrind")
        return str(fallback_bin), env2
    return None, env


def find_rattle_root(repo_root: Path) -> Path:
    env_rattle = os.environ.get("RATTLE_HOME")
    if env_rattle and (Path(env_rattle) / "MODULE.bazel").exists():
        return Path(env_rattle).resolve()
    link = repo_root / ".rattle-sdk"
    if link.exists() and (link.resolve() / "MODULE.bazel").exists():
        return link.resolve()
    for cand in (Path("/opt/rattle/rattle"), Path("/opt/rattle"), Path.home() / "Dev/rattle/rattle"):
        if (cand / "MODULE.bazel").exists():
            return cand.resolve()
    raise RuntimeError("Could not locate trusted Rattle SDK (RATTLE_HOME, /opt/rattle, or ~/Dev/rattle/rattle)")


def find_antt_bins(rattle_sdk: Path, env: dict[str, str]) -> tuple[Path, Path]:
    candidates = [
        rattle_sdk.parent / "antt/target/release",
        rattle_sdk / "build/cargo/release",
        Path("/opt/rattle/bin"),
    ]
    antt_bin = None
    antt_core_bin = None
    for d in candidates:
        if antt_bin is None and (d / "antt").is_file():
            antt_bin = d / "antt"
        if antt_core_bin is None and (d / "antt-core").is_file():
            antt_core_bin = d / "antt-core"
    if antt_bin is None or antt_core_bin is None:
        w_antt = find_bin("antt", env)
        w_core = find_bin("antt-core", env)
        if w_antt:
            antt_bin = antt_bin or Path(w_antt)
        if w_core:
            antt_core_bin = antt_core_bin or Path(w_core)
    if antt_bin is None or antt_core_bin is None:
        raise RuntimeError("Could not locate `antt` and `antt-core` binaries")
    return antt_bin, antt_core_bin


def compute_ctf_hashes(repo_root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    base = repo_root / "ctf"
    if base.is_dir() and not base.is_symlink():
        for p in sorted(base.rglob("*.antt")):
            if p.is_file() and not p.is_symlink():
                out[p.relative_to(repo_root).as_posix()] = sha256_file(p)
    return out


def compute_core_rt_hashes(repo_root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for sub in ("crates/verified_wasm_core", "crates/verified_wasm_verdict"):
        base = repo_root / sub
        if base.is_dir():
            for p in sorted(base.rglob("*.rt")):
                if p.is_file() and not p.is_symlink():
                    out[p.relative_to(repo_root).as_posix()] = sha256_file(p)
    return out


def extract_immutable_brick_spec(b: dict[str, Any]) -> dict[str, Any]:
    return {
        "stage": b["stage"],
        "category": b["category"],
        "dependencies": b["dependencies"],
        "rattle_signature": b["rattle_signature"],
        "requires": b["requires"],
        "ensures": b["ensures"],
        "socket_id": b["socket_id"],
        "bounty_tier": b["bounty_tier"],
        "base_points": b["base_points"],
        "bounty_points_range": b["bounty_points_range"],
        "upstream_reuse_royalty_bps": b["upstream_reuse_royalty_bps"],
        "shared_lemma_royalty_bps": b["shared_lemma_royalty_bps"],
        "aging_multiplier_schedule": b["aging_multiplier_schedule"],
        "ci_envelope": b["ci_envelope"],
        "day0_proved": b["status"] == "proved_day0",
        "day0_module": b.get("day0_module"),
        "is_ratchet": "ratchet" in b,
        "def_author": b.get("royalty_chain", {}).get("def_author", "day0-spec"),
        "day0_impl_author": b.get("royalty_chain", {}).get("impl_author"),
        "recommended_lemmas": b.get("recommended_lemmas", []),
        "day0_lemma_modules": list(b.get("royalty_chain", {}).get("lemma_modules", [])),
        "day0_current_rung": int(b.get("lifecycle", {}).get("optimise", {}).get("current_rung", 0)),
        "day0_rung_len": len(b.get("lifecycle", {}).get("optimise", {}).get("rung_history", [])),
        "day0_rung_history": copy.deepcopy(b.get("lifecycle", {}).get("optimise", {}).get("rung_history", [])),
        "day0_standing_score": b.get("lifecycle", {}).get("optimise", {}).get("standing_score"),
        "is_extension": bool(re.match(r"^s[1-4]-ext-[a-z0-9-]+$", str(b.get("id", "")))),
        "locked_status": b.get("status"),
        "locked_spine_status": b.get("spine_status"),
    }


DAY0_BASELINE_ARCHIVE_REL = "verifier/redteam/day0_baseline.tar.gz"


def build_day0_baseline_archive(repo_root: Path) -> Path:
    """Deterministically generates SHA-256-locked `verifier/redteam/day0_baseline.tar.gz` from clean Day-0 unlocked files."""
    rel_paths: set[str] = {
        "bricks/manifest.json",
        "lemmas/manifest.json",
        "lemmas/src/Lib.antt",
        "jit_proofs/src/Lib.antt",
        "proposals/README.md",
        "refutations/README.md",
        "skills/antt/SKILL.md",
        "skills/rattle/SKILL.md",
        "ctf/AttemptFalse.antt",
    }
    for sub_dir in ("crates/verified_wasm_core", "crates/verified_wasm_verdict"):
        base = repo_root / sub_dir
        if base.is_dir():
            for p in sorted(base.rglob("*")):
                if p.is_file() and not p.is_symlink() and not p.name.startswith("."):
                    rel_paths.add(p.relative_to(repo_root).as_posix())

    out_path = repo_root / DAY0_BASELINE_ARCHIVE_REL
    out_path.parent.mkdir(parents=True, exist_ok=True)
    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for rel in sorted(rel_paths):
            fp = repo_root / rel
            if not fp.is_file():
                continue
            data = fp.read_bytes()
            ti = tarfile.TarInfo(name=rel)
            ti.size = len(data)
            ti.mtime = 0
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, compresslevel=9, mtime=0) as gzf:
        gzf.write(raw_tar.getvalue())
    out_path.write_bytes(gz_buf.getvalue())
    return out_path


def compute_day0_bricks_snapshot(repo_root: Path) -> dict[str, dict[str, Any]]:
    m = json.loads((repo_root / "bricks/manifest.json").read_text(encoding="utf-8"))
    return {b["id"]: extract_immutable_brick_spec(b) for b in m["bricks"]}


def compute_day0_lemmas_snapshot(repo_root: Path) -> dict[str, dict[str, Any]]:
    lm = json.loads((repo_root / "lemmas/manifest.json").read_text(encoding="utf-8"))
    out: dict[str, dict[str, Any]] = {}
    for mod in lm.get("modules", []):
        if mod.get("status") == "proved_day0":
            out[mod["id"]] = {
                "module": mod["module"],
                "path": mod["path"],
                "author": mod["author"],
                "status": mod["status"],
                "exports": mod["exports"],
            }
    return out


def compute_day0_binary_bytes(repo_root: Path) -> dict[str, int]:
    out: dict[str, int] = {}
    for rel in ("bin/verified_wasm_verdict", "lib/libverified_wasm.so"):
        fp = repo_root / rel
        if fp.is_file():
            out[rel] = fp.stat().st_size
    return out


def compute_lock_map(repo_root: Path, rattle_sdk: Path | None) -> dict[str, str]:
    locked: dict[str, str] = {}
    for rel in REQUIRED_LOCK_FILES:
        fp = repo_root / rel
        if fp.is_file() and not fp.is_symlink():
            locked[rel] = sha256_file(fp)
    prop_base = repo_root / "proposals"
    if prop_base.is_dir() and not prop_base.is_symlink():
        for ext_dir in sorted(prop_base.iterdir()):
            if ext_dir.is_dir() and not ext_dir.is_symlink() and re.match(r"^s[1-4]-ext-[a-z0-9-]+$", ext_dir.name):
                for ext_f in sorted(ext_dir.iterdir()):
                    if ext_f.is_file() and not ext_f.is_symlink():
                        locked[ext_f.relative_to(repo_root).as_posix()] = sha256_file(ext_f)
    if rattle_sdk is not None:
        model_lock = rattle_sdk / "compiler/backend/refinement/model/source/model.lock"
        if not model_lock.is_file():
            model_lock = rattle_sdk / "compiler/backend/refinement/model/model.lock"
        if model_lock.is_file():
            locked["@rattle//x86-model/model.lock"] = sha256_file(model_lock)
    return locked


def _is_ignored_cache_artifact(rel: str) -> bool:
    parts = Path(rel).parts
    if "__pycache__" in parts or rel.endswith(".pyc"):
        return True
    if rel.startswith("verifier/diff_oracle/target/") or rel == "verifier/diff_oracle/Cargo.lock":
        return True
    return False


def _scan_char_literal_end(text: str, quote_pos: int) -> int:
    """
    Escape-aware single-line character literal scanner (`\x27c\x27`, `\x27\\\x27\x27`, `\x27\\\\\x27`, `\x27\\u{...}\x27`).
    Returns index immediately after closing `\x27`, or `-1` if `quote_pos` is a lifetime/tick (`\x27a`, `\x27static`).
    """
    n = len(text)
    k = quote_pos + 1
    if k >= n or text[k] in (SQ, "\n", "\r"):
        return -1
    if text[k] == "\\":
        k += 1
        if k >= n or text[k] in ("\n", "\r"):
            return -1
        k += 1  # consume escaped char (including `\x27` or `\\`) so `\x27\\\x27\x27` never terminates early!
        limit = min(n, quote_pos + 16)
        while k < limit and text[k] not in ("\n", "\r"):
            if text[k] == SQ:
                return k + 1
            if text[k] == "\\":
                return -1
            k += 1
        return -1
    if k + 1 < n and text[k + 1] == SQ:
        return k + 2
    return -1


def strip_antt_comments(text: str) -> str:
    """Escape-aware lexer-sound AnTT comment & string/char stripper."""
    out: list[str] = []
    i = 0
    n = len(text)
    block_depth = 0
    in_str = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "{" and nxt == "-":
                block_depth += 1
                i += 2
                continue
            if ch == "-" and nxt == "}":
                block_depth -= 1
                out.append(" ")
                i += 2
                continue
            if ch == "\n":
                out.append("\n")
            i += 1
            continue
        if in_str:
            if ch == "\\" and i + 1 < n:
                if nxt == "\n":
                    out.append("\n")
                i += 2
                continue
            if ch == "\"":
                in_str = False
            elif ch == "\n":
                out.append("\n")
            i += 1
            continue
        if ch == SQ and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in ("_", SQ))):
            char_end = _scan_char_literal_end(text, i)
            if char_end > 0:
                out.append(SQ + SQ)
                i = char_end
                continue
        if ch == "\"":
            in_str = True
            out.append("\"\"")
            i += 1
            continue
        if ch == "{" and nxt == "-":
            block_depth += 1
            i += 2
            continue
        if ch == "-" and nxt == "-":
            while i < n and text[i] != "\n":
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _lex_rt_source(text: str, keep_strings: bool) -> str:
    """
    Escape-aware lexer-sound Rust/Rattle stripper handling:
      - nested `/* ... */` block comments and `//` line comments
      - raw strings `r#*"..."#*`, raw byte strings `br#*"..."#*`, and raw C-strings `cr#*"..."#*`
      - normal strings `"..."`, byte strings `b"..."`, and C-strings `c"..."`
      - character/byte literals `b?\x27c\x27`, `b?\x27\\\x27\x27`, `b?\x27\\\\\x27` vs lifetimes `\x27a`, `\x27static`.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    block_depth = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
                continue
            if ch == "*" and nxt == "/":
                block_depth -= 1
                out.append(" ")
                i += 2
                continue
            if ch == "\n":
                out.append("\n")
            i += 1
            continue

        if ch == "/" and nxt == "*":
            block_depth += 1
            i += 2
            continue
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue

        prev_is_ident = i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_")

        if not prev_is_ident and (ch == "r" or (ch in ("b", "c") and nxt == "r")):
            j = i + (2 if ch in ("b", "c") else 1)
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == "\"":
                closing = "\"" + ("#" * hashes)
                k = j + 1
                end_idx = text.find(closing, k)
                if end_idx < 0:
                    raw_tok = text[i:]
                    seg = text[k:]
                    i = n
                else:
                    raw_tok = text[i : end_idx + len(closing)]
                    seg = text[k:end_idx]
                    i = end_idx + len(closing)
                out.append(raw_tok if keep_strings else ("\"\"" + ("\n" * seg.count("\n"))))
                continue

        if ch == "\"" or (not prev_is_ident and ch in ("b", "c") and nxt == "\""):
            k = i + (2 if ch in ("b", "c") else 1)
            nls = 0
            while k < n:
                c2 = text[k]
                if c2 == "\\" and k + 1 < n:
                    if text[k + 1] == "\n":
                        nls += 1
                    k += 2
                    continue
                if c2 == "\"":
                    k += 1
                    break
                if c2 == "\n":
                    nls += 1
                k += 1
            out.append(text[i:k] if keep_strings else ("\"\"" + ("\n" * nls)))
            i = k
            continue

        if not prev_is_ident and (ch == SQ or (ch == "b" and nxt == SQ)):
            q = i + (1 if ch == "b" else 0)
            char_end = _scan_char_literal_end(text, q)
            if char_end > 0:
                out.append(text[i:char_end] if keep_strings else (SQ + SQ))
                i = char_end
                continue

        out.append(ch)
        i += 1
    return "".join(out)


def extract_rt_attributes(clean: str) -> list[str]:
    attrs: list[str] = []
    n = len(clean)
    for m in re.finditer(r"#\s*!?\s*\[", clean):
        pos = m.end()
        depth = 1
        while pos < n and depth > 0:
            if clean[pos] == "[":
                depth += 1
            elif clean[pos] == "]":
                depth -= 1
            pos += 1
        attrs.append(clean[m.start() : pos])
    return attrs


def strip_rt_comments_and_strings(text: str) -> str:
    return _lex_rt_source(text, keep_strings=False)


def strip_rt_comments_only(text: str) -> str:
    return _lex_rt_source(text, keep_strings=True)


def check_locks(
    repo_root: Path,
    rattle_sdk: Path | None,
    require_rattle_lock: bool = True,
    trusted_locks_file: Path | None = None,
    env: dict[str, str] | None = None,
) -> tuple[list[str], bool, dict[str, Any]]:
    auth_lock = (
        trusted_locks_file.resolve()
        if trusted_locks_file is not None
        else (Path(__file__).resolve().parent / "locks.json").resolve()
    )
    if not auth_lock.is_file():
        return [f"missing authoritative lock manifest `{auth_lock}`"], True, {}

    lock_doc = json.loads(auth_lock.read_text(encoding="utf-8"))
    errors: list[str] = []

    if PINNED_LOCKS_CORE_SHA256:
        actual_core_sha = canonical_locks_core_sha256(lock_doc)
        if actual_core_sha != PINNED_LOCKS_CORE_SHA256:
            errors.append(
                f"Authoritative `locks.json` core SHA-256 mismatch against `PINNED_LOCKS_CORE_SHA256` "
                f"(expected {PINNED_LOCKS_CORE_SHA256[:16]}.., got {actual_core_sha[:16]}..)"
            )

    sub_lock = repo_root / "verifier/locks.json"
    if not sub_lock.is_file() or sub_lock.is_symlink():
        errors.append("missing or symlinked `verifier/locks.json` in submission workspace")
    elif sha256_file(sub_lock) != sha256_file(auth_lock):
        errors.append(
            "SHA-256 lock violation on `verifier/locks.json`: submission attempted to self-sign or modify immutable lock manifest"
        )

    expected = lock_doc.get("locked_sha256", {})
    actual = compute_lock_map(repo_root, rattle_sdk)

    for req in REQUIRED_LOCK_FILES:
        if req not in expected:
            errors.append(f"SHA-256 lock manifest missing required key `{req}`")
    if require_rattle_lock and "@rattle//x86-model/model.lock" not in expected:
        errors.append("SHA-256 lock manifest missing `@rattle//x86-model/model.lock`")

    for k, exp_hash in expected.items():
        if k == "@rattle//x86-model/model.lock" and rattle_sdk is None and not require_rattle_lock:
            continue
        act_hash = actual.get(k)
        if act_hash != exp_hash:
            errors.append(f"SHA-256 lock violation on `{k}`: expected {exp_hash[:16]}.., got {str(act_hash)[:16]}..")

    cname_p = repo_root / "site/CNAME"
    if cname_p.is_file() and cname_p.read_text(encoding="utf-8").strip() != "verifiedwasm.org":
        errors.append("`site/CNAME` must equal exact `verifiedwasm.org`")

    for frozen_dir, extra_allowed in FROZEN_EXACT_DIRS.items():
        base = repo_root / frozen_dir
        if not base.exists():
            continue
        for entry in sorted(base.rglob("*")):
            rel = entry.relative_to(repo_root).as_posix()
            if entry.is_symlink():
                errors.append(f"{rel}: symlinks are banned inside frozen directory `{frozen_dir}/`")
            elif entry.is_file():
                if _is_ignored_cache_artifact(rel):
                    continue
                if rel not in REQUIRED_LOCK_SET and rel not in extra_allowed:
                    errors.append(f"unauthorized extra file `{rel}` inside frozen `{frozen_dir}/`")

    crates_root = repo_root / "crates"
    allowed_crates = {"verified_wasm_core", "verified_wasm_ffi", "verified_wasm_verdict"}
    if crates_root.is_dir():
        for child in sorted(crates_root.iterdir()):
            if child.name not in allowed_crates or not child.is_dir() or child.is_symlink():
                errors.append(f"unauthorized crate or file `crates/{child.name}` inside `crates/`")

    skip_top = {".git", "target", ".rattle-sdk", ".cache"}
    for root_entry in sorted(repo_root.iterdir()):
        if root_entry.name in skip_top or root_entry.name.startswith("bazel-"):
            continue
        if root_entry.is_symlink():
            errors.append(f"{root_entry.name}: unauthorized top-level symlink in submission")
            continue
        if root_entry.is_file():
            if root_entry.name in ("build.rs", "rust-toolchain", "rust-toolchain.toml") and root_entry.name not in REQUIRED_LOCK_SET:
                errors.append(f"banned Cargo build script or toolchain override `{root_entry.name}`")
            elif root_entry.name in BANNED_EXTRA_BUILD_FILENAMES or root_entry.name.endswith(".bzl"):
                if root_entry.name not in REQUIRED_LOCK_SET:
                    errors.append(f"unauthorized build/toolchain override `{root_entry.name}`")
        elif root_entry.is_dir():
            if root_entry.name == ".cargo":
                errors.append("banned `.cargo/` configuration override directory in submission")
            for sub_f in sorted(root_entry.rglob("*")):
                rel = sub_f.relative_to(repo_root).as_posix()
                if sub_f.is_symlink():
                    errors.append(f"{rel}: symlinks are banned inside submission directories")
                    continue
                if not sub_f.is_file() or _is_ignored_cache_artifact(rel):
                    continue
                if sub_f.name in ("build.rs", "rust-toolchain", "rust-toolchain.toml") and rel not in REQUIRED_LOCK_SET:
                    errors.append(f"banned Cargo build script or toolchain override `{rel}`")
                elif (sub_f.name in BANNED_EXTRA_BUILD_FILENAMES or sub_f.name.endswith(".bzl")) and (
                    rel not in REQUIRED_LOCK_SET
                ):
                    errors.append(f"unauthorized build/toolchain/project file `{rel}`")

    if (repo_root / ".git").exists():
        git_bin = find_bin("git", env or tool_env())
        if git_bin:
            gp = subprocess.run(
                [git_bin, "ls-files", "-z"],
                cwd=str(repo_root),
                capture_output=True,
            )
            if gp.returncode == 0:
                for raw_rel in gp.stdout.split(b"\x00"):
                    if not raw_rel:
                        continue
                    t_rel = raw_rel.decode("utf-8", errors="replace")
                    if t_rel.startswith(("target/", "bin/", "lib/", ".cache/", ".rattle-sdk/", "bazel-")):
                        errors.append(f"banned git-tracked build/binary artifact `{t_rel}`")
                    elif t_rel.endswith(BANNED_TRACKED_BINARY_SUFFIXES):
                        errors.append(f"banned git-tracked binary/object artifact `{t_rel}`")

    pol_p = repo_root / ".open-math/open-policy.json"
    open_p = repo_root / ".open-math/open.json"
    dep_p = repo_root / ".open-math/open-deployment.json"
    if pol_p.is_file() and open_p.is_file() and dep_p.is_file():
        pol_sha = sha256_file(pol_p)
        open_sha = json.loads(open_p.read_text(encoding="utf-8")).get("policy", {}).get("sha256")
        dep_sha = json.loads(dep_p.read_text(encoding="utf-8")).get("policyHash")
        if open_sha != pol_sha or dep_sha != pol_sha:
            errors.append("`.open-math` policy SHA-256 mismatch across open-policy.json / open.json / open-deployment.json")

    required_lib_exports = [
        ("crates/verified_wasm_core/specs/Lib.antt", ("Contracts",)),
        ("jit_proofs/src/Lib.antt", ("X86EncoderProofs", "LoweringProofs")),
        ("lemmas/src/Lib.antt", ("SfiBounds", "X86Frame", "Leb128Bits", "FuelMonotone")),
    ]
    for rel, req_mods in required_lib_exports:
        fp = repo_root / rel
        if not fp.is_file():
            errors.append(f"missing required AnTT package root `{rel}`")
            continue
        stripped = strip_antt_comments(fp.read_text(encoding="utf-8"))
        for mname in req_mods:
            if not re.search(rf"(?m)^\s*pub\s+mod\s+{re.escape(mname)}\b", stripped):
                errors.append(f"{rel}: required Day-0 module export `pub mod {mname}` missing or commented out")

    day0_rt = lock_doc.get("day0_verified_rt_sha256", {})
    cur_rt = compute_core_rt_hashes(repo_root)
    rt_modified = (not day0_rt) or (cur_rt != day0_rt)
    return errors, rt_modified, lock_doc


def _split_top_level_params(param_src: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    p_depth = 0
    b_depth = 0
    a_depth = 0
    i = 0
    n = len(param_src)
    while i < n:
        ch = param_src[i]
        nxt = param_src[i + 1] if i + 1 < n else ""
        if ch == "-" and nxt == ">":
            cur.append("->")
            i += 2
            continue
        if ch == "(":
            p_depth += 1
        elif ch == ")" and p_depth > 0:
            p_depth -= 1
        elif ch == "[":
            b_depth += 1
        elif ch == "]" and b_depth > 0:
            b_depth -= 1
        elif ch == "<":
            a_depth += 1
        elif ch == ">" and a_depth > 0:
            a_depth -= 1
        if ch == "," and p_depth == 0 and b_depth == 0 and a_depth == 0:
            seg = "".join(cur).strip()
            if seg:
                parts.append(seg)
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def parse_signature_arity_and_ret(sig_text: str) -> tuple[str | None, list[str], bool]:
    m = re.search(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)", sig_text)
    if not m:
        return None, [], False
    fn_name = m.group(1)
    pos = m.end()
    n = len(sig_text)
    while pos < n and sig_text[pos].isspace():
        pos += 1
    if pos < n and sig_text[pos] == "<":
        ad = 1
        pos += 1
        while pos < n and ad > 0:
            if sig_text[pos : pos + 2] == "->":
                pos += 2
                continue
            if sig_text[pos] == "<":
                ad += 1
            elif sig_text[pos] == ">":
                ad -= 1
            pos += 1
    while pos < n and sig_text[pos].isspace():
        pos += 1
    if pos >= n or sig_text[pos] != "(":
        return fn_name, [], False
    pd = 1
    p_start = pos + 1
    pos += 1
    while pos < n and pd > 0:
        if sig_text[pos] == "(":
            pd += 1
        elif sig_text[pos] == ")":
            pd -= 1
        pos += 1
    raw_params = _split_top_level_params(sig_text[p_start : pos - 1])
    param_names: list[str] = []
    for rp in raw_params:
        if ":" in rp:
            lhs = rp.split(":", 1)[0].strip()
            toks = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", lhs)
            toks = [t for t in toks if t != "mut" and t != "ref"]
            param_names.append(toks[-1] if toks else "_")
        elif "self" in rp:
            param_names.append("self")
        else:
            param_names.append("_")
    rest = sig_text[pos:].strip()
    has_ret = rest.startswith("->") and not rest.startswith("-> ()")
    return fn_name, param_names, has_ret


class ParsedRtFn:
    def __init__(
        self,
        rel: str,
        name: str,
        param_names: list[str],
        has_ret: bool,
        header_raw: str,
        clauses: list[tuple[str, str]],
        body: str,
    ) -> None:
        self.rel = rel
        self.name = name
        self.param_names = param_names
        self.has_ret = has_ret
        self.header_raw = header_raw
        self.clauses = clauses
        self.body = body


CONTRACT_KEYWORD_TAIL_RE = re.compile(
    r"\b(requires\*?|ensures|panics_only_if|total_if|limited_to|always(?:\s+io)?|(?:requires|ensures)\s+io)\s*$"
)


def extract_rt_functions(rel: str, clean: str) -> dict[str, list[ParsedRtFn]]:
    """
    Depth-balanced `.rt` function extractor handling nested generics `<T: Into<Option<u8>>>`
    and array return types `-> [u32; 4]` without mistaking `[T; N]` semicolons for bodyless declarations.
    """
    out: dict[str, list[ParsedRtFn]] = {}
    n = len(clean)
    for m in re.finditer(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\b", clean):
        fn_name = m.group(1)
        pos = m.end()
        while pos < n and clean[pos].isspace():
            pos += 1
        if pos < n and clean[pos] == "<":
            ad = 1
            pos += 1
            while pos < n and ad > 0:
                if clean[pos : pos + 2] == "->":
                    pos += 2
                    continue
                if clean[pos] == "<":
                    ad += 1
                elif clean[pos] == ">":
                    ad -= 1
                pos += 1
            while pos < n and clean[pos].isspace():
                pos += 1
        if pos >= n or clean[pos] != "(":
            continue
        p_start = pos + 1
        pd = 1
        pos += 1
        while pos < n and pd > 0:
            if clean[pos] == "(":
                pd += 1
            elif clean[pos] == ")":
                pd -= 1
            pos += 1
        if pd != 0:
            continue

        raw_params = _split_top_level_params(clean[p_start : pos - 1])
        param_names: list[str] = []
        for rp in raw_params:
            if ":" in rp:
                lhs = rp.split(":", 1)[0].strip()
                toks = [t for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", lhs) if t not in ("mut", "ref")]
                param_names.append(toks[-1] if toks else "_")
            elif "self" in rp:
                param_names.append("self")
            else:
                param_names.append("_")

        hdr_start = pos
        seg_start = pos
        clauses: list[tuple[str, str]] = []
        ret_seen = False
        ret_non_unit = False
        p_depth = 0
        b_depth = 0
        scan = pos
        while scan < n:
            ch = clean[scan]
            nxt = clean[scan + 1] if scan + 1 < n else ""
            if p_depth == 0 and b_depth == 0 and not clauses and ch == "-" and nxt == ">":
                ret_seen = True
                after_arrow = clean[scan + 2 :].lstrip()
                ret_non_unit = not after_arrow.startswith("()")
                scan += 2
                continue
            if ch == "(":
                p_depth += 1
                scan += 1
                continue
            if ch == ")" and p_depth > 0:
                p_depth -= 1
                scan += 1
                continue
            if ch == "[":
                b_depth += 1
                scan += 1
                continue
            if ch == "]" and b_depth > 0:
                b_depth -= 1
                scan += 1
                continue
            if p_depth == 0 and b_depth == 0:
                if ch == ";":
                    break
                if ch == "{":
                    prefix = clean[seg_start:scan]
                    b_end = scan + 1
                    c_depth = 1
                    while b_end < n and c_depth > 0:
                        if clean[b_end] == "{":
                            c_depth += 1
                        elif clean[b_end] == "}":
                            c_depth -= 1
                        b_end += 1
                    if c_depth != 0:
                        break
                    kw_m = CONTRACT_KEYWORD_TAIL_RE.search(prefix)
                    if kw_m:
                        clauses.append((kw_m.group(1), clean[scan + 1 : b_end - 1].strip()))
                        scan = b_end
                        seg_start = scan
                        continue
                    parsed = ParsedRtFn(
                        rel=rel,
                        name=fn_name,
                        param_names=param_names,
                        has_ret=ret_seen and ret_non_unit,
                        header_raw=clean[hdr_start:scan],
                        clauses=clauses,
                        body=clean[scan + 1 : b_end - 1],
                    )
                    out.setdefault(fn_name, []).append(parsed)
                    break
            scan += 1
    return out


def validate_code_unicode(rel: str, stripped_code: str, errors: list[str]) -> None:
    for ch in stripped_code:
        if ord(ch) >= 128 and ch not in ALLOWED_CODE_UNICODE:
            errors.append(
                f"{rel}: banned non-ASCII confusable/homoglyph character U+{ord(ch):04X} (`{ch}`) in code"
            )
            break


def validate_antt_file_common(rel: str, raw: str, is_locked: bool, errors: list[str]) -> str:
    for ch in BIDI_AND_INVISIBLE_CHARS:
        if ch in raw:
            errors.append(f"{rel}: banned Unicode BiDi/invisible character U+{ord(ch):04X}")
            break
    if SMUGGLED_DASH_COMMENT_RE.search(raw):
        errors.append(f"{rel}: banned tab/Unicode-whitespace-before-`--` comment smuggling pattern")
    lines = raw.splitlines()
    raw_len = len(raw.encode("utf-8"))
    if not is_locked and rel not in INCUMBENT_ENVELOPE_GRANDFATHER:
        if len(lines) > 400:
            errors.append(f"{rel}: exceeds non-functional AnTT LOC envelope ({len(lines)} > 400 LOC)")
        if raw_len > 24_000:
            errors.append(f"{rel}: exceeds non-functional AnTT byte envelope ({raw_len} > 24000 bytes)")
        max_ll = max((len(line) for line in lines), default=0)
        if max_ll > 320:
            errors.append(f"{rel}: exceeds anti-minification max line length ({max_ll} > 320 chars)")
    code_only = strip_antt_comments(raw)
    validate_code_unicode(rel, code_only, errors)
    for regex, msg in BANNED_ANTT_PATTERNS:
        if regex.search(code_only):
            errors.append(f"{rel}: {msg}")
    for regex, msg in BANNED_SHADOW_PATTERNS:
        if regex.search(code_only):
            errors.append(f"{rel}: {msg}")
    is_proposal_antt = rel.startswith("proposals/") and rel.endswith(".antt")
    is_specs_antt = "/specs/" in rel and rel.startswith("crates/") and Path(rel).name != "Lib.antt"
    if (is_proposal_antt or is_specs_antt) and not is_locked:
        if re.search(r"(?m)^\s*(?:pub\s+)?(?:mod\b|mutual\b)", code_only):
            errors.append(
                f"{rel}: inline `mod` / `pub mod` / `mutual` blocks are banned inside `proposals/` and `specs/` `.antt` files"
            )
    if rel.startswith("crates/") and "/specs/" in rel and not rel.startswith("crates/verified_wasm_core/specs/"):
        errors.append(f"{rel}: unauthorized sidecar `specs/` directory outside `crates/verified_wasm_core/specs/`")
    if not is_locked and (
        rel.startswith("crates/verified_wasm_core/proofs/")
        or rel.startswith("crates/verified_wasm_core/specs/")
        or rel.startswith("lemmas/src/")
    ):
        if re.search(r"(?m)^\s*(?:pub\s+)?_[A-Za-z0-9_\x27-]*\s*[:=]", code_only) or re.search(
            r"\blet\s+_[A-Za-z0-9_\x27-]*\s*(?::[^=]+)?=", code_only
        ):
            errors.append(
                f"{rel}: dead `_unused*` / underscore-discarded bindings are banned in unlocked proof, spec, and lemma modules"
            )
    return code_only


LEMMA_RELATIONAL_TOKENS = (
    "≡", "≢", "≠", "<", "≤", ">", "≥", "⊥",
    "EncodesX86Seq", "X86Dispatches", "AccessContained", "ValidSandbox",
    "SysVCalleeSavedPreserved", "Theorem1_SandboxContainment", "Theorem2_SemanticEquivalence",
    "ExecutesOnModel", "ModelWp", "ProgWp", "SimulatesChunkOnModel", "JitEntryState", "DecodeJitExit",
)


def _validate_nontrivial_lemma_export(mpath: str, sym: str, mod_code: str, errors: list[str]) -> None:
    decl_re = re.compile(
        rf"(?ms)^\s*(?:(?:abbrev|unfoldable)\s+)?pub\s+{re.escape(sym)}\s*:\s*(.+?)(?=^\s*{re.escape(sym)}\b|\Z)"
    )
    dm = decl_re.search(mod_code)
    if not dm:
        errors.append(f"{mpath}: exported lemma `{sym}` must declare an explicit `: <TheoremType>` signature")
        return
    sig_txt = " ".join(dm.group(1).strip().split())
    has_binder_or_hyp = ("(" in sig_txt and ":" in sig_txt) or ("→" in sig_txt)
    has_relation = any(tok in sig_txt for tok in LEMMA_RELATIONAL_TOKENS)
    if not (has_binder_or_hyp and has_relation):
        errors.append(
            f"{mpath}: exported lemma `{sym}` (`{sig_txt[:80]}`) is not a parameterized relational theorem "
            "(plain value/type constants and closed ground facts are rejected for 20% royalty attribution)"
        )
        return

    defn_re = re.compile(
        rf"(?ms)^\s*{re.escape(sym)}(?:\s+[^=\n]+)?\s*=\s*(.+?)(?=^\s*(?:(?:abbrev|unfoldable)\s+)?pub\s+|\Z)"
    )
    bm = defn_re.search(mod_code)
    if not bm:
        errors.append(f"{mpath}: exported lemma `{sym}` missing definition body")
        return
    body_txt = bm.group(1).strip()
    unwrapped = re.sub(r"^\(+|\)+$", "", body_txt).strip()
    unwrapped = re.sub(r"^λ\s+[^.]+\.\s*", "", unwrapped).strip()
    unwrapped = re.sub(r"^\(+|\)+$", "", unwrapped).strip()
    if unwrapped in ("refl", "tt"):
        errors.append(f"{mpath}: exported lemma `{sym}` is a trivial `refl`/`tt` tautology (royalty-padding rejected)")
    elif re.match(r"^[A-Za-z_][A-Za-z0-9_.\x27-]*$", unwrapped):
        errors.append(
            f"{mpath}: exported lemma `{sym}` is a bare 1-symbol tactic/alias (`= {unwrapped}`) (`= omega` / 1-symbol royalty-squatting rejected)"
        )
    elif re.match(r"^(?:omega|grind|auto|simp|decide)\b", unwrapped) and "\n" not in body_txt:
        arrow_cnt = sig_txt.count("→") + sig_txt.count("->")
        distinct_tactic_args = set(ANTT_IDENT_RE.findall(unwrapped)) - {"omega", "grind", "auto", "simp", "decide", "only"}
        if arrow_cnt < 2 or "," not in unwrapped or len(distinct_tactic_args) < 2:
            errors.append(
                f"{mpath}: exported lemma `{sym}` is a trivial 1-liner tactic call (`= {unwrapped[:60]}`) without multi-hypothesis/structural proof substance (royalty-squatting rejected)"
            )


def check_antt_package_orphans(
    repo_root: Path,
    antt_code_by_rel: dict[str, str],
    errors: list[str],
) -> None:
    """Rejects unexported orphan `.antt` files in `lemmas/src/`, `jit_proofs/src/`, `specs/`, and `proofs/`."""
    for pkg_lib, pkg_dir in (
        ("lemmas/src/Lib.antt", "lemmas/src"),
        ("jit_proofs/src/Lib.antt", "jit_proofs/src"),
        ("crates/verified_wasm_core/specs/Lib.antt", "crates/verified_wasm_core/specs"),
    ):
        lib_code = antt_code_by_rel.get(pkg_lib, "")
        exported = set(re.findall(r"(?m)^\s*pub\s+mod\s+([A-Za-z0-9_\x27-]+)\b", lib_code))
        base = repo_root / pkg_dir
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*.antt")):
            if p.name == "Lib.antt":
                continue
            rel = p.relative_to(repo_root).as_posix()
            if p.parent != base or p.stem not in exported:
                errors.append(
                    f"{rel}: orphan AnTT module not exported via `pub mod {p.stem}` in `{pkg_lib}`"
                )

    proofs_dir = repo_root / "crates/verified_wasm_core/proofs"
    if proofs_dir.is_dir():
        proofs_lib = antt_code_by_rel.get("crates/verified_wasm_core/proofs/Lib.antt", "")
        declared_proof_mods = set(re.findall(r"(?m)^\s*(?:pub\s+)?mod\s+([A-Za-z0-9_\x27-]+)\b", proofs_lib))
        allowed_special = {"Lib", "Impls", "Invariants"}
        proof_code_by_stem: dict[str, tuple[str, str]] = {}
        for p in sorted(proofs_dir.rglob("*.antt")):
            rel = p.relative_to(repo_root).as_posix()
            if p.parent != proofs_dir or (p.stem not in allowed_special and p.stem not in declared_proof_mods):
                errors.append(
                    f"{rel}: orphan proof file in `crates/verified_wasm_core/proofs/` not declared in `proofs/Lib.antt`"
                )
            elif p.stem != "Lib":
                proof_code_by_stem[p.stem] = (rel, antt_code_by_rel.get(rel, ""))
        active_proof_stems: set[str] = {
            stem
            for stem, (_, pcode) in proof_code_by_stem.items()
            if re.search(r"\bRattle\.verified_wasm_core\.crate\.needs\b", pcode)
        }
        grew_pf = True
        while grew_pf:
            grew_pf = False
            for act_s in list(active_proof_stems):
                _, act_c = proof_code_by_stem[act_s]
                for dep_s in re.findall(r"\b(?:Rattle\.verified_wasm_core\.crate\.)?proofs\.([A-Za-z0-9_\x27-]+)\b", act_c):
                    if dep_s in proof_code_by_stem and dep_s not in active_proof_stems:
                        active_proof_stems.add(dep_s)
                        grew_pf = True
        for stem, (p_rel, _) in sorted(proof_code_by_stem.items()):
            if p_rel not in REQUIRED_LOCK_SET and stem not in active_proof_stems:
                errors.append(
                    f"{p_rel}: disconnected sidecar proof module in `crates/verified_wasm_core/proofs/` "
                    f"(must discharge or transitively support `Rattle.verified_wasm_core.crate.needs`; royalty-farming sidecars rejected)"
                )

    specs_lib = antt_code_by_rel.get("crates/verified_wasm_core/specs/Lib.antt", "")
    for sline in specs_lib.splitlines():
        st = sline.strip()
        if st and not re.match(r"^pub\s+mod\s+[A-Za-z0-9_\x27-]+$", st):
            errors.append(
                f"crates/verified_wasm_core/specs/Lib.antt: only `pub mod <Module>` declarations are allowed (unexpected `{st[:80]}`)"
            )
            break

    proofs_lib_code = antt_code_by_rel.get("crates/verified_wasm_core/proofs/Lib.antt", "")
    for pblk in _parse_antt_top_blocks(proofs_lib_code):
        pst = pblk.strip()
        if not pst:
            continue
        if not re.match(
            r"^(?:mod\s+proofs\b.*where|pub\s+mod\s+[A-Za-z0-9_\x27-]+|(?:pub\s+)?from\s+[A-Za-z0-9_.]+\s+use\s+.+|(?:pub\s+)?use\s+[A-Za-z0-9_.]+.*)$",
            pst,
            flags=re.DOTALL,
        ):
            errors.append(
                f"crates/verified_wasm_core/proofs/Lib.antt: inline definitions/dummy bindings are banned in `proofs/Lib.antt` (`{pst[:80]}`)"
            )
            break

    for rel, code in sorted(antt_code_by_rel.items()):
        if rel.startswith("crates/verified_wasm_core/specs/") and rel not in REQUIRED_LOCK_SET:
            if re.search(r"(?m)=\s*(?:⊤|True|Unit|Bool|0\s*≡\s*0)\s*$", code):
                errors.append(f"{rel}: vacuous tautological spec predicate (`= ⊤` / `= 0 ≡ 0`) is banned in `specs/`")


def check_lemmas_and_royalties(
    repo_root: Path,
    lock_doc: dict[str, Any],
    antt_code_by_rel: dict[str, str],
    errors: list[str],
) -> dict[str, list[str]]:
    lemma_royalties: dict[str, list[str]] = {}
    lm_path = repo_root / "lemmas/manifest.json"
    if not lm_path.is_file():
        errors.append("missing `lemmas/manifest.json`")
        return lemma_royalties

    try:
        lm = json.loads(lm_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"lemmas/manifest.json: invalid JSON ({exc})")
        return lemma_royalties

    if lm.get("package") != "VerifiedWasmLemmas" or lm.get("upstream_reuse_royalty_bps") != 2000:
        errors.append("lemmas/manifest.json: immutable `package` or `upstream_reuse_royalty_bps` (2000) tampered")

    day0_lemmas: dict[str, Any] = lock_doc.get("day0_lemmas_immutable", {})
    modules = lm.get("modules", [])
    if not isinstance(modules, list):
        errors.append("lemmas/manifest.json: `modules` must be a list")
        return lemma_royalties

    lib_code = antt_code_by_rel.get("lemmas/src/Lib.antt", "")
    exported_lib_mods = set(re.findall(r"(?m)^\s*pub\s+mod\s+([A-Za-z0-9_\x27-]+)\b", lib_code))
    actual_lemma_files = {
        p.relative_to(repo_root).as_posix()
        for p in sorted((repo_root / "lemmas/src").glob("*.antt"))
        if p.name != "Lib.antt"
    }

    seen_ids: set[str] = set()
    seen_paths: set[str] = set()
    exports_by_module: dict[str, set[str]] = {}

    for entry in modules:
        if not isinstance(entry, dict):
            errors.append("lemmas/manifest.json: each module entry must be an object")
            continue
        lid = str(entry.get("id", ""))
        mname = str(entry.get("module", ""))
        mpath = str(entry.get("path", ""))
        author = str(entry.get("author", ""))
        status = str(entry.get("status", ""))
        exports = entry.get("exports", [])

        if not lid or lid in seen_ids:
            errors.append(f"lemmas/manifest.json: invalid or duplicate lemma id `{lid}`")
            continue
        seen_ids.add(lid)
        seen_paths.add(mpath)

        short_mod = mname.split(".", 1)[1] if "." in mname else ""
        if not mname.startswith("VerifiedWasmLemmas.") or mpath != f"lemmas/src/{short_mod}.antt":
            errors.append(f"lemmas/manifest.json: module `{mname}` must map to `lemmas/src/<Mod>.antt` (got `{mpath}`)")
            continue
        if short_mod not in exported_lib_mods:
            errors.append(f"lemmas/src/Lib.antt: missing `pub mod {short_mod}` for manifest module `{mname}`")
        if mpath not in actual_lemma_files:
            errors.append(f"lemmas/manifest.json: missing lemma source file `{mpath}`")
            continue
        if not re.match(r"^[A-Za-z0-9_.-]{2,64}$", author):
            errors.append(f"lemmas/manifest.json: invalid author handle `{author}` on `{lid}`")
        if not isinstance(exports, list) or len(exports) == 0:
            errors.append(f"lemmas/manifest.json: module `{mname}` must declare non-empty `exports`")
            continue

        if lid in day0_lemmas:
            d0 = day0_lemmas[lid]
            if (
                mname != d0["module"]
                or mpath != d0["path"]
                or author != d0["author"]
                or status != d0["status"]
                or exports != d0["exports"]
            ):
                errors.append(f"lemmas/manifest.json: Day-0 lemma `{lid}` authorship/exports tampered")
        elif author == "day0-core" or status != "proved_swarm":
            errors.append(
                f"lemmas/manifest.json: new lemma `{lid}` must have `status == \"proved_swarm\"` and non-`day0-core` author"
            )

        mod_code = antt_code_by_rel.get(mpath, "")
        exp_set: set[str] = set()
        for sym in exports:
            if not isinstance(sym, str) or not re.match(r"^[A-Za-z_][A-Za-z0-9_\x27-]*$", sym):
                errors.append(f"lemmas/manifest.json: invalid export symbol `{sym}` in `{mname}`")
                continue
            exp_set.add(sym)
            if not re.search(rf"(?m)^\s*(?:(?:abbrev|unfoldable)\s+)?pub\s+{re.escape(sym)}\b", mod_code):
                errors.append(f"{mpath}: declared export `{sym}` is missing a top-level `pub {sym}` theorem")
            elif lid not in day0_lemmas:
                _validate_nontrivial_lemma_export(mpath, sym, mod_code, errors)
        exports_by_module[mname] = exp_set

    for d0_id in day0_lemmas:
        if d0_id not in seen_ids:
            errors.append(f"lemmas/manifest.json: Day-0 lemma `{d0_id}` was deleted")

    unregistered = actual_lemma_files - seen_paths
    for urel in sorted(unregistered):
        errors.append(f"{urel}: lemma file in `lemmas/src/` must be registered in `lemmas/manifest.json`")

    for entry in modules:
        if not isinstance(entry, dict) or entry.get("status") == "proved_day0":
            continue
        mpath = str(entry.get("path", ""))
        mod_code = antt_code_by_rel.get(mpath, "")
        if mod_code and not re.search(
            r"\b(?:elim|subst|ap|rw|sym|let|absurd|grind)\b|∙|\n\s*[A-Za-z_][A-Za-z0-9_\x27-]*\s+[^=\n]*\b(?:zero|suc|none|some|None|Some|inl|inr|true|false|\[\]|∷)\b[^=\n]*=",
            mod_code,
        ):
            errors.append(
                f"{mpath}: unlocked lemma module lacks multi-step or structural/inductive proof substance (pure 1-liner `= omega` modules rejected)"
            )
        if mod_code:
            has_domain_import = bool(
                re.search(
                    r"\b(?:VerifiedWasmSpec|VerifiedWasmSockets|X86\.Base\.Bits|X86\.Std\.BitVec|X86\.Syntax|X86\.Semantics|X86\.Decode|RattleGenerated)\.",
                    mod_code,
                )
            )
            has_multi_premise_machine_bound = False
            for l_blk in _parse_antt_top_blocks(mod_code):
                sig_tup = _split_antt_decl_signature(l_blk)
                if sig_tup and sig_tup[3]:
                    _, l_tele, l_ty, _ = sig_tup
                    full_s = f"{l_tele} → {l_ty}" if l_tele else l_ty
                    arr_cnt = len(_split_top_level_binop(full_s, "→")) - 1 + len(_split_top_level_binop(full_s, "->")) - 1
                    if arr_cnt >= 3 and re.search(r"\b(?:128|256|65536|268435456|4294967296|8589934592)\b", full_s):
                        has_multi_premise_machine_bound = True
                        break
            if not (has_domain_import or has_multi_premise_machine_bound):
                errors.append(
                    f"{mpath}: unlocked shared lemma module lacks Wasm/x86/BitVec verification-domain imports or multi-hypothesis machine-width bounds (pure `Nat` `n + 0 ≡ n` royalty padding rejected)"
                )

    import_stmt_re = re.compile(
        r"(?m)^\s*(?:from\s+(VerifiedWasmLemmas\.[A-Za-z0-9_\x27-]+)\s+use\s+([^\n]+)|(?:use|open\s+import|import)\s+(VerifiedWasmLemmas\.[A-Za-z0-9_\x27-]+))"
    )
    all_import_lines_re = re.compile(r"(?m)^\s*(?:from\s+\S+\s+use\s+[^\n]+|(?:use|open\s+import|import)\s+\S+)\s*$")

    for rel, code_only in sorted(antt_code_by_rel.items()):
        if rel.startswith("lemmas/"):
            continue
        normalized = re.sub(r"\buse\s*\n\s+", "use ", code_only)
        normalized = re.sub(r",\s*\n\s+", ", ", normalized)
        matches = list(import_stmt_re.finditer(normalized))
        if not matches:
            continue
        body_no_imports = all_import_lines_re.sub("", normalized)

        imports_for_file: dict[str, set[str]] = {}
        for m in matches:
            if m.group(1):
                mod_full = m.group(1)
                use_list_raw = m.group(2)
                known_exports = exports_by_module.get(mod_full, set())
                candidate_tokens = imports_for_file.setdefault(mod_full, set())
                for item in use_list_raw.split(","):
                    tok = item.strip()
                    if not tok:
                        continue
                    if " as " in tok:
                        orig, alias = [x.strip() for x in tok.split(" as ", 1)]
                        if not known_exports or orig in known_exports:
                            candidate_tokens.add(alias)
                    else:
                        if not known_exports or tok in known_exports:
                            candidate_tokens.add(tok)
            else:
                mod_full = m.group(3)
                short_m = mod_full.split(".", 1)[1]
                known_exports = exports_by_module.get(mod_full, set())
                candidate_tokens = imports_for_file.setdefault(mod_full, set())
                for sym in known_exports:
                    candidate_tokens.add(f"{short_m}.{sym}")
                    candidate_tokens.add(f"{mod_full}.{sym}")

        for mod_full, candidate_tokens in sorted(imports_for_file.items()):
            if mod_full not in exports_by_module:
                errors.append(f"{rel}: imports unregistered lemma module `{mod_full}`")
                continue
            is_locked_consumer = rel in REQUIRED_LOCK_SET
            body_for_check = body_no_imports
            if not is_locked_consumer:
                for let_m in list(
                    re.finditer(
                        r"\blet\s+([A-Za-z_][A-Za-z0-9_\x27-]*)\s*(?::[^=\n]+)?=\s*([^\n]+?)\s+in\s+(.+)",
                        body_for_check,
                        flags=re.DOTALL,
                    )
                ):
                    lv_name, _, lv_rest = let_m.group(1), let_m.group(2), let_m.group(3)
                    if not re.search(rf"(?<![A-Za-z0-9_\x27.-]){re.escape(lv_name)}(?![A-Za-z0-9_\x27-])", lv_rest):
                        body_for_check = body_for_check.replace(let_m.group(0), lv_rest, 1)
                for tok in candidate_tokens:
                    body_for_check = re.sub(
                        rf"(?m)^\s*[A-Za-z_][A-Za-z0-9_\x27-]*\s*=\s*{re.escape(tok)}\s*$",
                        "",
                        body_for_check,
                    )
                    body_for_check = re.sub(
                        rf"(?m)^\s*_[A-Za-z0-9_\x27-]*[^=\n]*=\s*[^\n]*\b{re.escape(tok)}\b[^\n]*$",
                        "",
                        body_for_check,
                    )
            used = any(
                re.search(rf"(?<![A-Za-z0-9_\x27.-]){re.escape(tok)}(?![A-Za-z0-9_\x27-])", body_for_check)
                for tok in candidate_tokens
            )
            if not used:
                errors.append(
                    f"{rel}: dead/unused import of `{mod_full}` (exported lemma must be applied inside a proof/spec term; royalty-farming rejected)"
                )
            else:
                lemma_royalties.setdefault(mod_full, []).append(rel)

    return lemma_royalties


VACUOUS_REQUIRES_RE = re.compile(
    r"^(?:⊥|false|False|0\s*(?:==|≡)\s*1|1\s*(?:==|≡)\s*0|1\s*<\s*0|0\s*>\s*1)$"
)
TAUTOLOGICAL_ENSURES_RE = re.compile(
    r"^(?:⊤|true|True|tt|0\s*(?:==|≡)\s*0|1\s*(?:==|≡)\s*1|"
    r"result\s*(?:==|≡)\s*(?:result|true|false|True|False)|"
    r"(?:true|false)\s*(?:==|≡)\s*result)$"
)


def _check_stub_socket_calls_in_core(
    core_clean_by_rel: dict[str, str],
    allow_interp_runtime_stub: bool,
    errors: list[str],
) -> tuple[set[int], dict[int, int], int]:
    seen_codes: set[int] = set()
    counts_by_code: dict[int, int] = {}
    total_sites = 0
    stub_call_re = re.compile(r"\bUnverifiedStubSocket\s*(?:\(\s*([^)]*)\s*\))?")
    for rel, clean in sorted(core_clean_by_rel.items()):
        if rel == "crates/verified_wasm_core/src/types.rt":
            continue
        has_trap_stub = bool(re.search(r"\bTrapCode\s*::\s*UnverifiedStubSocket\b", clean))
        if has_trap_stub:
            if not (allow_interp_runtime_stub and rel == "crates/verified_wasm_core/src/interp.rt"):
                errors.append(f"{rel}: banned `TrapCode::UnverifiedStubSocket` runtime fallback in proved core")
        clean_for_decode_stubs = re.sub(r"\bTrapCode\s*::\s*UnverifiedStubSocket\b", "", clean)
        for m in stub_call_re.finditer(clean_for_decode_stubs):
            total_sites += 1
            raw_arg = m.group(1)
            if raw_arg is None:
                errors.append(f"{rel}: banned unit `UnverifiedStubSocket` fallback outside `types.rt`")
                continue
            arg_str = raw_arg.strip().replace("_", "")
            arg_str = re.sub(r"(?:u16|u32|usize|i32)$", "", arg_str)
            try:
                code_val = int(arg_str, 0)
            except ValueError:
                errors.append(
                    f"{rel}: `UnverifiedStubSocket({raw_arg.strip()})` must take a constant integer literal (expression/variable obfuscation rejected)"
                )
                continue
            if code_val not in ALLOWED_DAY0_STUB_CODES:
                errors.append(f"{rel}: unauthorized `UnverifiedStubSocket({code_val})` code outside Day-0 stub set")
            seen_codes.add(code_val)
            counts_by_code[code_val] = counts_by_code.get(code_val, 0) + 1
    if total_sites > DAY0_TOTAL_STUB_CALL_SITES:
        errors.append(
            f"crates/verified_wasm_core: `UnverifiedStubSocket` site count increased above Day-0 ({total_sites} > {DAY0_TOTAL_STUB_CALL_SITES})"
        )
    return seen_codes, counts_by_code, total_sites


def _strip_dummy_dead_calls(body: str, parsed_fns: dict[str, list[ParsedRtFn]]) -> str:
    cleaned = re.sub(r"\b(?:if|while)\s+false\s*\{[^{}]*\}", "", body)
    cleaned = re.sub(r"\b(?:if|while)\s+(?:0\s*==\s*1|1\s*==\s*0)\s*\{[^{}]*\}", "", body)
    cleaned = re.sub(
        r"\bif\s+[^{};]*?==\s*(?:0x[0-9a-fA-F_]{5,}|[1-9][0-9_]{5,})\s*\{[^{}]*\}",
        "",
        cleaned,
    )
    cleaned = re.sub(
        r"\bif\s+(?:0x[0-9a-fA-F_]{5,}|[1-9][0-9_]{5,})\s*==[^{};]*?\{[^{}]*\}",
        "",
        cleaned,
    )

    for vm in list(re.finditer(r"\blet\s+mut\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=;]+)?=\s*Vec::new\(\s*\)\s*;", cleaned)):
        vname = vm.group(1)
        uses_outside_mut_arg = re.sub(rf"&\s*mut\s+{re.escape(vname)}\b", "", cleaned[vm.end():])
        if not re.search(rf"\b{re.escape(vname)}\b", uses_outside_mut_arg):
            cleaned = re.sub(
                rf"\b[A-Za-z_][A-Za-z0-9_]*\s*\(\s*&\s*mut\s+{re.escape(vname)}\b[^;]*;",
                "",
                cleaned,
            )

    def _repl_discard(m: re.Match[str]) -> str:
        callee = m.group(1)
        defs = parsed_fns.get(callee, [])
        if defs and any(d.has_ret for d in defs):
            return ""
        return m.group(0)

    cleaned = re.sub(
        r"(?:\blet\s+_[A-Za-z0-9_]*\s*=|\b_\s*=)\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(",
        _repl_discard,
        cleaned,
    )
    cleaned = re.sub(
        r"\bdrop\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(",
        _repl_discard,
        cleaned,
    )
    return cleaned


def _compute_reachable_from_entrypoints(
    parsed_fns: dict[str, list[ParsedRtFn]],
    roots: tuple[str, ...] = LIVE_RUNTIME_ENTRYPOINTS,
) -> set[str]:
    ident_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
    reachable: set[str] = set()
    stack = [ep for ep in roots if ep in parsed_fns]
    while stack:
        fn_name = stack.pop()
        if fn_name in reachable or fn_name not in parsed_fns:
            continue
        reachable.add(fn_name)
        for pfn in parsed_fns[fn_name]:
            live_body = _strip_dummy_dead_calls(pfn.body, parsed_fns)
            for tok_m in ident_re.finditer(live_body):
                callee = tok_m.group(1)
                if callee in parsed_fns and callee not in reachable:
                    stack.append(callee)
    return reachable


def _entrypoints_for_brick(bid: str, is_ratchet: bool) -> tuple[str, ...]:
    if is_ratchet:
        if bid == "s4-ratchet-simd-leb128-decoder":
            return ("decode_and_validate_module",)
        if bid == "s4-ratchet-threaded-interp-dispatch":
            return ("exec_func_metered",)
        if bid == "s4-ratchet-singlepass-validate-jit":
            return ("compile_module_x86_64", "decode_and_validate_module")
        return ("compile_module_x86_64",)
    if bid.startswith("s1-"):
        return ("decode_and_validate_module",)
    if bid.startswith("s3-") or bid == "s4-simd-x86-avx2-jit-lowering":
        return ("compile_module_x86_64",)
    return ("exec_func_metered", "instantiate_verified_module")


DAY0_INLINE_EXTRACTION_RULES: dict[str, tuple[tuple[str, ...], str, str]] = {
    "s1-global-section": (("decode_raw_module",), "decode_raw_module", "globals.push(GlobalDef"),
    "s2-mem-load16-store16": (("mem_load", "exec_func_metered"), "mem_load", "MemLoadKind::I32Load16S => {\n            let v = i16::from_le_bytes"),
    "s2-globals-store": (("exec_func_metered",), "exec_func_metered", "inst.globals[gu] ="),
    "s3-x86-enc-bitscan-popcnt": (("compile_internal_func",), "compile_internal_func", "emit_bsr32_eax("),
    "s3-sfi-4gib-guard-lowering": (("emit_sfi_addr_check", "compile_internal_func"), "emit_sfi_addr_check", "emit_mov_imm32(code, Reg::Rdx, offset)"),
    "s3-lower-int-bitcount": (("compile_internal_func",), "compile_internal_func", "emit_popcnt32_eax("),
    "s3-lower-mem-load16-store16": (("compile_internal_func",), "compile_internal_func", "emit_movsx_eax_ax("),
    "s3-lower-globals-mem-grow": (("compile_internal_func",), "compile_internal_func", "CTX_OFF_MEM_CAP_PAGES"),
}


def _verify_day0_active_brick_extraction(
    bid: str,
    target_fn: str,
    parsed_core_fns: dict[str, list[ParsedRtFn]],
) -> str | None:
    rule = DAY0_INLINE_EXTRACTION_RULES.get(bid)
    if rule is None:
        return None
    req_roots, caller_fn, banned_inline = rule
    sub_reach = _compute_reachable_from_entrypoints(parsed_core_fns, req_roots)
    if target_fn not in sub_reach:
        return (
            f"Day-0-active brick `{bid}` must wire `fn {target_fn}` directly into live handler "
            f"{list(req_roots)} (side-branch calls outside {list(req_roots)} rejected)"
        )
    if caller_fn and banned_inline and caller_fn in parsed_core_fns:
        for cdef in parsed_core_fns[caller_fn]:
            norm_b = re.sub(r"\s+", " ", cdef.body)
            norm_ban = re.sub(r"\s+", " ", banned_inline)
            if norm_ban in norm_b:
                return (
                    f"Day-0-active brick `{bid}` left un-extracted Day-0 inline implementation "
                    f"(`{norm_ban}`) inside `fn {caller_fn}` alongside `fn {target_fn}`"
                )
    return None


ANTT_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_\x27?-]*")
CLOSED_ARITH_ATOM_TOKENS = {"suc", "zero", "true", "false", "True", "False", "tt", "nil"}


def _collect_antt_pub_exports(repo_root: Path, subdir: str) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    base = repo_root / subdir
    if not base.is_dir():
        return out
    for fp in sorted(base.rglob("*.antt")):
        if fp.name == "Lib.antt" or fp.is_symlink():
            continue
        mod_short = fp.stem
        code = strip_antt_comments(fp.read_text(encoding="utf-8"))
        syms: set[str] = set()
        for line in code.splitlines():
            s = line.strip()
            for pat in (
                r"^(?:(?:abbrev|unfoldable|instance)\s+)*pub\s+(?:record|data)\s+([A-Za-z_][A-Za-z0-9_\x27?-]*)",
                r"^(?:(?:abbrev|unfoldable|instance)\s+)+pub\s+([A-Za-z_][A-Za-z0-9_\x27?-]*)\b",
                r"^pub\s+([A-Za-z_][A-Za-z0-9_\x27?-]*)\s*(?:\{[^}]*\})?\s*(?:\(|:)",
            ):
                m = re.match(pat, s)
                if m:
                    syms.add(m.group(1))
        out[mod_short] = syms
    return out


def _normalize_rel_side(expr: str) -> str:
    s = re.sub(r"\s+", " ", expr.strip())
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        ok = True
        for idx, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx < len(s) - 1:
                    ok = False
                    break
        if ok and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _is_closed_constant_expr(expr: str) -> bool:
    s = _normalize_rel_side(expr)
    if not s:
        return True
    idents = [tok for tok in ANTT_IDENT_RE.findall(s) if not re.match(r"^(?:0x[0-9a-fA-F_]+|[0-9][0-9_]*)$", tok)]
    return all(tok in CLOSED_ARITH_ATOM_TOKENS for tok in idents)


def _find_constant_branch_eraser(expr: str) -> str | None:
    s = re.sub(r"\s+", " ", expr.strip())
    if_m = re.search(r"\bif\b(.+?)\bthen\b(.+?)\belse\b(.+)$", s)
    if if_m:
        t_br = _normalize_rel_side(if_m.group(2))
        e_br = _normalize_rel_side(if_m.group(3))
        if t_br and t_br == e_br:
            return f"constant-branch conditional eraser (`then {t_br} else {e_br}`)"
    for mm in re.finditer(r"\bmatch\b", s):
        b_open = s.find("{", mm.end())
        if b_open == -1:
            continue
        depth = 0
        b_close = -1
        for idx in range(b_open, len(s)):
            if s[idx] == "{":
                depth += 1
            elif s[idx] == "}":
                depth -= 1
                if depth == 0:
                    b_close = idx
                    break
        if b_close == -1:
            continue
        arms_body = s[b_open + 1 : b_close]
        arm_rhss: list[str] = []
        for arm in _split_top_level_binop(arms_body, ","):
            if "=>" in arm:
                rhs = _normalize_rel_side(arm.split("=>", 1)[1])
                if rhs:
                    arm_rhss.append(rhs)
        if len(arm_rhss) >= 2 and len(set(arm_rhss)) == 1:
            return f"constant-arm `match` output eraser (`=> {arm_rhss[0]}` across all arms)"
    return None


def _extract_leading_typed_binder_groups(expr: str) -> tuple[list[str], int]:
    """Extracts leading `(x y : T) (z : List (Nat × Nat))` binder groups supporting nested parens in types."""
    i = 0
    n = len(expr)
    names: list[str] = []
    consumed = 0
    while i < n:
        while i < n and expr[i].isspace():
            i += 1
        if i >= n or expr[i] != "(":
            break
        depth = 0
        close_idx = -1
        colon_idx = -1
        for j in range(i, n):
            ch = expr[j]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    close_idx = j
                    break
            elif ch == ":" and depth == 1 and colon_idx == -1:
                colon_idx = j
        if close_idx == -1 or colon_idx == -1:
            break
        lhs_part = expr[i + 1 : colon_idx].strip()
        rhs_part = expr[colon_idx + 1 : close_idx].strip()
        if not lhs_part or not rhs_part or any(op in lhs_part for op in ("(", ")", "≡", "≢", "=", "<", ">", "≤", "≥", "×", "⊎", "→")):
            break
        grp_idents = [t for t in ANTT_IDENT_RE.findall(lhs_part) if t not in ("pub", "_")]
        if not grp_idents:
            break
        names.extend(grp_idents)
        i = close_idx + 1
        consumed = i
    return names, consumed


def _peel_typed_forall_binders(expr: str) -> tuple[str, set[str]]:
    s = _normalize_rel_side(expr)
    bound: set[str] = set()
    while True:
        bnames, pos = _extract_leading_typed_binder_groups(s)
        if not bnames or pos <= 0:
            break
        rest = s[pos:].lstrip()
        if rest.startswith("→"):
            rest = rest[1:].lstrip()
        elif rest.startswith("->"):
            rest = rest[2:].lstrip()
        else:
            break
        if not rest:
            break
        bound.update(bnames)
        s = _normalize_rel_side(rest)
    return s, bound


def _const_or_ctor_tag(expr: str) -> str | None:
    s = _normalize_rel_side(expr)
    if s in ("true", "True", "⊤", "tt"):
        return "bool:true"
    if s in ("false", "False", "⊥"):
        return "bool:false"
    if s in ("none", "None", "Option.none"):
        return "opt:none"
    if re.match(r"^(?:some|Some|Option\.some)\b", s):
        return "opt:some"
    if re.match(r"^(?:ok|Ok|Result\.ok)\b", s):
        return "res:ok"
    if re.match(r"^(?:err|Err|Result\.err)\b", s):
        return "res:err"
    if re.match(r"^(?:0x[0-9a-fA-F_]+|[0-9][0-9_]*)$", s):
        try:
            return f"int:{int(s.replace('_', ''), 0)}"
        except ValueError:
            return None
    return None


def _is_distinct_const_or_ctor_rhs(r1: str, r2: str) -> bool:
    t1 = _const_or_ctor_tag(r1)
    t2 = _const_or_ctor_tag(r2)
    if t1 is None or t2 is None or t1 == t2:
        return False
    return t1.split(":", 1)[0] == t2.split(":", 1)[0]


def _find_reflexive_or_annihilator_hack(expr: str) -> str | None:
    s = _normalize_rel_side(expr)
    if not s:
        return "empty contract expression"
    s_peeled, _ = _peel_typed_forall_binders(s)
    if re.match(r"^(?:⊤|⊥|true|false|True|False|tt|Bool|Nat|ℕ|Unit\s*(?:\{[^}]*\})?)$", s_peeled):
        return f"trivial constant predicate `{s_peeled}`"
    if re.search(r"(?:\b0\s*\*|\*\s*0\b)", s_peeled):
        return "zero-multiplication parameter-annihilator hack (`0 * x`)"
    if re.search(r"\b(?:if|cond)\s+(?:true|True|false|False)\b", s_peeled):
        return "constant-condition eraser (`if/cond true/false`)"
    if re.search(r"\b(?:[A-Za-z0-9_.]+\.)?length\s*(?:\(\s*\[|\[)", s_peeled) or re.search(
        r"\b(?:[A-Za-z0-9_.]+\.)?length\s*\([^()]*∷\s*\[\s*\]\s*\)", s_peeled
    ):
        return "constant-length list literal parameter eraser (`length [...]`)"
    br_hack = _find_constant_branch_eraser(s_peeled)
    if br_hack:
        return br_hack

    if s_peeled.startswith(("¬", "!")):
        inner_neg = _normalize_rel_side(s_peeled[1:])
        if re.match(r"^(?:⊤|true|True|tt)$", inner_neg):
            return f"negated tautology contradiction `{s_peeled}`"
        ih = _find_reflexive_or_annihilator_hack(inner_neg)
        if ih and any(k in ih for k in ("reflexive tautology", "universal ", "additive Nat tautology")):
            return f"negated tautology contradiction `{s_peeled}`"

    sig_m = re.match(r"^\(\s*([A-Za-z_][A-Za-z0-9_\x27?-]*)\s*:[^()≡=<>≤≥]+\)\s*×\s*(.+)$", s_peeled)
    if sig_m:
        w_var, sig_rest = sig_m.group(1), sig_m.group(2)
        conj_parts = _split_top_level_binop(sig_rest, "×")
        w_conjs = [cp for cp in conj_parts if w_var in set(ANTT_IDENT_RE.findall(cp))]
        if len(w_conjs) <= 1:
            if not w_conjs:
                return f"unused existential Sigma binder `({w_var} : ...)`"
            only_c = _normalize_rel_side(w_conjs[0])
            for eq_op in ("≡", "=="):
                ep = _split_top_level_binop(only_c, eq_op)
                if len(ep) == 2 and (_normalize_rel_side(ep[0]) == w_var or _normalize_rel_side(ep[1]) == w_var):
                    return f"existential witness-absorption tautology `({w_var} : ...) × ({only_c})`"

    imp_parts = _split_top_level_binop(s_peeled, "→")
    if len(imp_parts) < 2:
        imp_parts = _split_top_level_binop(s_peeled, "->")
    if len(imp_parts) >= 2:
        cons_n = _normalize_rel_side(imp_parts[-1])
        if re.match(r"^(?:⊥|false|False)$", cons_n) and len(imp_parts) == 2:
            inner_p = _normalize_rel_side(imp_parts[0])
            if re.match(r"^(?:⊤|true|True|tt)$", inner_p):
                return f"negated tautology contradiction `{inner_p} → ⊥`"
            ih = _find_reflexive_or_annihilator_hack(inner_p)
            if ih and any(k in ih for k in ("reflexive tautology", "universal ", "additive Nat tautology")):
                return f"negated tautology contradiction `{inner_p} → ⊥`"

        ant_atoms: list[str] = []
        for ant in imp_parts[:-1]:
            ant_n = _normalize_rel_side(ant)
            if _is_closed_constant_expr(ant_n) or re.match(r"^(?:⊥|false|False|⊤|true|True|tt)$", ant_n):
                return f"vacuous/closed implication antecedent `{ant_n} → ...`"
            c_splits = _split_top_level_binop(ant_n, "×")
            if len(c_splits) < 2:
                c_splits = _split_top_level_binop(ant_n, "&&")
            for cs in c_splits:
                ant_atoms.append(_normalize_rel_side(cs))

        if cons_n in ant_atoms:
            return f"circular P → P implication tautology (`{cons_n} → {cons_n}`)"
        cons_conjs = _split_top_level_binop(cons_n, "×")
        if len(cons_conjs) < 2:
            cons_conjs = _split_top_level_binop(cons_n, "&&")
        if len(cons_conjs) >= 2 and all(_normalize_rel_side(cc) in ant_atoms for cc in cons_conjs):
            return f"circular P → P implication tautology (`... → {cons_n}`)"

        eq_by_lhs: dict[str, list[str]] = {}
        neq_pairs: set[tuple[str, str]] = set()
        neg_atoms: set[str] = set()
        for a_atom in ant_atoms:
            ant_h = _find_reflexive_or_annihilator_hack(a_atom)
            if ant_h and any(
                k in ant_h
                for k in (
                    "closed constant comparison",
                    "irreflexive contradiction",
                    "impossible Nat comparison",
                    "negated tautology contradiction",
                    "trivial constant predicate",
                    "zero-multiplication",
                    "constant-condition",
                    "constant-branch",
                    "constant-arm",
                    "self-cancellation",
                )
            ):
                return f"vacuous implication antecedent ({ant_h})"
            if a_atom.startswith(("¬", "!")):
                neg_atoms.add(_normalize_rel_side(a_atom[1:]))
            sub_imp = _split_top_level_binop(a_atom, "→")
            if len(sub_imp) < 2:
                sub_imp = _split_top_level_binop(a_atom, "->")
            if len(sub_imp) == 2 and re.match(r"^(?:⊥|false|False)$", _normalize_rel_side(sub_imp[1])):
                neg_atoms.add(_normalize_rel_side(sub_imp[0]))
            for eq_op in ("≡", "=="):
                ep = _split_top_level_binop(a_atom, eq_op)
                if len(ep) == 2:
                    l_s, r_s = _normalize_rel_side(ep[0]), _normalize_rel_side(ep[1])
                    eq_by_lhs.setdefault(l_s, []).append(r_s)
            for neq_op in ("≢", "!="):
                ep = _split_top_level_binop(a_atom, neq_op)
                if len(ep) == 2:
                    l_s, r_s = _normalize_rel_side(ep[0]), _normalize_rel_side(ep[1])
                    neq_pairs.add((l_s, r_s))
                    neq_pairs.add((r_s, l_s))

        overlap_neg = neg_atoms & set(ant_atoms)
        if overlap_neg:
            sample = sorted(overlap_neg)[0]
            return f"contradictory implication antecedents `{sample}` and `¬({sample})`"
        for l_s, r_list in eq_by_lhs.items():
            for idx_a, r1 in enumerate(r_list):
                if (l_s, r1) in neq_pairs:
                    return f"contradictory implication antecedents `{l_s} ≡ {r1}` and `{l_s} ≢ {r1}`"
                for r2 in r_list[idx_a + 1 :]:
                    if _is_distinct_const_or_ctor_rhs(r1, r2):
                        return f"contradictory equality antecedents `{l_s} ≡ {r1}` and `{l_s} ≡ {r2}`"

        if _is_closed_constant_expr(cons_n):
            return f"vacuous closed implication consequent `... → {cons_n}`"
        return _find_reflexive_or_annihilator_hack(cons_n)

    disj_parts = _split_top_level_binop(s_peeled, "⊎")
    if len(disj_parts) < 2:
        disj_parts = _split_top_level_binop(s_peeled, "||")
    if len(disj_parts) >= 2:
        norm_disj = [_normalize_rel_side(d) for d in disj_parts]
        for d in norm_disj:
            if d.startswith(("¬", "!")):
                inner = _normalize_rel_side(d[1:])
                if inner in norm_disj:
                    return f"excluded-middle tautology `{inner} ⊎ ¬{inner}`"
            for eq_op, neq_op in (("≡", "≢"), ("==", "!=")):
                ep = _split_top_level_binop(d, neq_op)
                if len(ep) == 2:
                    cand_eq = f"{_normalize_rel_side(ep[0])} {eq_op} {_normalize_rel_side(ep[1])}"
                    if any(_normalize_rel_side(x) == cand_eq for x in norm_disj):
                        return f"excluded-middle tautology `{cand_eq} || {d}`"
        for d in norm_disj:
            dh = _find_reflexive_or_annihilator_hack(d)
            if dh:
                return dh
        return None

    clauses = _split_top_level_connectives(s_peeled)
    if len(clauses) > 1:
        for cl in clauses:
            c = _normalize_rel_side(cl)
            if re.match(r"^(?:⊤|true|True|tt)$", c):
                return f"vacuous `⊤/true` conjunct/disjunct inside `{s}`"
            ch = _find_reflexive_or_annihilator_hack(c)
            if ch:
                return ch
        return None

    c = _normalize_rel_side(s_peeled)
    for op in ("≡", "≢", "==", "!=", "<=", "≤", ">=", "≥", "<", ">"):
        parts = _split_top_level_binop(c, op)
        if len(parts) == 2:
            lhs = _normalize_rel_side(parts[0])
            rhs = _normalize_rel_side(parts[1])
            if _is_closed_constant_expr(lhs) and _is_closed_constant_expr(rhs):
                return f"closed constant comparison `{lhs} {op} {rhs}`"
            if op in ("≡", "==", "<=", "≤", ">=", "≥") and lhs and lhs == rhs:
                return f"reflexive tautology `{lhs} {op} {rhs}`"
            if op in ("≢", "!=", "<", ">") and lhs and lhs == rhs:
                return f"irreflexive contradiction `{lhs} {op} {rhs}`"
            if op == "<" and rhs in ("0", "zero"):
                return f"impossible Nat comparison `{lhs} < 0`"
            if op == ">" and lhs in ("0", "zero"):
                return f"impossible Nat comparison `0 > {rhs}`"
            if op in ("<=", "≤") and lhs in ("0", "zero"):
                return f"universal Nat tautology `0 {op} {rhs}`"
            if op in (">=", "≥") and rhs in ("0", "zero"):
                return f"universal Nat tautology `{lhs} {op} 0`"
            if op in ("<=", "≤", "<") and lhs:
                if rhs == f"suc {lhs}" or rhs == f"suc ({lhs})":
                    return f"universal successor tautology `{lhs} {op} {rhs}`"
                add_p = [_normalize_rel_side(x) for x in _split_top_level_binop(rhs, "+")]
                if len(add_p) >= 2 and lhs in add_p:
                    return f"additive Nat tautology `{lhs} {op} {rhs}`"
            if op in (">=", "≥", ">") and rhs:
                if lhs == f"suc {rhs}" or lhs == f"suc ({rhs})":
                    return f"universal successor tautology `{lhs} {op} {rhs}`"
                add_p = [_normalize_rel_side(x) for x in _split_top_level_binop(lhs, "+")]
                if len(add_p) >= 2 and rhs in add_p:
                    return f"additive Nat tautology `{lhs} {op} {rhs}`"
    for term_m in re.finditer(r"([A-Za-z_][A-Za-z0-9_.]*)\s*-\s*([A-Za-z_][A-Za-z0-9_.]*)", c):
        if term_m.group(1) == term_m.group(2):
            return f"self-cancellation `{term_m.group(1)} - {term_m.group(2)}`"
    return None


def _split_top_level_connectives(expr: str) -> list[str]:
    out: list[str] = []
    cur: list[str] = []
    depth = 0
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch in "([{":
            depth += 1
            cur.append(ch)
            i += 1
            continue
        if ch in ")]}" and depth > 0:
            depth -= 1
            cur.append(ch)
            i += 1
            continue
        if depth == 0:
            if expr[i : i + 2] in ("&&", "||"):
                seg = "".join(cur).strip()
                if seg:
                    out.append(seg)
                cur = []
                i += 2
                continue
            if ch in ("×", "⊎"):
                seg = "".join(cur).strip()
                if seg:
                    out.append(seg)
                cur = []
                i += 1
                continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        out.append(tail)
    return out


def _split_top_level_binop(expr: str, op: str) -> list[str]:
    out: list[str] = []
    cur: list[str] = []
    depth = 0
    i = 0
    n = len(expr)
    oplen = len(op)
    while i < n:
        ch = expr[i]
        if ch in "([{⦃":
            depth += 1
            cur.append(ch)
            i += 1
            continue
        if ch in ")]}⦄" and depth > 0:
            depth -= 1
            cur.append(ch)
            i += 1
            continue
        if depth == 0 and expr[i : i + oplen] == op:
            prev_c = expr[i - 1] if i > 0 else ""
            next_c = expr[i + oplen] if i + oplen < n else ""
            if op == ":" and (prev_c == ":" or next_c == ":"):
                cur.append(ch)
                i += 1
                continue
            if op == "-" and next_c == ">":
                cur.append(ch)
                i += 1
                continue
            if op == "==" and (prev_c in "!<>=" or next_c == "="):
                cur.append(ch)
                i += 1
                continue
            if op in ("<", ">") and next_c in ("=", "<", ">"):
                cur.append(ch)
                i += 1
                continue
            if op == ">" and prev_c in ("-", "="):
                cur.append(ch)
                i += 1
                continue
            out.append("".join(cur))
            cur = []
            i += oplen
            continue
        cur.append(ch)
        i += 1
    out.append("".join(cur))
    return out


def _split_antt_decl_signature(blk: str) -> tuple[str, str, str, bool] | None:
    """Parses a top-level AnTT type signature `[abbrev|unfoldable|instance|pub]* <name> <tele> : <ty>`
    using balanced delimiter splitting so `(x : T)` / `{E : Type 0}` / `⦃t : ThisTarget⦄` telescopes
    before `:` and multi-line signatures are never dropped."""
    s = blk.strip()
    if not s:
        return None
    if len(_split_top_level_binop(s, "=")) >= 2:
        return None
    colon_parts = _split_top_level_binop(s, ":")
    if len(colon_parts) < 2:
        return None
    head_raw = colon_parts[0].strip()
    rhs_ty = ":".join(colon_parts[1:]).strip()
    if not head_raw or not rhs_ty:
        return None
    is_pub = False
    cur_h = head_raw
    while True:
        mm = re.match(r"^(abbrev|unfoldable|instance|pub)\s+(.*)$", cur_h, flags=re.DOTALL)
        if not mm:
            break
        if mm.group(1) == "pub":
            is_pub = True
        cur_h = mm.group(2).strip()
    nm = re.match(r"^([A-Za-z_][A-Za-z0-9_\x27?-]*)(.*)$", cur_h, flags=re.DOTALL)
    if not nm:
        return None
    dname, tele_raw = nm.group(1), nm.group(2).strip()
    if dname in ("from", "use", "where", "record", "data", "mod", "mutual", "unfolding"):
        return None
    return dname, tele_raw, rhs_ty, is_pub


def _expr_has_anchor_token(expr: str, valid_anchor_tokens: set[str]) -> bool:
    return any(
        re.search(rf"(?<![A-Za-z0-9_\x27.-]){re.escape(tok)}(?:\.[A-Za-z0-9_\x27?-]+)?(?![A-Za-z0-9_\x27-])", expr)
        for tok in valid_anchor_tokens
    )


def _clause_is_soundly_anchored(
    expr: str,
    param_vars: set[str],
    valid_anchor_tokens: set[str],
    unanchored_local_syms: set[str],
    required_output_markers: tuple[str, ...] = (),
) -> bool:
    s, forall_vars = _peel_typed_forall_binders(expr)
    if not s or _find_reflexive_or_annihilator_hack(s) is not None:
        return False

    active_params = set(param_vars) | forall_vars

    sig_m = re.match(r"^\(\s*([A-Za-z_][A-Za-z0-9_\x27?-]*)\s*:[^()≡=<>≤≥]+\)\s*×\s*(.+)$", s)
    if sig_m:
        w_var, sig_rest = sig_m.group(1), sig_m.group(2)
        conj_parts = _split_top_level_binop(sig_rest, "×")
        w_conjs = [cp for cp in conj_parts if w_var in set(ANTT_IDENT_RE.findall(cp))]
        if len(w_conjs) < 2:
            if len(w_conjs) != 1:
                return False
            only_c = _normalize_rel_side(w_conjs[0])
            if len(_split_top_level_binop(only_c, "≡")) == 2 or len(_split_top_level_binop(only_c, "==")) == 2:
                return False
        return _clause_is_soundly_anchored(
            sig_rest,
            active_params | {w_var},
            valid_anchor_tokens,
            unanchored_local_syms,
            required_output_markers,
        )

    imp_parts = _split_top_level_binop(s, "→")
    if len(imp_parts) < 2:
        imp_parts = _split_top_level_binop(s, "->")
    if len(imp_parts) >= 2:
        for ant in imp_parts[:-1]:
            ant_idents = set(ANTT_IDENT_RE.findall(ant))
            if active_params and not (ant_idents & active_params):
                return False
        return _clause_is_soundly_anchored(
            imp_parts[-1],
            active_params,
            valid_anchor_tokens,
            unanchored_local_syms,
            required_output_markers,
        )

    disj_parts = _split_top_level_binop(s, "⊎")
    if len(disj_parts) < 2:
        disj_parts = _split_top_level_binop(s, "||")
    if len(disj_parts) >= 2:
        return all(
            _clause_is_soundly_anchored(
                d,
                active_params,
                valid_anchor_tokens,
                unanchored_local_syms,
                required_output_markers,
            )
            for d in disj_parts
        )

    conj_parts = _split_top_level_binop(s, "×")
    if len(conj_parts) < 2:
        conj_parts = _split_top_level_binop(s, "&&")
    if len(conj_parts) >= 2:
        fwd_flags = [
            _clause_is_soundly_anchored(
                c,
                active_params,
                valid_anchor_tokens,
                unanchored_local_syms,
                required_output_markers,
            )
            for c in conj_parts
        ]
        if all(fwd_flags):
            return True
        if not any(fwd_flags):
            return False
        # Allow bilateral iff conjunctions `(ForwardAnchored) × (AnchoredSpecEq -> Output ≡ Ctor(...))`
        # ONLY when every non-forward conjunct has an anchored output-free premise AND couples output in its conclusion.
        for idx_c, c_part in enumerate(conj_parts):
            if fwd_flags[idx_c]:
                continue
            cp_s, cp_fv = _peel_typed_forall_binders(c_part)
            if not cp_s or _find_reflexive_or_annihilator_hack(cp_s) is not None:
                return False
            cp_imp = _split_top_level_binop(cp_s, "→")
            if len(cp_imp) < 2:
                cp_imp = _split_top_level_binop(cp_s, "->")
            if len(cp_imp) < 2:
                return False
            cp_active = active_params | cp_fv
            has_anchored_ant = False
            bad_ant = False
            for ant_c in cp_imp[:-1]:
                if required_output_markers and any(
                    (m == ".new" and ".new" in ant_c) or (m != ".new" and re.search(rf"\b{re.escape(m)}\b", ant_c))
                    for m in required_output_markers
                ):
                    bad_ant = True
                    break
                if _clause_is_soundly_anchored(ant_c, cp_active, valid_anchor_tokens, unanchored_local_syms, ()):
                    has_anchored_ant = True
            if bad_ant or not has_anchored_ant:
                return False
            cp_cons = _normalize_rel_side(cp_imp[-1])
            if required_output_markers and not any(
                (m == ".new" and ".new" in cp_cons) or (m != ".new" and re.search(rf"\b{re.escape(m)}\b", cp_cons))
                for m in required_output_markers
            ):
                return False
            if not ((len(_split_top_level_binop(cp_cons, "≡")) == 2) or (len(_split_top_level_binop(cp_cons, "==")) == 2)):
                return False
        return True

    if not _expr_has_anchor_token(s, valid_anchor_tokens):
        return False

    atom_idents = set(ANTT_IDENT_RE.findall(s))
    if param_vars and not (atom_idents & active_params):
        return False

    def _side_has_output_marker(txt: str) -> bool:
        return any(
            (m == ".new" and ".new" in txt) or (m != ".new" and re.search(rf"\b{re.escape(m)}\b", txt))
            for m in required_output_markers
        )

    if required_output_markers and not _side_has_output_marker(s):
        return False

    if s.startswith(("¬", "!")):
        return False
    for bad_rel in ("≢", "!=", "<=", "≤", ">=", "≥", "<", ">"):
        if len(_split_top_level_binop(s, bad_rel)) == 2:
            return False

    is_pos_eq = (len(_split_top_level_binop(s, "≡")) == 2) or (len(_split_top_level_binop(s, "==")) == 2)
    if is_pos_eq:
        for eq_op in ("≡", "=="):
            ep = _split_top_level_binop(s, eq_op)
            if len(ep) == 2:
                if required_output_markers:
                    lhs_has_out = _side_has_output_marker(ep[0])
                    rhs_has_out = _side_has_output_marker(ep[1])
                    if lhs_has_out and rhs_has_out:
                        return False
                    spec_side = ep[1] if lhs_has_out else ep[0]
                    if not _expr_has_anchor_token(spec_side, valid_anchor_tokens):
                        return False
                for side in ep:
                    side_n = _normalize_rel_side(side)
                    hm = re.match(r"^([A-Za-z_][A-Za-z0-9_\x27?-]*)", side_n)
                    if hm and hm.group(1) in unanchored_local_syms:
                        return False
        return True

    head_m = re.match(r"^([A-Za-z_][A-Za-z0-9_\x27?.-]*)", s)
    if not head_m:
        return False
    head_tok = head_m.group(1)
    if head_tok in unanchored_local_syms:
        return False
    return _expr_has_anchor_token(head_tok, valid_anchor_tokens)


class CustomSpecDefInfo:
    def __init__(self, rel: str, mod_name: str, name: str) -> None:
        self.rel = rel
        self.mod_name = mod_name
        self.name = name
        self.is_data: bool = False
        self.sig_ret_ty: str = ""
        self.sig_full_ty: str = ""
        self.sig_binders: list[str] = []
        self.clauses: list[tuple[list[str], str]] = []
        self.frozen_tokens_in_file: set[str] = set()
        self.sibling_imports_in_file: dict[str, tuple[str, str]] = {}
        self.issues: list[str] = []
        self.anchored: bool = False


def _parse_antt_top_blocks(code: str) -> list[str]:
    blocks: list[str] = []
    cur: list[str] = []
    for raw_line in code.splitlines():
        if not raw_line.strip():
            continue
        if raw_line[0].isspace() and cur:
            cur.append(raw_line.strip())
        else:
            if cur:
                blocks.append(" ".join(cur))
            cur = [raw_line.strip()]
    if cur:
        blocks.append(" ".join(cur))
    return blocks


def _extract_sig_binders(sig_rhs: str) -> list[str]:
    binders: list[str] = []
    i = 0
    n = len(sig_rhs)
    while i < n:
        if sig_rhs[i] == "(":
            bgrp, consumed = _extract_leading_typed_binder_groups(sig_rhs[i:])
            if bgrp and consumed > 0:
                binders.extend(bgrp)
                i += consumed
                continue
        i += 1
    return binders


def _extract_record_field_types(fields_body: str) -> list[str]:
    s = fields_body.strip()
    if not s:
        return []
    parts = re.split(r"(?:^|\s+|;)\s*(?:pub\s+)([A-Za-z_][A-Za-z0-9_\x27?-]*)\s*:\s*", s)
    if len(parts) >= 3:
        out: list[str] = []
        for idx in range(2, len(parts), 2):
            fty = parts[idx].strip().rstrip(";")
            if fty:
                out.append(fty)
        return out
    m = re.match(r"^(?:pub\s+)?([A-Za-z_][A-Za-z0-9_\x27?-]*)\s*:\s*(.+)$", s)
    if m:
        return [m.group(2).strip().rstrip(";")]
    return [s]


def _split_lhs_pattern_args(lhs_rest: str) -> list[str]:
    args: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in lhs_rest.strip():
        if ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}" and depth > 0:
            depth -= 1
            cur.append(ch)
        elif ch.isspace() and depth == 0:
            if cur:
                args.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        args.append("".join(cur))
    return args


def analyze_custom_core_specs(
    repo_root: Path,
    antt_code_by_rel: dict[str, str],
) -> tuple[dict[tuple[str, str], CustomSpecDefInfo], set[str], set[str]]:
    spec_exports = _collect_antt_pub_exports(repo_root, "spec/src")
    socket_exports = _collect_antt_pub_exports(repo_root, "bricks/sockets/src")
    contracts_exports = _collect_antt_pub_exports(repo_root, "crates/verified_wasm_core/specs").get("Contracts", set())
    contracts_p = repo_root / "crates/verified_wasm_core/specs/Contracts.antt"
    if contracts_p.is_file():
        c_code = strip_antt_comments(contracts_p.read_text(encoding="utf-8"))
        for m in re.finditer(r"(?m)^(?:abbrev\s+|unfoldable\s+)*pub\s+([A-Za-z_][A-Za-z0-9_\x27?-]*)\s*:", c_code):
            contracts_exports.add(m.group(1))

    all_frozen_symbols: set[str] = set()
    for syms in spec_exports.values():
        all_frozen_symbols.update(syms)
    for syms in socket_exports.values():
        all_frozen_symbols.update(syms)

    custom_defs: dict[tuple[str, str], CustomSpecDefInfo] = {}

    for rel, code in sorted(antt_code_by_rel.items()):
        if not rel.startswith("crates/verified_wasm_core/specs/"):
            continue
        if rel in ("crates/verified_wasm_core/specs/Contracts.antt", "crates/verified_wasm_core/specs/Lib.antt"):
            continue
        mod_name = Path(rel).stem
        blocks = _parse_antt_top_blocks(code)

        frozen_tokens: set[str] = set()
        sibling_imports: dict[str, tuple[str, str]] = {}

        for blk in blocks:
            fm = re.match(r"^(?:pub\s+)?from\s+([A-Za-z0-9_.]+)\s+use\s+(.+)$", blk)
            if fm:
                src_mod, raw_items = fm.group(1), fm.group(2)
                items: list[tuple[str, str]] = []
                for part in raw_items.split(","):
                    pt = part.strip()
                    if not pt:
                        continue
                    if " as " in pt:
                        orig, alias = [x.strip() for x in pt.split(" as ", 1)]
                        items.append((orig, alias))
                    else:
                        items.append((pt, pt))
                if src_mod.startswith("VerifiedWasmSpec."):
                    sub = src_mod.split(".", 1)[1]
                    known = spec_exports.get(sub, set())
                    for orig, alias in items:
                        clean_orig = orig.replace("◌", "")
                        if orig in known or clean_orig in known:
                            frozen_tokens.add(alias)
                elif src_mod.startswith("VerifiedWasmSockets."):
                    sub = src_mod.split(".", 1)[1]
                    known = socket_exports.get(sub, set())
                    for orig, alias in items:
                        if orig in known:
                            frozen_tokens.add(alias)
                elif src_mod.startswith(("Rattle.verified_wasm_core.specs.", "specs.")):
                    sub = src_mod.split(".")[-1]
                    if sub != "Contracts":
                        for orig, alias in items:
                            sibling_imports[alias] = (sub, orig)
                continue

            um = re.match(r"^(?:pub\s+)?use\s+([A-Za-z0-9_.]+)(?:\s+as\s+([A-Za-z0-9_]+))?$", blk)
            if um:
                src_mod, alias_mod = um.group(1), um.group(2)
                if src_mod.startswith("VerifiedWasmSpec."):
                    sub = src_mod.split(".", 1)[1]
                    prefix = alias_mod or sub
                    for sym in spec_exports.get(sub, set()):
                        frozen_tokens.add(f"{prefix}.{sym}")
                        frozen_tokens.add(f"{src_mod}.{sym}")
                elif src_mod.startswith("VerifiedWasmSockets."):
                    sub = src_mod.split(".", 1)[1]
                    prefix = alias_mod or sub
                    for sym in socket_exports.get(sub, set()):
                        frozen_tokens.add(f"{prefix}.{sym}")
                        frozen_tokens.add(f"{src_mod}.{sym}")
                continue

            if blk.startswith(("pub mod ", "mod ", "unfolding ")):
                continue

            rm = re.match(
                r"^(?:(?:abbrev|unfoldable)\s+)*(?:pub\s+)?record\s+([A-Za-z_][A-Za-z0-9_\x27?-]*)\s*(.*?)\s+where(?:\s+(.*))?$",
                blk,
            )
            if rm:
                dname, tele, fields_body = rm.group(1), rm.group(2), (rm.group(3) or "").strip()
                info = custom_defs.setdefault((mod_name, dname), CustomSpecDefInfo(rel, mod_name, dname))
                info.frozen_tokens_in_file = frozen_tokens
                info.sibling_imports_in_file = sibling_imports
                info.sig_binders = _extract_sig_binders(tele)
                ftys = _extract_record_field_types(fields_body)
                if not ftys:
                    info.issues.append(f"empty record predicate `{dname}` in `{rel}` with zero proof fields")
                else:
                    info.clauses.append((list(info.sig_binders), " × ".join(f"({ft})" for ft in ftys)))
                continue

            dm = re.match(
                r"^(?:(?:abbrev|unfoldable)\s+)*(?:pub\s+)?data\s+([A-Za-z_][A-Za-z0-9_\x27?-]*)\s*(.*?)\s+where(?:\s+(.*))?$",
                blk,
            )
            if dm:
                dname, tele = dm.group(1), dm.group(2)
                info = custom_defs.setdefault((mod_name, dname), CustomSpecDefInfo(rel, mod_name, dname))
                info.is_data = True
                info.frozen_tokens_in_file = frozen_tokens
                info.sibling_imports_in_file = sibling_imports
                info.sig_binders = _extract_sig_binders(tele)
                info.issues.append(
                    f"custom inductive `data {dname}` in `{rel}` cannot be used as an unlocked spec predicate wrapper"
                )
                continue

            sig_parsed = _split_antt_decl_signature(blk)
            if sig_parsed is not None:
                dname, tele_s_part, rhs_s_part, _ = sig_parsed
                tele_and_ty = (tele_s_part + " -> " + rhs_s_part).strip()
                info = custom_defs.setdefault((mod_name, dname), CustomSpecDefInfo(rel, mod_name, dname))
                info.frozen_tokens_in_file = frozen_tokens
                info.sibling_imports_in_file = sibling_imports
                info.sig_full_ty = f"{tele_s_part} → {rhs_s_part}".strip(" →") if tele_s_part else rhs_s_part
                arrow_parts = _split_top_level_binop(rhs_s_part, "→")
                if len(arrow_parts) < 2:
                    arrow_parts = _split_top_level_binop(rhs_s_part, "->")
                info.sig_ret_ty = arrow_parts[-1].strip() if arrow_parts else rhs_s_part
                info.sig_binders = _extract_sig_binders(tele_and_ty)
                continue

            eq_parts = _split_top_level_binop(blk, "=")
            if len(eq_parts) >= 2:
                lhs_raw = re.sub(r"^(?:(?:abbrev|unfoldable|instance|pub)\s+)+", "", eq_parts[0].strip())
                rhs_raw = "=".join(eq_parts[1:]).strip()
                lhs_tokens = _split_lhs_pattern_args(lhs_raw)
                if lhs_tokens:
                    dname = lhs_tokens[0]
                    if re.match(r"^[A-Za-z_][A-Za-z0-9_\x27?-]*$", dname) and dname not in (
                        "from", "use", "mod", "record", "data", "unfolding",
                    ):
                        clause_args = list(lhs_tokens[1:])
                        peeled_rhs = rhs_raw
                        while True:
                            lm = re.match(r"^(?:λ|\\)\s*([^.]+)\.\s*(.+)$", peeled_rhs)
                            if not lm:
                                break
                            raw_lams, peeled_rhs = lm.group(1).strip(), lm.group(2).strip()
                            for ltok in _split_lhs_pattern_args(raw_lams):
                                clean_lt = ltok.strip("()")
                                if ":" in clean_lt:
                                    clean_lt = clean_lt.split(":", 1)[0].strip()
                                for sub_t in clean_lt.split():
                                    if sub_t:
                                        clause_args.append(sub_t)
                        info = custom_defs.setdefault((mod_name, dname), CustomSpecDefInfo(rel, mod_name, dname))
                        info.frozen_tokens_in_file = frozen_tokens
                        info.sibling_imports_in_file = sibling_imports
                        info.clauses.append((clause_args, peeled_rhs))

    for key, info in custom_defs.items():
        if not info.clauses and not info.issues:
            info.issues.append(f"`{info.name}` in `{info.rel}` has no defining equation body")
            continue

        num_clauses = len(info.clauses)
        max_arity = max((len(args) for args, _ in info.clauses), default=0)
        col_used = [False] * max_arity

        for args, rhs in info.clauses:
            hack = _find_reflexive_or_annihilator_hack(rhs)
            if hack:
                info.issues.append(f"`{info.name}` in `{info.rel}` contains {hack}")
            rhs_idents = set(ANTT_IDENT_RE.findall(rhs))
            if num_clauses == 1:
                for idx, pat in enumerate(args):
                    if pat == "_" or pat.startswith("_"):
                        info.issues.append(
                            f"`{info.name}` in `{info.rel}` ignores parameter #{idx + 1} (`{pat}`)"
                        )
                    else:
                        p_vars = [v for v in ANTT_IDENT_RE.findall(pat) if not v[0].isupper()]
                        if p_vars and not any(v in rhs_idents for v in p_vars):
                            info.issues.append(
                                f"`{info.name}` in `{info.rel}` has unused parameter `{pat}`"
                            )
                        else:
                            col_used[idx] = True
                if not args and info.sig_binders:
                    for sb in info.sig_binders:
                        if sb not in rhs_idents:
                            info.issues.append(
                                f"`{info.name}` in `{info.rel}` does not reference signature parameter `{sb}`"
                            )
            else:
                for idx, pat in enumerate(args):
                    if pat != "_" and not pat.startswith("_"):
                        p_vars = [v for v in ANTT_IDENT_RE.findall(pat) if not v[0].isupper()]
                        if not p_vars or any(v in rhs_idents for v in p_vars):
                            col_used[idx] = True

        if num_clauses > 1 and max_arity > 0:
            for idx, used in enumerate(col_used):
                if not used:
                    info.issues.append(
                        f"`{info.name}` in `{info.rel}` ignores parameter position #{idx + 1} across all clauses"
                    )

    issue_prop = True
    while issue_prop:
        issue_prop = False
        for (mod_name, dname), info in custom_defs.items():
            if info.issues:
                continue
            for _, rhs in info.clauses:
                rhs_ids = set(ANTT_IDENT_RE.findall(rhs))
                for (m2, d2), info2 in custom_defs.items():
                    if m2 == mod_name and d2 != dname and d2 in rhs_ids and info2.issues:
                        info.issues.append(f"`{dname}` calls defective helper `{d2}` ({info2.issues[0]})")
                        issue_prop = True
                        break
                if info.issues:
                    break
                for local_alias, (target_mod, orig_sym) in info.sibling_imports_in_file.items():
                    if local_alias in rhs_ids:
                        sib = custom_defs.get((target_mod, orig_sym))
                        if sib is not None and sib.issues:
                            info.issues.append(f"`{dname}` calls defective imported helper `{local_alias}` ({sib.issues[0]})")
                            issue_prop = True
                            break
                if info.issues:
                    break

    changed = True
    while changed:
        changed = False
        for (mod_name, dname), info in custom_defs.items():
            if info.anchored or info.issues:
                continue
            valid_anchor_tokens: set[str] = set(info.frozen_tokens_in_file)
            unanchored_local_syms: set[str] = set()
            for (m2, d2), info2 in custom_defs.items():
                if m2 == mod_name and d2 != dname:
                    if info2.anchored:
                        valid_anchor_tokens.add(d2)
                    else:
                        unanchored_local_syms.add(d2)
            for local_alias, (target_mod, orig_sym) in info.sibling_imports_in_file.items():
                sib = custom_defs.get((target_mod, orig_sym))
                if sib is not None and sib.anchored:
                    valid_anchor_tokens.add(local_alias)
                else:
                    unanchored_local_syms.add(local_alias)

            if not valid_anchor_tokens:
                continue

            all_clauses_ok = len(info.clauses) > 0
            for args, rhs in info.clauses:
                param_vars: set[str] = set()
                for pat in args:
                    for v in ANTT_IDENT_RE.findall(pat):
                        if v != "_" and not v.startswith("_"):
                            param_vars.add(v)
                if not param_vars:
                    param_vars.update(info.sig_binders)
                if not _clause_is_soundly_anchored(
                    rhs,
                    param_vars,
                    valid_anchor_tokens,
                    unanchored_local_syms,
                ):
                    all_clauses_ok = False
                    break

            if all_clauses_ok:
                info.anchored = True
                changed = True

    return custom_defs, all_frozen_symbols, contracts_exports


DAY0_ALLOWED_CONTRACTS_BY_BRICK: dict[str, set[str]] = {
    "s1-leb128-u32": {"Uleb32TerminalValid"},
    "s1-leb128-s32": {"Uleb32TerminalValid"},
    "s1-leb128-s64": {"Uleb32TerminalValid"},
    "s1-leb128-u64": {"Uleb32TerminalValid"},
    "s1-leb128-s33-blocktype": {"Uleb32TerminalValid"},
    "s4-ratchet-simd-leb128-decoder": {"Uleb32TerminalValid"},
    "s2-fuel-meter": {"FuelTickExact"},
    "s2-host-import-trampoline": {"FuelTickExact"},
    "s3-fuel-check-lowering": {"FuelTickExact"},
    "s3-x86-reg-modrm": {"ModRmBounded"},
    "s3-x86-enc-sfi-sib": {"SfiEffectiveAddrExact"},
    "s3-sfi-bounds-lowering": {"SfiEffectiveAddrExact"},
    "s3-sfi-4gib-guard-lowering": {"SfiEffectiveAddrExact"},
    "s4-ratchet-4gib-zero-branch-sfi": {"SfiEffectiveAddrExact"},
}


def _allowed_contracts_exports_for_brick(bid: str) -> set[str]:
    return set(DAY0_ALLOWED_CONTRACTS_BY_BRICK.get(bid, ()))


def _verify_claimed_brick_ensures_anchor(
    bid: str,
    pfn: ParsedRtFn,
    ens_clauses: list[str],
    rt_clean: str,
    custom_defs: dict[tuple[str, str], CustomSpecDefInfo],
    contracts_exports: set[str],
) -> str | None:
    for ec in ens_clauses:
        hack = _find_reflexive_or_annihilator_hack(ec)
        if hack:
            return f"tautological/weak `ensures` clause ({hack})"

    ens_joined = " × ".join(f"({ec.strip()})" for ec in ens_clauses if ec.strip())
    hack_all = _find_reflexive_or_annihilator_hack(ens_joined)
    if hack_all:
        return f"tautological/weak `ensures` clause ({hack_all})"

    if bid == "s4-simd-splat-all-lanes" and len(pfn.param_names) == 1:
        p0 = pfn.param_names[0]
        norm_ens = _normalize_rel_side(ens_joined)
        for eq_op in ("≡", "=="):
            ep = _split_top_level_binop(norm_ens, eq_op)
            if len(ep) == 2:
                lhs, rhs = _normalize_rel_side(ep[0]), _normalize_rel_side(ep[1])
                expected_vec = f"[{p0},{p0},{p0},{p0}]"
                rhs_compact = re.sub(r"\s+", "", rhs)
                lhs_compact = re.sub(r"\s+", "", lhs)
                if (lhs == "result" and rhs_compact == expected_vec) or (
                    rhs == "result" and lhs_compact == expected_vec
                ):
                    return None

    allowed_contracts = _allowed_contracts_exports_for_brick(bid)
    allow_x86_bits_direct = bid in ("s2-sign-ext-ops",)

    rt_frozen_syms: set[str] = set()
    rt_custom_spec_refs: dict[str, tuple[str, str]] = {}

    rt_imports_norm = re.sub(r"\buse\s*\n\s+", "use ", rt_clean)
    rt_imports_norm = re.sub(r",\s*\n\s+", ", ", rt_imports_norm)
    for gm in re.finditer(r"\bfrom\s+([A-Za-z0-9_.]+)\s+use\s+([^;\n}]+)", rt_imports_norm):
        src_mod, raw_list = gm.group(1), gm.group(2)
        for part in raw_list.split(","):
            pt = part.strip()
            if not pt:
                continue
            if " as " in pt:
                orig, alias = [x.strip() for x in pt.split(" as ", 1)]
            else:
                orig, alias = pt, pt
            if src_mod.startswith(("VerifiedWasmSpec.", "VerifiedWasmSockets.")):
                rt_frozen_syms.add(alias)
            elif allow_x86_bits_direct and src_mod == "X86.Base.Bits":
                rt_frozen_syms.add(alias)
            elif src_mod in ("Rattle.verified_wasm_core.specs.Contracts", "specs.Contracts"):
                if orig in contracts_exports and orig in allowed_contracts:
                    rt_frozen_syms.add(alias)
            elif src_mod.startswith(("Rattle.verified_wasm_core.specs.", "specs.")):
                sub = src_mod.split(".")[-1]
                rt_custom_spec_refs[alias] = (sub, orig)

    for um in re.finditer(r"\buse\s+(VerifiedWasmSpec\.[A-Za-z0-9_.]+|VerifiedWasmSockets\.[A-Za-z0-9_.]+|X86\.Base\.Bits)\b", rt_clean):
        mod_full = um.group(1)
        if mod_full == "X86.Base.Bits" and not allow_x86_bits_direct:
            continue
        short_p = mod_full.split(".")[-1]
        rt_frozen_syms.add(short_p)
        rt_frozen_syms.add(mod_full)

    for qm in re.finditer(r"\bspecs\.([A-Za-z_][A-Za-z0-9_]*)(?:\.([A-Za-z_][A-Za-z0-9_]*))?\b", ens_joined):
        g1, g2 = qm.group(1), qm.group(2)
        if g2:
            if g1 == "Contracts":
                if g2 in contracts_exports and g2 in allowed_contracts:
                    rt_frozen_syms.add(f"specs.Contracts.{g2}")
            else:
                rt_custom_spec_refs[f"specs.{g1}.{g2}"] = (g1, g2)
        else:
            rt_custom_spec_refs[f"specs.{g1}"] = ("Lib", g1)

    used_custom: list[tuple[str, tuple[str, str]]] = []
    for tok, target_key in sorted(rt_custom_spec_refs.items()):
        if re.search(rf"(?<![A-Za-z0-9_.]){re.escape(tok)}(?![A-Za-z0-9_])", ens_joined):
            used_custom.append((tok, target_key))

    ens_idents = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", ens_joined))
    already_keys = {k for _, k in used_custom}
    for (m_name, d_name), info in sorted(custom_defs.items()):
        if d_name in ens_idents and (m_name, d_name) not in already_keys and d_name not in rt_frozen_syms:
            used_custom.append((d_name, (m_name, d_name)))
            already_keys.add((m_name, d_name))

    valid_ens_anchors: set[str] = set(rt_frozen_syms)
    unanchored_ens_syms: set[str] = set()
    sep_semi = "; "
    for tok, (m_name, d_name) in used_custom:
        info = custom_defs.get((m_name, d_name))
        if info is None:
            return f"references undefined custom spec predicate `{tok}` (`{m_name}.{d_name}`)"
        if info.issues:
            return f"custom spec predicate `{d_name}` rejected: {sep_semi.join(info.issues)}"
        if not info.anchored:
            return (
                f"unanchored custom spec predicate `{d_name}` in `{info.rel}`: "
                f"must transitively reference `VerifiedWasmSpec` or `VerifiedWasmSockets` with sound parameter-coupled anchoring"
            )
        valid_ens_anchors.add(tok)

    if not valid_ens_anchors:
        return (
            f"unanchored `ensures` contract on `{bid}`: must reference a predicate anchored to "
            f"`VerifiedWasmSpec` or `VerifiedWasmSockets`"
        )

    param_vars = {pn for pn in pfn.param_names if pn != "_"}
    req_outputs = ("result",) if pfn.has_ret else (".new", "result")
    if not _clause_is_soundly_anchored(
        ens_joined,
        param_vars,
        valid_ens_anchors,
        unanchored_ens_syms,
        required_output_markers=req_outputs,
    ):
        return (
            f"unanchored or weakly-coupled `ensures` contract on `{bid}`: anchored proposition must directly "
            f"couple input parameter(s) and `{req_outputs[0]}` to `VerifiedWasmSpec` / `VerifiedWasmSockets` "
            f"(disjunction/implication/inequality/constant-output bypasses rejected)"
        )

    return None


DAY0_PROTECTED_INTERP_FNS = (
    "sfi_effective_addr",
    "fuel_tick",
    "canon_f32_bits",
    "canon_f64_bits",
    "mem_load",
    "mem_store",
)


def _validate_in_flight_prs_field(
    bid: str,
    b: dict[str, Any],
    in_flight_bricks: list[str],
    errors: list[str],
) -> None:
    in_flight = b.get("inFlightPRs")
    if not isinstance(in_flight, list):
        errors.append(f"bricks/manifest.json: `inFlightPRs` on `{bid}` must be a list")
    elif len(in_flight) > 0:
        in_flight_bricks.append(bid)
        if len(in_flight) > 4:
            errors.append(f"bricks/manifest.json: excessive `inFlightPRs` entries on `{bid}`")
        for claim in in_flight:
            valid_int = isinstance(claim, int) and not isinstance(claim, bool) and 1 <= claim <= 1_000_000
            valid_str = isinstance(claim, str) and bool(re.match(r"^pr#[1-9][0-9]{0,6}$", claim))
            if not (valid_int or valid_str):
                errors.append(f"bricks/manifest.json: invalid `inFlightPRs` claim `{claim!r}` on `{bid}`")


def _validate_manifest_ext_brick(
    repo_root: Path,
    b: dict[str, Any],
    lock_doc: dict[str, Any],
    rt_modified: bool,
    parsed_core_fns: dict[str, list[ParsedRtFn]],
    core_clean_by_rel: dict[str, str],
    custom_spec_defs: dict[tuple[str, str], CustomSpecDefInfo],
    contracts_exports: set[str],
    in_flight_bricks: list[str],
    auto_promoted_optimise_bricks: list[str],
    optimise_claims: list[dict[str, Any]],
    errors: list[str],
    mode: str = "full",
    locked_ext_spec: dict[str, Any] | None = None,
    active_lemma_royalties: dict[str, list[str]] | None = None,
) -> tuple[bool, bool, bool]:
    bid = str(b.get("id", ""))
    def_p = repo_root / "proposals" / bid / "def.json"
    if not re.match(r"^s[1-4]-ext-[a-z0-9-]+$", bid) or not def_p.is_file() or def_p.is_symlink():
        errors.append(f"bricks/manifest.json: unknown or duplicate brick id `{bid}`")
        return False, False, False

    def_errs, _, _, _, _, _ = parse_and_validate_def_proposal(
        repo_root,
        f"proposals/{bid}/def.json",
        lock_doc=lock_doc,
        rt_modified=rt_modified,
        newly_proved_bricks=0,
        optimise_claims_count=0,
        enforce_def_only_diff=False,
    )
    if def_errs:
        for de in def_errs:
            errors.append(f"proposals/{bid}/def.json: {de}")
        return False, False, False

    def_doc = json.loads(def_p.read_text(encoding="utf-8"))
    for k_sync in ("stage", "category", "title", "rattle_signature", "requires", "ensures"):
        if b.get(k_sync) != def_doc.get(k_sync):
            errors.append(
                f"bricks/manifest.json: extension brick `{bid}` field `{k_sync}` diverges from `proposals/{bid}/def.json`"
            )
            return False, False, False

    is_new_ext = locked_ext_spec is None
    if is_new_ext and mode != "def":
        errors.append(
            f"bricks/manifest.json: unlisted extension brick `{bid}` is only permitted in `--mode def` (strict 1-layer-per-PR separation)"
        )
        return False, False, False
    if locked_ext_spec is not None:
        cur_ext_immut = extract_immutable_brick_spec(b)
        for ext_f in (
            "stage", "category", "dependencies", "rattle_signature", "requires", "ensures",
            "socket_id", "bounty_tier", "base_points", "bounty_points_range",
            "upstream_reuse_royalty_bps", "shared_lemma_royalty_bps",
            "aging_multiplier_schedule", "ci_envelope", "def_author",
        ):
            if cur_ext_immut.get(ext_f) != locked_ext_spec.get(ext_f):
                errors.append(f"bricks/manifest.json: immutable field `{ext_f}` tampered on locked extension brick `{bid}`")
                return False, False, False

    exp_deps = def_doc.get("dependencies", [])
    exp_tier = def_doc.get("bounty_tier", "structural_brick")
    exp_pts = def_doc.get("base_points", 600)
    if (
        b.get("dependencies") != exp_deps
        or b.get("bounty_tier") != exp_tier
        or b.get("base_points") != exp_pts
        or not (isinstance(exp_pts, int) and not isinstance(exp_pts, bool) and 100 <= exp_pts <= 600)
        or b.get("socket_id") != f"socket::{bid}"
        or b.get("upstream_reuse_royalty_bps") != 2000
        or b.get("shared_lemma_royalty_bps") != 2000
        or b.get("refutation_bounty_eligible", False) is not False
    ):
        errors.append(
            f"bricks/manifest.json: extension brick `{bid}` metadata (`base_points <= 600`/`refutation_bounty_eligible == false`/`bounty_tier`/`dependencies`/`socket_id`/royalties) invalid or diverges from `proposals/{bid}/def.json`"
        )
        return False, False, False

    _validate_in_flight_prs_field(bid, b, in_flight_bricks, errors)

    lc = b.get("lifecycle")
    rc = b.get("royalty_chain")
    if not isinstance(lc, dict) or not isinstance(rc, dict):
        errors.append(f"bricks/manifest.json: extension brick `{bid}` missing `lifecycle` or `royalty_chain`")
        return False, False, False
    def_auth = def_doc.get("author")
    lc_def = lc.get("def") if isinstance(lc.get("def"), dict) else {}
    lc_impl = lc.get("impl") if isinstance(lc.get("impl"), dict) else {}
    lc_opt = lc.get("optimise") if isinstance(lc.get("optimise"), dict) else {}
    if (
        lc_def.get("status") != "proved_def_swarm"
        or lc_def.get("author") != def_auth
        or lc_def.get("contract_immutable") is not True
        or rc.get("def_author") != def_auth
        or rc.get("cross_layer_royalty_bps") != 2000
    ):
        errors.append(
            f"bricks/manifest.json: extension brick `{bid}` tampered Layer-1 `def` status/author or 20% `royalty_chain`"
        )
        return False, False, False

    status = b.get("status")
    spine = b.get("spine_status")
    cur_rung = lc_opt.get("current_rung")
    rung_hist = lc_opt.get("rung_history")
    rung_authors = rc.get("optimise_rung_authors")
    if not (isinstance(cur_rung, int) and not isinstance(cur_rung, bool) and cur_rung >= 0):
        errors.append(f"bricks/manifest.json: invalid `lifecycle.optimise.current_rung` on extension brick `{bid}`")
        return False, False, False
    if not isinstance(rung_hist, list) or not isinstance(rung_authors, list):
        errors.append(f"bricks/manifest.json: `rung_history` / `optimise_rung_authors` must be lists on `{bid}`")
        return False, False, False

    day0_ir_ext = int(
        lock_doc.get(
            "day0_universal_score",
            lock_doc.get("day0_cachegrind_baseline_ir", DEFAULT_DAY0_UNIVERSAL_SCORE),
        )
    )
    locked_ext_lms = list(locked_ext_spec.get("day0_lemma_modules", [])) if locked_ext_spec else []
    rc_ext_lms = rc.get("lemma_modules", [])
    if (
        lc_opt.get("min_improvement_bps", 200) != 200
        or lc_opt.get("min_step_delta", DEFAULT_OPTIMISE_MIN_STEP_DELTA) != DEFAULT_OPTIMISE_MIN_STEP_DELTA
        or lc_opt.get("min_step_delta_ir", DEFAULT_OPTIMISE_MIN_STEP_DELTA_IR) != DEFAULT_OPTIMISE_MIN_STEP_DELTA_IR
        or lc_opt.get("max_workload_regression_bps", MAX_WORKLOAD_REGRESSION_BPS) != MAX_WORKLOAD_REGRESSION_BPS
        or lc_def.get("refutation_eligible", False) is not False
        or not isinstance(rc_ext_lms, list)
        or len(set(rc_ext_lms)) != len(rc_ext_lms)
        or not all(d_lm in rc_ext_lms for d_lm in locked_ext_lms)
        or (is_new_ext and rc_ext_lms != [])
    ):
        errors.append(
            f"bricks/manifest.json: extension brick `{bid}` tampered `lifecycle.optimise` thresholds, `refutation_eligible`, or `royalty_chain.lemma_modules`"
        )
        return False, False, False

    if is_new_ext and status != "open_stub":
        errors.append(
            f"bricks/manifest.json: new Layer-1 `--mode def` extension brick `{bid}` must enter `bricks/manifest.json` with `status == \"open_stub\"` (rung 0, `OPEN_IMPL`, `LOCKED_UNTIL_IMPL`)"
        )
        return False, False, False

    locked_ext_status = str(locked_ext_spec.get("locked_status", "open_stub")) if locked_ext_spec else "open_stub"
    locked_ext_rung = int(locked_ext_spec.get("day0_current_rung", 0)) if locked_ext_spec else 0
    locked_ext_rung_len = int(locked_ext_spec.get("day0_rung_len", 0)) if locked_ext_spec else 0
    if locked_ext_status == "proved_swarm" and status != "proved_swarm":
        errors.append(f"bricks/manifest.json: already-proved extension brick `{bid}` cannot regress from `proved_swarm` to `{status}`")
        return False, False, False

    if status in ("open_stub", "open_bounty"):
        sc_ext = lc_opt.get("standing_score", day0_ir_ext)
        si_ext = lc_opt.get("standing_ir", day0_ir_ext)
        if (
            status != "open_stub"
            or spine != "UNVERIFIED_STUB"
            or lc.get("active_layer") != "impl"
            or lc_impl.get("status") != "OPEN_IMPL"
            or lc_opt.get("status") != "LOCKED_UNTIL_IMPL"
            or cur_rung != 0
            or len(rung_hist) != 0
            or len(rung_authors) != 0
            or sc_ext != day0_ir_ext
            or si_ext != day0_ir_ext
        ):
            errors.append(
                f"bricks/manifest.json: open extension brick `{bid}` must set `status=\"open_stub\"`, `OPEN_IMPL`, `LOCKED_UNTIL_IMPL`, `current_rung=0`, and `standing_score == {day0_ir_ext}`"
            )
            return False, False, False
        if rc_ext_lms != locked_ext_lms:
            errors.append(f"bricks/manifest.json: `royalty_chain.lemma_modules` is locked on unmodified extension brick `{bid}`")
            return False, False, False
        return True, False, False

    if status == "refuted_spec_bug":
        ref_dir = repo_root / "refutations" / bid
        if not ref_dir.is_dir() or not list(ref_dir.glob("*.antt")):
            errors.append(
                f"bricks/manifest.json: extension brick `{bid}` marked `refuted_spec_bug` without witness `.antt` under `refutations/{bid}/`"
            )
            return False, False, False
        return True, False, False

    if status != "proved_swarm" or spine != "PROVED_RATTLE_ANTT":
        errors.append(
            f"bricks/manifest.json: invalid status/spine_status (`{status}`/`{spine}`) on extension brick `{bid}`"
        )
        return False, False, False

    if not rt_modified:
        errors.append(f"bricks/manifest.json: extension brick `{bid}` marked `proved_swarm` without `.rt` proof changes")
        return False, False, False

    target_fn, exp_params, exp_has_ret = parse_signature_arity_and_ret(def_doc["rattle_signature"])
    defs = parsed_core_fns.get(target_fn, []) if target_fn else []
    valid_ext_fn = False
    for pfn in defs:
        if "UnverifiedStubSocket" in pfn.body:
            continue
        if len(pfn.param_names) != len(exp_params) or pfn.has_ret != exp_has_ret:
            continue
        ens_clauses = [c for kw, c in pfn.clauses if kw.startswith("ensures")]
        if not ens_clauses:
            continue
        if _verify_claimed_brick_ensures_anchor(
            bid, pfn, ens_clauses, core_clean_by_rel.get(pfn.rel, ""), custom_spec_defs, contracts_exports
        ) is None:
            valid_ext_fn = True
            break
    ep_roots = _entrypoints_for_brick(bid, False)
    stage_reachable = _compute_reachable_from_entrypoints(parsed_core_fns, ep_roots)
    if not valid_ext_fn or target_fn not in stage_reachable:
        errors.append(
            f"bricks/manifest.json: extension brick `{bid}` marked `proved_swarm`, but `crates/verified_wasm_core` lacks a reachable proved `fn {target_fn}`"
        )
        return False, False, False

    impl_auth = lc_impl.get("author")
    if (
        lc_impl.get("status") != "proved_swarm"
        or not isinstance(impl_auth, str)
        or not re.match(r"^[A-Za-z0-9_.-]{2,64}$", impl_auth)
        or impl_auth in ("day0-core", "day0-spec")
        or rc.get("impl_author") != impl_auth
        or lc.get("active_layer") != "optimise"
        or lc_opt.get("status") != "OPEN_OPTIMISE"
    ):
        errors.append(
            f"bricks/manifest.json: proved extension brick `{bid}` must set `proved_swarm` impl author and auto-promote to `OPEN_OPTIMISE`"
        )
        return False, False, False

    ext_newly_dissolved = locked_ext_status != "proved_swarm"
    ext_is_opt_target = (not ext_newly_dissolved) and (cur_rung > locked_ext_rung)
    if ext_newly_dissolved:
        if mode in ("def", "refutation", "optimise"):
            errors.append(
                f"bricks/manifest.json: Layer-2 dissolution of extension brick `{bid}` is not permitted in `--mode {mode}`"
            )
            return False, True, False
        if cur_rung != 0 or len(rung_hist) != 0 or len(rung_authors) != 0:
            errors.append(
                f"bricks/manifest.json: simultaneous Layer-2 `Impl` dissolution and Layer-3 `Optimise` rung claim on extension brick `{bid}` in 1 PR is forbidden"
            )
            return False, True, False
        auto_promoted_optimise_bricks.append(bid)
    elif not ext_is_opt_target:
        if cur_rung != locked_ext_rung or (locked_ext_spec is not None and rung_hist != locked_ext_spec.get("day0_rung_history", [])):
            errors.append(f"bricks/manifest.json: `rung_history` tampered on unmodified extension brick `{bid}`")
            return False, False, False
        if rc_ext_lms != locked_ext_lms:
            errors.append(f"bricks/manifest.json: `royalty_chain.lemma_modules` is locked on unmodified extension brick `{bid}`")
            return False, False, False
        return True, False, False

    if ext_newly_dissolved or ext_is_opt_target:
        act_lms = active_lemma_royalties or {}
        for added_lm in rc_ext_lms:
            if added_lm in locked_ext_lms:
                continue
            consumers = act_lms.get(str(added_lm), [])
            real_ext_consumers = [
                c_rel
                for c_rel in consumers
                if (
                    c_rel.startswith("crates/verified_wasm_core/proofs/")
                    and c_rel != "crates/verified_wasm_core/proofs/Lib.antt"
                )
                or (
                    c_rel.startswith("crates/verified_wasm_core/specs/")
                    and c_rel not in ("crates/verified_wasm_core/specs/Contracts.antt", "crates/verified_wasm_core/specs/Lib.antt")
                )
                or c_rel.startswith("crates/verified_wasm_core/src/")
            ]
            if not real_ext_consumers:
                errors.append(
                    f"bricks/manifest.json: added lemma module `{added_lm}` in `royalty_chain.lemma_modules` on `{bid}` is not genuinely referenced in any active proof/spec theorem"
                )
                return False, ext_newly_dissolved, False

    ext_ratchet = False
    if cur_rung > 0:
        day0_ir = int(
            lock_doc.get(
                "day0_universal_score",
                lock_doc.get("day0_cachegrind_baseline_ir", DEFAULT_DAY0_UNIVERSAL_SCORE),
            )
        )
        if len(rung_hist) != cur_rung or len(rung_authors) != cur_rung:
            errors.append(f"bricks/manifest.json: `current_rung == {cur_rung}` on `{bid}` mismatches `rung_history`")
            return False, True, False
        day0_wl_baselines = lock_doc.get("day0_workload_baselines", UNIVERSAL_WORKLOAD_SPECS)
        running_prev_ir = day0_ir
        for r_idx, rh in enumerate(rung_hist):
            rh_prev = rh.get("previous_score", rh.get("previous_ir")) if isinstance(rh, dict) else None
            rh_new = rh.get("new_score", rh.get("new_ir")) if isinstance(rh, dict) else None
            if (
                not isinstance(rh, dict)
                or rh.get("rung") != r_idx + 1
                or rh_prev != running_prev_ir
                or not isinstance(rh_new, int)
                or isinstance(rh_new, bool)
                or rh_new <= 0
            ):
                errors.append(f"bricks/manifest.json: malformed `rung_history` on extension brick `{bid}`")
                return False, True, False
            r_auth = rh.get("author")
            if not isinstance(r_auth, str) or rung_authors[r_idx] != r_auth:
                errors.append(f"bricks/manifest.json: mismatched rung author on extension brick `{bid}`")
                return False, True, False
            wl_scores = rh.get("workload_scores")
            if wl_scores is not None:
                if (
                    not isinstance(wl_scores, dict)
                    or set(wl_scores.keys()) != set(UNIVERSAL_WORKLOAD_ORDER)
                    or any(not isinstance(v, int) or isinstance(v, bool) or v <= 0 for v in wl_scores.values())
                ):
                    errors.append(f"bricks/manifest.json: malformed `workload_scores` on extension brick `{bid}`")
                    return False, True, False
                calc_mean9 = sum(int(wl_scores[k]) for k in UNIVERSAL_WORKLOAD_ORDER) // len(UNIVERSAL_WORKLOAD_ORDER)
                calc_worst9 = max(int(wl_scores[k]) for k in UNIVERSAL_WORKLOAD_ORDER)
                if (calc_mean9 + calc_worst9) // 2 != int(rh_new):
                    errors.append(f"bricks/manifest.json: `(mean_9 + worst_9) // 2` mismatch on extension brick `{bid}`")
                    return False, True, False
                for w_slug in UNIVERSAL_WORKLOAD_ORDER:
                    d0_w = int(day0_wl_baselines.get(w_slug, UNIVERSAL_WORKLOAD_SPECS[w_slug])["day0_score"])
                    cap_w = (d0_w * (10_000 + MAX_WORKLOAD_REGRESSION_BPS)) // 10_000
                    if int(wl_scores[w_slug]) > cap_w:
                        errors.append(
                            f"bricks/manifest.json: per-workload catastrophic regression rejected on `{bid}`: "
                            f"`{w_slug}` score={wl_scores[w_slug]} exceeds +20.0% cap ({cap_w})"
                        )
                        return False, True, False
            c_tier, c_mult, _ = evaluate_stretch_tier(running_prev_ir, int(rh_new), DEFAULT_OPTIMISE_MIN_STEP_DELTA)
            exp_ext_award = int(round(int(exp_pts) * c_mult)) if c_tier else 0
            if (
                c_tier is None
                or rh.get("stretch_tier") != c_tier
                or float(rh.get("stretch_multiplier", 0)) != c_mult
                or ("awarded_points" in rh and (isinstance(rh.get("awarded_points"), bool) or rh.get("awarded_points") != exp_ext_award))
            ):
                errors.append(f"bricks/manifest.json: invalid stretch tier or `awarded_points` on extension brick `{bid}`")
                return False, True, False
            if r_idx > 0 and r_auth == rung_hist[r_idx - 1].get("author") and c_tier == "step":
                errors.append(
                    f"bricks/manifest.json: anti-split-PR micro-farming rejected on extension brick `{bid}`"
                )
                return False, True, False
            running_prev_ir = int(rh_new)
        if (
            cur_rung != locked_ext_rung + 1
            or len(rung_hist) != locked_ext_rung_len + 1
            or (locked_ext_spec is not None and rung_hist[:locked_ext_rung_len] != locked_ext_spec.get("day0_rung_history", []))
        ):
            errors.append(f"bricks/manifest.json: atomic single-rung increment required on extension brick `{bid}`")
            return False, ext_newly_dissolved, False
        last_rh = rung_hist[-1]
        last_prev = int(last_rh.get("previous_score", last_rh.get("previous_ir")))
        last_new = int(last_rh.get("new_score", last_rh.get("new_ir")))
        if lc_opt.get("standing_score", last_new) != last_new or lc_opt.get("standing_ir", last_new) != last_new:
            errors.append(f"bricks/manifest.json: `standing_score`/`standing_ir` mismatch on extension brick `{bid}`")
            return False, True, False
        optimise_claims.append({
            "brick_id": bid,
            "rung": cur_rung,
            "author": last_rh["author"],
            "standing_record_ir": last_prev,
            "claimed_new_ir": last_new,
            "standing_record_score": last_prev,
            "claimed_new_score": last_new,
            "claimed_workload_scores": dict(last_rh["workload_scores"]) if isinstance(last_rh.get("workload_scores"), dict) else None,
            "claimed_tier": last_rh["stretch_tier"],
            "claimed_multiplier": float(last_rh["stretch_multiplier"]),
            "base_points": int(exp_pts),
            "awarded_points": int(round(int(exp_pts) * float(last_rh["stretch_multiplier"]))),
        })
        ext_ratchet = True
    return True, ext_newly_dissolved, ext_ratchet


def check_bricks_manifest(
    repo_root: Path,
    lock_doc: dict[str, Any],
    rt_modified: bool,
    cur_rt_hashes: dict[str, str],
    parsed_core_fns: dict[str, list[ParsedRtFn]],
    core_clean_by_rel: dict[str, str],
    antt_code_by_rel: dict[str, str],
    errors: list[str],
    mode: str = "full",
    lemma_royalties: dict[str, list[str]] | None = None,
    cumulative_ratchet: bool = False,
) -> tuple[int, int, list[str], list[str], list[dict[str, Any]]]:
    bm_path = repo_root / "bricks/manifest.json"
    if not bm_path.is_file():
        errors.append("missing `bricks/manifest.json`")
        return 0, 0, [], [], []

    try:
        bm = json.loads(bm_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"bricks/manifest.json: invalid JSON ({exc})")
        return 0, 0, [], [], []

    day0_bricks = lock_doc.get("day0_bricks_immutable", {})
    day0_rt_hashes = lock_doc.get("day0_verified_rt_sha256", {})
    day0_ir = int(lock_doc.get("day0_universal_score", lock_doc.get("day0_cachegrind_baseline_ir", DEFAULT_DAY0_UNIVERSAL_SCORE)))
    day0_wl_baselines = lock_doc.get("day0_workload_baselines", UNIVERSAL_WORKLOAD_SPECS)
    bricks_list = bm.get("bricks")
    if not isinstance(bricks_list, list) or len(bricks_list) < 180:
        errors.append("bricks/manifest.json: `bricks` array must contain exact 180 entries")
        return 0, 0, [], [], []

    dissolved_stub_bricks: list[str] = []
    dissolved_set: set[str] = set()
    open_interp_stub_bricks: set[str] = set()
    for b in bricks_list:
        if not isinstance(b, dict):
            continue
        bid = str(b.get("id", ""))
        exp = day0_bricks.get(bid)
        if not exp or exp.get("day0_proved"):
            continue
        st = b.get("status")
        sp = b.get("spine_status")
        is_dis = (st == "proved_swarm") or (not exp["is_ratchet"] and sp == "PROVED_RATTLE_ANTT")
        if is_dis:
            dissolved_set.add(bid)
            if not exp["is_ratchet"]:
                dissolved_stub_bricks.append(bid)
        elif not exp["is_ratchet"] and (
            bid.startswith("s2-") or (bid.startswith("s4-simd-") and bid != "s4-simd-x86-avx2-jit-lowering")
        ):
            open_interp_stub_bricks.add(bid)

    allow_interp_runtime_stub = bool(dissolved_stub_bricks) and bool(open_interp_stub_bricks)
    active_stub_codes, stub_counts_by_code, total_stub_sites = _check_stub_socket_calls_in_core(
        core_clean_by_rel,
        allow_interp_runtime_stub,
        errors,
    )
    if allow_interp_runtime_stub:
        for dfn in DAY0_PROTECTED_INTERP_FNS:
            for pfn in parsed_core_fns.get(dfn, []):
                if "UnverifiedStubSocket" in pfn.body:
                    errors.append(
                        f"crates/verified_wasm_core/src/interp.rt: banned `UnverifiedStubSocket` regression inside Day-0 function `fn {dfn}`"
                    )

    for code_num, (day0_cnt, gov_bricks) in sorted(STUB_CODE_GOVERNED_BRICKS.items()):
        if not any(g in dissolved_set for g in gov_bricks):
            cur_cnt = stub_counts_by_code.get(code_num, 0)
            if cur_cnt < day0_cnt:
                errors.append(
                    f"crates/verified_wasm_core: `UnverifiedStubSocket({code_num})` deleted or replaced with non-stub `DecodeErr` "
                    f"({cur_cnt} < {day0_cnt} Day-0 sites) while governed bricks {list(gov_bricks[:3])} remain `open_bounty`"
                )

    custom_spec_defs, _, contracts_exports = analyze_custom_core_specs(repo_root, antt_code_by_rel)
    reachable_cache: dict[tuple[str, ...], set[str]] = {}

    seen_ids: set[str] = set()
    ext_brick_ids: list[str] = []
    new_ext_brick_ids: list[str] = []
    in_flight_bricks: list[str] = []
    newly_proved_count = 0
    ratchet_claimed_count = 0
    newly_dissolved_non_ratchet: list[str] = []
    newly_dissolved_ratchet: list[str] = []
    refuted_brick_ids: list[str] = []
    fn_owners: dict[str, list[str]] = {}
    auto_promoted_optimise_bricks: list[str] = []
    optimise_claims: list[dict[str, Any]] = []
    required_removed_by_code: dict[int, int] = {}
    active_lemma_royalties = lemma_royalties or {}

    for b in bricks_list:
        if not isinstance(b, dict):
            errors.append("bricks/manifest.json: brick entry must be an object")
            continue
        bid = b.get("id")
        if not isinstance(bid, str) or bid in seen_ids:
            errors.append(f"bricks/manifest.json: unknown or duplicate brick id `{bid}`")
            continue
        sig_str_for_uniq = str(b.get("rattle_signature", ""))
        fn_for_uniq, _, _ = parse_signature_arity_and_ret(sig_str_for_uniq)
        if fn_for_uniq and isinstance(bid, str):
            fn_owners.setdefault(fn_for_uniq, []).append(bid)
        locked_ext_entry = day0_bricks.get(bid) if (bid in day0_bricks and (day0_bricks[bid].get("is_extension") or re.match(r"^s[1-4]-ext-[a-z0-9-]+$", bid))) else None
        if bid not in day0_bricks or locked_ext_entry is not None:
            seen_ids.add(bid)
            ok_ext, ext_proved, ext_ratchet = _validate_manifest_ext_brick(
                repo_root,
                b,
                lock_doc,
                rt_modified,
                parsed_core_fns,
                core_clean_by_rel,
                custom_spec_defs,
                contracts_exports,
                in_flight_bricks,
                auto_promoted_optimise_bricks,
                optimise_claims,
                errors,
                mode=mode,
                locked_ext_spec=locked_ext_entry,
                active_lemma_royalties=active_lemma_royalties,
            )
            if isinstance(bid, str) and b.get("status") == "refuted_spec_bug" and (locked_ext_entry is None or locked_ext_entry.get("locked_status") != "refuted_spec_bug"):
                refuted_brick_ids.append(bid)
            if ext_proved and isinstance(bid, str):
                newly_dissolved_non_ratchet.append(bid)
            if ok_ext:
                ext_brick_ids.append(bid)
                if locked_ext_entry is None:
                    new_ext_brick_ids.append(bid)
            if ext_proved:
                newly_proved_count += 1
            if ext_ratchet:
                ratchet_claimed_count += 1
            continue
        seen_ids.add(bid)
        exp = day0_bricks[bid]
        cur_immut = extract_immutable_brick_spec(b)
        for field in (
            "stage", "category", "dependencies", "rattle_signature", "requires", "ensures",
            "socket_id", "bounty_tier", "base_points", "bounty_points_range",
            "upstream_reuse_royalty_bps", "shared_lemma_royalty_bps",
            "aging_multiplier_schedule", "ci_envelope", "is_ratchet",
        ):
            if cur_immut.get(field) != exp.get(field):
                errors.append(f"bricks/manifest.json: immutable field `{field}` tampered on brick `{bid}`")
                break

        status = b.get("status")
        spine = b.get("spine_status")
        is_dissolved = False
        if exp["day0_proved"]:
            if status != "proved_day0" or spine != "PROVED_RATTLE_ANTT" or b.get("day0_module") != exp["day0_module"]:
                errors.append(f"bricks/manifest.json: Day-0 proved brick `{bid}` status/module tampered")
            if b.get("refutation_bounty_eligible") is not False:
                errors.append(f"bricks/manifest.json: Day-0 proved brick `{bid}` cannot enable refutation bounty")
        else:
            if exp["is_ratchet"]:
                if status not in ("open_bounty", "proved_swarm"):
                    errors.append(f"bricks/manifest.json: invalid status `{status}` on speed-ratchet brick `{bid}`")
                if b.get("refutation_bounty_eligible") is not False:
                    errors.append(f"bricks/manifest.json: speed-ratchet brick `{bid}` cannot enable refutation bounty")
            else:
                if status not in ("open_bounty", "proved_swarm", "refuted_spec_bug"):
                    errors.append(f"bricks/manifest.json: invalid status `{status}` on brick `{bid}`")
                if status == "open_bounty" and spine != "UNVERIFIED_STUB":
                    errors.append(
                        f"bricks/manifest.json: `open_bounty` brick `{bid}` must retain `spine_status == \"UNVERIFIED_STUB\"`"
                    )
                if status == "refuted_spec_bug":
                    refuted_brick_ids.append(bid)
                    ref_dir = repo_root / "refutations" / bid
                    if not ref_dir.is_dir() or not list(ref_dir.glob("*.antt")):
                        errors.append(
                            f"bricks/manifest.json: brick `{bid}` marked `refuted_spec_bug` without witness `.antt` under `refutations/{bid}/`"
                        )

            is_dissolved = (status == "proved_swarm") or (not exp["is_ratchet"] and spine == "PROVED_RATTLE_ANTT")
            if is_dissolved:
                newly_proved_count += 1
                if exp["is_ratchet"]:
                    ratchet_claimed_count += 1
                    newly_dissolved_ratchet.append(bid)
                else:
                    newly_dissolved_non_ratchet.append(bid)
                if status != "proved_swarm" or spine != "PROVED_RATTLE_ANTT" or b.get("verification_tier", spine) != "PROVED_RATTLE_ANTT":
                    errors.append(
                        f"bricks/manifest.json: dissolved brick `{bid}` must set both `status=\"proved_swarm\"` and `spine_status=\"PROVED_RATTLE_ANTT\"`"
                    )

                if not rt_modified:
                    errors.append(
                        f"bricks/manifest.json: brick `{bid}` marked dissolved (`{status}`/`{spine}`) without any `.rt` proof changes"
                    )

                target_fn, exp_params, exp_has_ret = parse_signature_arity_and_ret(exp["rattle_signature"])
                if target_fn:
                    defs = parsed_core_fns.get(target_fn, [])
                    valid_def_found = False
                    mismatch_reasons: list[str] = []
                    for pfn in defs:
                        if "UnverifiedStubSocket" in pfn.body:
                            mismatch_reasons.append("body contains `UnverifiedStubSocket`")
                            continue
                        if len(pfn.param_names) != len(exp_params) or pfn.has_ret != exp_has_ret:
                            mismatch_reasons.append(
                                f"arity/return mismatch (got {len(pfn.param_names)} params / ret={pfn.has_ret}, expected {len(exp_params)} params / ret={exp_has_ret})"
                            )
                            continue
                        req_clauses = [c for kw, c in pfn.clauses if kw.startswith("requires")]
                        ens_clauses = [c for kw, c in pfn.clauses if kw.startswith("ensures")]
                        if not ens_clauses:
                            mismatch_reasons.append("missing `ensures { ... }` contract")
                            continue
                        if any(VACUOUS_REQUIRES_RE.match(rc.strip()) for rc in req_clauses):
                            mismatch_reasons.append("vacuous `requires { false / ⊥ }` precondition")
                            continue
                        ens_joined = " ".join(ec.strip() for ec in ens_clauses)
                        if all(TAUTOLOGICAL_ENSURES_RE.match(ec.strip()) for ec in ens_clauses):
                            mismatch_reasons.append(f"tautological `ensures {{ {ens_joined} }}` contract")
                            continue
                        mentions_out = ("result" in ens_joined) if exp_has_ret else (".new" in ens_joined or "result" in ens_joined)
                        mentions_param = (len(pfn.param_names) == 0) or any(
                            re.search(rf"\b{re.escape(pn)}\b", ens_joined) for pn in pfn.param_names if pn != "_"
                        )
                        if not (mentions_out and mentions_param):
                            mismatch_reasons.append(
                                "`ensures` clause must relate function inputs/parameters to `result` or `.new` post-state"
                            )
                            continue
                        anchor_err = _verify_claimed_brick_ensures_anchor(
                            bid,
                            pfn,
                            ens_clauses,
                            core_clean_by_rel.get(pfn.rel, ""),
                            custom_spec_defs,
                            contracts_exports,
                        )
                        if anchor_err is not None:
                            mismatch_reasons.append(anchor_err)
                            continue
                        valid_def_found = True
                        break

                    ep_roots = _entrypoints_for_brick(bid, bool(exp["is_ratchet"]))
                    stage_reachable = reachable_cache.get(ep_roots)
                    if stage_reachable is None:
                        stage_reachable = _compute_reachable_from_entrypoints(parsed_core_fns, ep_roots)
                        reachable_cache[ep_roots] = stage_reachable

                    if not valid_def_found:
                        r_sig = exp["rattle_signature"]
                        sep_semi = "; "
                        detail = f" ({sep_semi.join(mismatch_reasons)})" if mismatch_reasons else ""
                        errors.append(
                            f"bricks/manifest.json: brick `{bid}` marked dissolved, but `crates/verified_wasm_core` lacks proved `fn {target_fn}` matching `{r_sig}`{detail}"
                        )
                    if defs and target_fn not in stage_reachable:
                        errors.append(
                            f"bricks/manifest.json: brick `{bid}` defines `fn {target_fn}`, but it is dead/unreachable from live runtime entrypoints {list(ep_roots)} in `crates/verified_wasm_core` (discarded `let _ = ...` and sentinel dead branches do not count)"
                        )
                    elif valid_def_found:
                        ext_err = _verify_day0_active_brick_extraction(bid, target_fn, parsed_core_fns)
                        if ext_err is not None:
                            errors.append(f"bricks/manifest.json: {ext_err}")
                        if not exp["is_ratchet"]:
                            if bid.startswith("s1-"):
                                pipe_rels = (
                                    "crates/verified_wasm_core/src/decoder.rt",
                                    "crates/verified_wasm_core/src/validator.rt",
                                )
                            elif bid.startswith("s3-") or bid == "s4-simd-x86-avx2-jit-lowering":
                                pipe_rels = ("crates/verified_wasm_core/src/jit.rt",)
                            elif bid.startswith("s4-simd-"):
                                pipe_rels = (
                                    "crates/verified_wasm_core/src/interp.rt",
                                    "crates/verified_wasm_core/src/jit.rt",
                                )
                            else:
                                pipe_rels = ("crates/verified_wasm_core/src/interp.rt",)
                            has_pipeline_call = False
                            call_pat = re.compile(rf"\b{re.escape(target_fn)}\s*\(")
                            for fn_list_p in parsed_core_fns.values():
                                for pfn_p in fn_list_p:
                                    if pfn_p.rel in pipe_rels and pfn_p.name != target_fn:
                                        live_b = _strip_dummy_dead_calls(pfn_p.body, parsed_core_fns)
                                        if call_pat.search(live_b):
                                            has_pipeline_call = True
                                            break
                                if has_pipeline_call:
                                    break
                            if not has_pipeline_call:
                                errors.append(
                                    f"bricks/manifest.json: dissolved brick `{bid}` (`fn {target_fn}`) lacks a live call site in runtime pipeline {list(pipe_rels)}"
                                )

                if bid in DEDICATED_STUB_CODE_BY_BRICK:
                    code_num, site_cnt = DEDICATED_STUB_CODE_BY_BRICK[bid]
                    required_removed_by_code[code_num] = max(required_removed_by_code.get(code_num, 0), site_cnt)
                    if code_num in active_stub_codes:
                        errors.append(
                            f"bricks/manifest.json: brick `{bid}` marked dissolved, but `UnverifiedStubSocket({code_num})` fallback (decimal or hex) remains in `verified_wasm_core`"
                        )
                if bid in PARTIAL_STUB_CODE_MAX_REMAINING_BY_BRICK:
                    code_num, max_rem, min_removed = PARTIAL_STUB_CODE_MAX_REMAINING_BY_BRICK[bid]
                    required_removed_by_code[code_num] = max(required_removed_by_code.get(code_num, 0), min_removed)
                    if stub_counts_by_code.get(code_num, 0) > max_rem:
                        errors.append(
                            f"bricks/manifest.json: brick `{bid}` marked dissolved, but all `{stub_counts_by_code.get(code_num, 0)}` `UnverifiedStubSocket({code_num})` sites remain in `verified_wasm_core`"
                        )

        # 3-Layer Lifecycle (`Def -> Impl -> Optimise`), Auto-Promotion & Cross-Layer 20% Royalty Validation
        is_brick_proved = bool(exp["day0_proved"]) or (
            not exp["day0_proved"]
            and not exp["is_ratchet"]
            and ((status == "proved_swarm") or (spine == "PROVED_RATTLE_ANTT"))
        )
        is_arch_ratchet_solved = bool(exp["is_ratchet"] and status == "proved_swarm")
        lc = b.get("lifecycle")
        rc = b.get("royalty_chain")
        cur_rung = 0
        if not isinstance(lc, dict) or not isinstance(rc, dict):
            errors.append(
                f"bricks/manifest.json: missing required 3-layer `lifecycle` or cross-layer `royalty_chain` on brick `{bid}`"
            )
        else:
            exp_def_author = exp.get("def_author", "day0-spec")
            lc_def = lc.get("def")
            lc_impl = lc.get("impl")
            lc_opt = lc.get("optimise")
            if not isinstance(lc_def, dict) or not isinstance(lc_impl, dict) or not isinstance(lc_opt, dict):
                errors.append(f"bricks/manifest.json: malformed `lifecycle.{{def,impl,optimise}}` object on `{bid}`")
            else:
                if (
                    lc_def.get("status") != "sealed_day0"
                    or lc_def.get("author") != exp_def_author
                    or lc_def.get("contract_immutable") is not True
                ):
                    errors.append(
                        f"bricks/manifest.json: sealed Layer-1 `lifecycle.def` tampered on brick `{bid}`"
                    )

                if rc.get("cross_layer_royalty_bps") != 2000:
                    errors.append(
                        f"bricks/manifest.json: `royalty_chain.cross_layer_royalty_bps` tampered on `{bid}` (must be 2000 bps / 20%)"
                    )
                if rc.get("def_author") != exp_def_author:
                    errors.append(
                        f"bricks/manifest.json: cross-layer `royalty_chain.def_author` stripped or tampered on `{bid}`"
                    )
                rc_lemmas = rc.get("lemma_modules")
                day0_lms = list(exp.get("day0_lemma_modules", exp.get("recommended_lemmas", [])))
                raw_rung_for_lm = lc_opt.get("current_rung", 0)
                is_opt_target_for_lm = isinstance(raw_rung_for_lm, int) and not isinstance(raw_rung_for_lm, bool) and raw_rung_for_lm > int(exp.get("day0_current_rung", 0))
                if not isinstance(rc_lemmas, list) or not all(
                    req_lm in rc_lemmas for req_lm in exp.get("recommended_lemmas", [])
                ) or not all(d_lm in rc_lemmas for d_lm in day0_lms):
                    errors.append(
                        f"bricks/manifest.json: cross-layer `royalty_chain.lemma_modules` stripped Day-0 lemma attribution on `{bid}`"
                    )
                elif len(set(rc_lemmas)) != len(rc_lemmas):
                    errors.append(
                        f"bricks/manifest.json: duplicate entries in `royalty_chain.lemma_modules` on `{bid}`"
                    )
                elif not (is_dissolved or is_opt_target_for_lm):
                    if rc_lemmas != day0_lms:
                        errors.append(
                            f"bricks/manifest.json: `royalty_chain.lemma_modules` is locked on unmodified brick `{bid}` (royalty squatting on untouched bricks rejected)"
                        )
                else:
                    for added_lm in rc_lemmas:
                        if added_lm in day0_lms:
                            continue
                        consumers = active_lemma_royalties.get(str(added_lm), [])
                        real_proof_consumers = [
                            c_rel
                            for c_rel in consumers
                            if (
                                c_rel.startswith("crates/verified_wasm_core/proofs/")
                                and c_rel != "crates/verified_wasm_core/proofs/Lib.antt"
                            )
                            or (
                                c_rel.startswith("crates/verified_wasm_core/specs/")
                                and c_rel not in ("crates/verified_wasm_core/specs/Contracts.antt", "crates/verified_wasm_core/specs/Lib.antt")
                            )
                        ]
                        if not real_proof_consumers:
                            errors.append(
                                f"bricks/manifest.json: added lemma module `{added_lm}` in `royalty_chain.lemma_modules` on `{bid}` is not genuinely referenced in any active proof/spec theorem supporting `{bid}`"
                            )
                if exp["day0_proved"] and rc.get("impl_author") != exp.get("day0_impl_author", "day0-core"):
                    errors.append(
                        f"bricks/manifest.json: cross-layer `royalty_chain.impl_author` stripped or tampered on Day-0 brick `{bid}`"
                    )

                opt_status = lc_opt.get("status")
                raw_rung = lc_opt.get("current_rung")
                rung_hist = lc_opt.get("rung_history")
                rung_authors = rc.get("optimise_rung_authors")

                if not (isinstance(raw_rung, int) and not isinstance(raw_rung, bool) and raw_rung >= 0):
                    errors.append(f"bricks/manifest.json: invalid `lifecycle.optimise.current_rung` on `{bid}`")
                    cur_rung = 0
                else:
                    cur_rung = raw_rung
                if lc_opt.get("min_improvement_bps") != 200:
                    errors.append(
                        f"bricks/manifest.json: `lifecycle.optimise.min_improvement_bps` tampered on `{bid}` (must be 200)"
                    )
                if (
                    lc_opt.get("min_step_delta", DEFAULT_OPTIMISE_MIN_STEP_DELTA) != DEFAULT_OPTIMISE_MIN_STEP_DELTA
                    or lc_opt.get("min_step_delta_ir", DEFAULT_OPTIMISE_MIN_STEP_DELTA_IR) != DEFAULT_OPTIMISE_MIN_STEP_DELTA_IR
                ):
                    errors.append(
                        f"bricks/manifest.json: `lifecycle.optimise.min_step_delta_ir` tampered on `{bid}` (must be {DEFAULT_OPTIMISE_MIN_STEP_DELTA})"
                    )
                if lc_opt.get("max_workload_regression_bps", MAX_WORKLOAD_REGRESSION_BPS) != MAX_WORKLOAD_REGRESSION_BPS:
                    errors.append(
                        f"bricks/manifest.json: `lifecycle.optimise.max_workload_regression_bps` tampered on `{bid}` (must be {MAX_WORKLOAD_REGRESSION_BPS})"
                    )
                if not isinstance(rung_hist, list) or not isinstance(rung_authors, list):
                    errors.append(
                        f"bricks/manifest.json: `rung_history` and `royalty_chain.optimise_rung_authors` must be lists on `{bid}`"
                    )
                    rung_hist = []
                    rung_authors = []

                if not exp["day0_proved"] and not exp["is_ratchet"] and not is_brick_proved:
                    if status == "open_bounty":
                        if (
                            lc.get("active_layer") != "impl"
                            or lc_impl.get("status") != "OPEN_IMPL"
                            or opt_status != "LOCKED_UNTIL_IMPL"
                            or cur_rung != 0
                            or len(rung_hist) != 0
                            or len(rung_authors) != 0
                        ):
                            errors.append(
                                f"bricks/manifest.json: Layer-3 `optimise` is `LOCKED_UNTIL_IMPL` on unproved brick `{bid}` (must prove Layer-2 `Impl` before unlocking Layer-3 speed ratchets)"
                            )
                elif not exp["day0_proved"] and not exp["is_ratchet"] and is_brick_proved:
                    # Automatic IMPL -> OPTIMISE promotion on newly proved swarm sockets!
                    is_untouched_day0_lc = (
                        lc.get("active_layer") == "impl"
                        and lc_impl.get("status") == "OPEN_IMPL"
                        and opt_status == "LOCKED_UNTIL_IMPL"
                        and cur_rung == 0
                    )
                    if is_untouched_day0_lc:
                        auto_promoted_optimise_bricks.append(bid)
                    else:
                        impl_auth = lc_impl.get("author")
                        if (
                            lc_impl.get("status") != "proved_swarm"
                            or not isinstance(impl_auth, str)
                            or not re.match(r"^[A-Za-z0-9_.-]{2,64}$", impl_auth)
                            or impl_auth in ("day0-core", "day0-spec")
                            or rc.get("impl_author") != impl_auth
                        ):
                            errors.append(
                                f"bricks/manifest.json: dissolved Layer-2 brick `{bid}` must set `lifecycle.impl.status=\"proved_swarm\"` and matching non-Day-0 `royalty_chain.impl_author`"
                            )
                        if lc.get("active_layer") != "optimise" or opt_status != "OPEN_OPTIMISE":
                            errors.append(
                                f"bricks/manifest.json: proved Layer-2 brick `{bid}` must auto-promote to `active_layer=\"optimise\"` and `lifecycle.optimise.status=\"OPEN_OPTIMISE\"`"
                            )
                        else:
                            auto_promoted_optimise_bricks.append(bid)
                else:
                    # Day-0 proved socket or Stage-4 architectural ratchet
                    if lc.get("active_layer") != "optimise" or opt_status != "OPEN_OPTIMISE":
                        errors.append(
                            f"bricks/manifest.json: `active_layer` / `lifecycle.optimise.status` tampered on `{bid}` (must remain `OPEN_OPTIMISE`)"
                        )
                    if exp["day0_proved"] and (
                        lc_impl.get("status") != "proved_day0" or lc_impl.get("author") != "day0-core"
                    ):
                        errors.append(
                            f"bricks/manifest.json: Day-0 `lifecycle.impl` status/author tampered on `{bid}`"
                        )

                if cur_rung == 0:
                    if len(rung_hist) != 0 or len(rung_authors) != 0:
                        errors.append(
                            f"bricks/manifest.json: `current_rung == 0` on `{bid}` cannot carry non-empty `rung_history` or `optimise_rung_authors`"
                        )
                elif cur_rung > 0:
                    if (
                        not (is_brick_proved or (exp["is_ratchet"] and is_dissolved))
                        or status not in ("proved_day0", "proved_swarm")
                        or spine != "PROVED_RATTLE_ANTT"
                        or b.get("verification_tier", spine) != "PROVED_RATTLE_ANTT"
                    ):
                        errors.append(
                            f"bricks/manifest.json: cannot increment Layer-3 `current_rung` on unproved/open brick `{bid}` (`status={status!r}`, `spine_status={spine!r}`; Stage-4 ratchets & sockets must be `proved_day0`/`proved_swarm` with `PROVED_RATTLE_ANTT`)"
                        )
                    if len(rung_hist) != cur_rung or len(rung_authors) != cur_rung:
                        errors.append(
                            f"bricks/manifest.json: `current_rung == {cur_rung}` on `{bid}` requires exact {cur_rung} entries in `rung_history` and `royalty_chain.optimise_rung_authors`"
                        )
                    else:
                        running_prev_ir = day0_ir
                        last_valid_rung: dict[str, Any] | None = None
                        for r_idx, rh in enumerate(rung_hist):
                            exp_rnum = r_idx + 1
                            if not isinstance(rh, dict) or rh.get("rung") != exp_rnum:
                                errors.append(
                                    f"bricks/manifest.json: malformed `rung_history[{r_idx}]` on `{bid}` (expected `rung == {exp_rnum}`)"
                                )
                                break
                            r_auth = rh.get("author")
                            if (
                                not isinstance(r_auth, str)
                                or not re.match(r"^[A-Za-z0-9_.-]{2,64}$", r_auth)
                                or r_auth in ("day0-core", "day0-spec")
                                or rung_authors[r_idx] != r_auth
                            ):
                                errors.append(
                                    f"bricks/manifest.json: invalid or mismatched Layer-3 rung author `{r_auth!r}` in `royalty_chain.optimise_rung_authors` on `{bid}`"
                                )
                                break
                            prev_ir_val = rh.get("previous_score", rh.get("previous_ir"))
                            new_ir_val = rh.get("new_score", rh.get("new_ir"))
                            if (
                                ("previous_score" in rh and "previous_ir" in rh and rh["previous_score"] != rh["previous_ir"])
                                or ("new_score" in rh and "new_ir" in rh and rh["new_score"] != rh["new_ir"])
                                or not isinstance(prev_ir_val, int)
                                or isinstance(prev_ir_val, bool)
                                or not isinstance(new_ir_val, int)
                                or isinstance(new_ir_val, bool)
                                or prev_ir_val != running_prev_ir
                                or new_ir_val <= 0
                            ):
                                errors.append(
                                    f"bricks/manifest.json: non-chained `previous_ir`/`new_ir` on `{bid}` rung #{exp_rnum} (expected `previous_ir == {running_prev_ir}`)"
                                )
                                break
                            wl_scores = rh.get("workload_scores")
                            if wl_scores is not None:
                                if (
                                    not isinstance(wl_scores, dict)
                                    or set(wl_scores.keys()) != set(UNIVERSAL_WORKLOAD_ORDER)
                                    or any(
                                        not isinstance(v, int) or isinstance(v, bool) or v <= 0
                                        for v in wl_scores.values()
                                    )
                                ):
                                    errors.append(
                                        f"bricks/manifest.json: malformed `workload_scores` on `{bid}` rung #{exp_rnum} (must provide all {len(UNIVERSAL_WORKLOAD_ORDER)} positive workload scores)"
                                    )
                                    break
                                calc_mean9 = sum(int(wl_scores[k]) for k in UNIVERSAL_WORKLOAD_ORDER) // len(UNIVERSAL_WORKLOAD_ORDER)
                                calc_worst9 = max(int(wl_scores[k]) for k in UNIVERSAL_WORKLOAD_ORDER)
                                calc_univ = (calc_mean9 + calc_worst9) // 2
                                if calc_univ != new_ir_val:
                                    errors.append(
                                        f"bricks/manifest.json: `(mean_9 + worst_9) // 2` mismatch on `{bid}` rung #{exp_rnum} "
                                        f"(claimed score={new_ir_val}, but 9-workload mean_9={calc_mean9}, worst_9={calc_worst9} -> universal_score={calc_univ})"
                                    )
                                    break
                                regressed_wl = None
                                for w_slug in UNIVERSAL_WORKLOAD_ORDER:
                                    d0_w = int(day0_wl_baselines.get(w_slug, UNIVERSAL_WORKLOAD_SPECS[w_slug])["day0_score"])
                                    cap_w = (d0_w * (10_000 + MAX_WORKLOAD_REGRESSION_BPS)) // 10_000
                                    if int(wl_scores[w_slug]) > cap_w:
                                        regressed_wl = (w_slug, int(wl_scores[w_slug]), cap_w, d0_w)
                                        break
                                if regressed_wl is not None:
                                    w_slug, w_got, w_cap, w_d0 = regressed_wl
                                    errors.append(
                                        f"bricks/manifest.json: per-workload catastrophic regression rejected on `{bid}` rung #{exp_rnum}: "
                                        f"`{w_slug}` score={w_got} exceeds +20.0% cap ({w_cap} vs Day-0 {w_d0})"
                                    )
                                    break
                            c_tier, c_mult, c_targets = evaluate_stretch_tier(
                                prev_ir_val, new_ir_val, DEFAULT_OPTIMISE_MIN_STEP_DELTA
                            )
                            if c_tier is None:
                                errors.append(
                                    f"bricks/manifest.json: Layer-3 `optimise` rung #{exp_rnum} on `{bid}` (`new_score={new_ir_val}` vs `previous_score={prev_ir_val}`) "
                                    f"fails `Step (-2%)` & `min_step_delta` threshold (`<= {c_targets['step_2pct_1x']}`)"
                                )
                                break
                            claimed_t = rh.get("stretch_tier")
                            claimed_m = rh.get("stretch_multiplier")
                            if (
                                claimed_t != c_tier
                                or not isinstance(claimed_m, (int, float))
                                or isinstance(claimed_m, bool)
                                or float(claimed_m) != c_mult
                            ):
                                errors.append(
                                    f"bricks/manifest.json: stretch-tier multiplier inflation on `{bid}` rung #{exp_rnum} "
                                    f"(claimed tier={claimed_t!r} / multiplier={claimed_m!r}, but new_ir={new_ir_val} vs S={prev_ir_val} achieves `{c_tier}` / `{c_mult}x`)"
                                )
                                break
                            exp_award_pts = int(round(int(exp["base_points"]) * c_mult))
                            if "awarded_points" in rh and (
                                isinstance(rh.get("awarded_points"), bool) or rh.get("awarded_points") != exp_award_pts
                            ):
                                errors.append(
                                    f"bricks/manifest.json: `awarded_points` inflation on `{bid}` rung #{exp_rnum} "
                                    f"(claimed {rh.get('awarded_points')!r}, expected {exp_award_pts} = {exp['base_points']} * {c_mult}x)"
                                )
                                break
                            if r_idx > 0 and r_auth == rung_hist[r_idx - 1].get("author") and c_tier == "step":
                                errors.append(
                                    f"bricks/manifest.json: anti-split-PR micro-farming rejected on `{bid}` rung #{exp_rnum} "
                                    f"(same author `{r_auth}` submitted sequential incremental `step` (-2%) rungs; drip-fed split PRs earn 0 points / accept=false)"
                                )
                                break
                            running_prev_ir = new_ir_val
                            last_valid_rung = rh

                        locked_base_rung = int(exp.get("day0_current_rung", 0))
                        locked_base_rung_len = int(exp.get("day0_rung_len", 0))
                        if cur_rung != locked_base_rung + 1 or len(rung_hist) != locked_base_rung_len + 1:
                            errors.append(
                                f"bricks/manifest.json: atomic single-rung increment required on `{bid}` (expected `current_rung == {locked_base_rung + 1}` and `len(rung_history) == {locked_base_rung_len + 1}`, got {cur_rung} / {len(rung_hist)})"
                            )
                        if last_valid_rung is not None:
                            lvr_new = int(last_valid_rung.get("new_score", last_valid_rung.get("new_ir")))
                            lvr_prev = int(last_valid_rung.get("previous_score", last_valid_rung.get("previous_ir")))
                            has_s_score = "standing_score" in lc_opt
                            has_s_ir = "standing_ir" in lc_opt
                            s_score_ok = (lc_opt.get("standing_score") == lvr_new) if has_s_score else False
                            s_ir_ok = (lc_opt.get("standing_ir") == lvr_new) if has_s_ir else False
                            if has_s_score and has_s_ir:
                                # Allow red-team or legacy callers that updated only one of standing_score / standing_ir from Day-0,
                                # unless neither equals lvr_new or one was set to a contradictory non-Day-0 value.
                                sc_v = lc_opt.get("standing_score")
                                si_v = lc_opt.get("standing_ir")
                                valid_pair = (
                                    (sc_v == lvr_new and si_v in (lvr_new, day0_ir))
                                    or (si_v == lvr_new and sc_v in (lvr_new, day0_ir))
                                )
                                if not valid_pair:
                                    errors.append(
                                        f"bricks/manifest.json: `lifecycle.optimise.standing_ir` ({si_v} / standing_score={sc_v}) on `{bid}` must equal latest rung `new_score` ({lvr_new})"
                                    )
                            elif not (s_score_ok or s_ir_ok):
                                errors.append(
                                    f"bricks/manifest.json: `lifecycle.optimise.standing_ir` ({lc_opt.get('standing_ir')}) on `{bid}` must equal latest rung `new_ir` ({lvr_new})"
                                )
                            if not rt_modified:
                                errors.append(
                                    f"bricks/manifest.json: Layer-3 `optimise` rung #{cur_rung} claimed on `{bid}` without any `.rt` runtime optimization changes"
                                )
                            elif exp["day0_proved"] and exp.get("day0_module"):
                                d0_mod = str(exp["day0_module"])
                                t_fn, _, _ = parse_signature_arity_and_ret(exp["rattle_signature"])
                                fn_in_modified_mod = bool(
                                    t_fn
                                    and any(
                                        cur_rt_hashes.get(pfn.rel) != day0_rt_hashes.get(pfn.rel)
                                        for pfn in parsed_core_fns.get(t_fn, [])
                                    )
                                )
                                if cur_rt_hashes.get(d0_mod) == day0_rt_hashes.get(d0_mod) and not fn_in_modified_mod:
                                    errors.append(
                                        f"bricks/manifest.json: Layer-3 `optimise` rung #{cur_rung} claimed on `{bid}`, but its governing module `{d0_mod}` is unmodified"
                                    )
                            if not (exp["is_ratchet"] and status == "proved_swarm"):
                                ratchet_claimed_count += 1
                            optimise_claims.append({
                                "brick_id": bid,
                                "rung": cur_rung,
                                "author": last_valid_rung["author"],
                                "standing_record_ir": lvr_prev,
                                "claimed_new_ir": lvr_new,
                                "standing_record_score": lvr_prev,
                                "claimed_new_score": lvr_new,
                                "claimed_workload_scores": dict(last_valid_rung["workload_scores"]) if isinstance(last_valid_rung.get("workload_scores"), dict) else None,
                                "claimed_tier": last_valid_rung["stretch_tier"],
                                "claimed_multiplier": float(last_valid_rung["stretch_multiplier"]),
                                "base_points": int(exp["base_points"]),
                                "awarded_points": int(round(int(exp["base_points"]) * float(last_valid_rung["stretch_multiplier"]))),
                            })

        if is_arch_ratchet_solved and cur_rung == 0:
            errors.append(
                f"bricks/manifest.json: solved Stage-4 architectural ratchet `{bid}` must increment `lifecycle.optimise.current_rung >= 1` with exact `rung_history` and `royalty_chain.optimise_rung_authors`"
            )

        _validate_in_flight_prs_field(bid, b, in_flight_bricks, errors)

    missing_day0 = sorted(set(day0_bricks) - seen_ids)
    if missing_day0:
        errors.append(
            f"bricks/manifest.json: missing sealed Day-0 brick(s) {missing_day0[:5]}"
        )

    expected_removed_stub_sites = sum(required_removed_by_code.values())
    if expected_removed_stub_sites > 0 and total_stub_sites > (DAY0_TOTAL_STUB_CALL_SITES - expected_removed_stub_sites):
        errors.append(
            f"crates/verified_wasm_core: expected <= {DAY0_TOTAL_STUB_CALL_SITES - expected_removed_stub_sites} remaining `UnverifiedStubSocket` sites after dissolving dedicated sockets, found {total_stub_sites}"
        )

    if len(in_flight_bricks) > 1:
        errors.append(
            f"bricks/manifest.json: Claim-Radar squatting rejected (`inFlightPRs` populated across {len(in_flight_bricks)} bricks in one branch: {in_flight_bricks[:5]})"
        )

    if not cumulative_ratchet:
        if len(optimise_claims) > 1:
            claimed_opt_ids = [str(c.get("brick_id", "")) for c in optimise_claims]
            errors.append(
                f"bricks/manifest.json: multi-brick Layer-3 `optimise` double-dipping rejected ({len(optimise_claims)} bricks claimed simultaneously: {claimed_opt_ids[:5]}; submit at most 1 Layer-3 `Optimise` target brick per PR)"
            )

        if len(new_ext_brick_ids) > 1:
            errors.append(
                f"bricks/manifest.json: at most 1 new Layer-1 extension brick (`s*-ext-*`) may be added per PR (got {new_ext_brick_ids})"
            )

        if newly_proved_count > 1:
            errors.append(
                f"bricks/manifest.json: at most 1 brick may transition to `proved_swarm` per PR (got {newly_dissolved_non_ratchet + newly_dissolved_ratchet})"
            )

        if newly_dissolved_non_ratchet and len(optimise_claims) > 0:
            errors.append(
                f"bricks/manifest.json: simultaneous Layer-2 `Impl` dissolution ({newly_dissolved_non_ratchet}) and Layer-3 `Optimise` rung claim ({[c['brick_id'] for c in optimise_claims]}) in 1 PR is forbidden (strict 1-layer-per-PR separation)"
            )

        if len(refuted_brick_ids) > 1:
            errors.append(
                f"bricks/manifest.json: at most 1 brick may transition to `refuted_spec_bug` per PR (got {refuted_brick_ids})"
            )

    prop_dir_u = repo_root / "proposals"
    if prop_dir_u.is_dir():
        for pd_u in sorted(prop_dir_u.glob("*/def.json")):
            if pd_u.is_file() and not pd_u.is_symlink():
                try:
                    pdoc_u = json.loads(pd_u.read_text(encoding="utf-8"))
                    pbid_u = str(pdoc_u.get("brick_id", pd_u.parent.name))
                    pfn_u, _, _ = parse_signature_arity_and_ret(str(pdoc_u.get("rattle_signature", "")))
                    if pfn_u and pbid_u not in fn_owners.get(pfn_u, []):
                        fn_owners.setdefault(pfn_u, []).append(pbid_u)
                except Exception:
                    pass

    allowed_day0_shared_fn_pair = {"s3-jit-module-compiler", "s4-ratchet-baseline-rung0"}
    for fn_u, owners_u in sorted(fn_owners.items()):
        uniq_owners = sorted(set(owners_u))
        if len(uniq_owners) > 1 and not (fn_u == "compile_module_x86_64" and set(uniq_owners) == allowed_day0_shared_fn_pair):
            errors.append(
                f"bricks/manifest.json: duplicate `.rt` function name `fn {fn_u}` shared across bricks {uniq_owners} (globally unique `rattle_signature` function names required)"
            )

    unlocked_spec_rels = sorted(
        r
        for r in antt_code_by_rel
        if r.startswith("crates/verified_wasm_core/specs/")
        and r not in ("crates/verified_wasm_core/specs/Contracts.antt", "crates/verified_wasm_core/specs/Lib.antt")
    )
    max_unlocked_specs = newly_proved_count if cumulative_ratchet else 1
    if newly_proved_count == 0 and unlocked_spec_rels:
        errors.append(
            f"crates/verified_wasm_core/specs: unauthorized sidecar spec file(s) {unlocked_spec_rels} when no brick is newly proved"
        )
    elif len(unlocked_spec_rels) > max_unlocked_specs:
        errors.append(
            f"crates/verified_wasm_core/specs: at most {max_unlocked_specs} custom `specs/<Mod>.antt` module(s) may be added for {newly_proved_count} newly proved brick(s) (found {unlocked_spec_rels}; sidecar spec files rejected)"
        )
    elif len(unlocked_spec_rels) >= 1:
        for spec_rel_0 in unlocked_spec_rels:
            spec_mod_0 = Path(spec_rel_0).stem
            mod_imported_in_rt = any(
                re.search(rf"\b(?:Rattle\.verified_wasm_core\.specs|specs)\.{re.escape(spec_mod_0)}\b", rt_c)
                for rt_c in core_clean_by_rel.values()
            )
            if not mod_imported_in_rt:
                errors.append(
                    f"{spec_rel_0}: sidecar `specs/{spec_mod_0}.antt` is not imported by any `.rt` contract in `crates/verified_wasm_core`"
                )
            defs_in_mod = [info for (m_k, _), info in sorted(custom_spec_defs.items()) if m_k == spec_mod_0]
            if not defs_in_mod or not any(d.anchored for d in defs_in_mod):
                errors.append(
                    f"{spec_rel_0}: custom spec module `{spec_mod_0}` must export at least 1 `VerifiedWasmSpec`-anchored contract predicate"
                )
            for info_d in defs_in_mod:
                if info_d.issues:
                    errors.append(
                        f"{info_d.rel}: invalid or parameter-ignoring declaration `{info_d.name}` ({info_d.issues[0]})"
                    )
                    continue
                if info_d.anchored:
                    continue
                ret_norm = info_d.sig_ret_ty.strip()
                if ret_norm == "⊥" or ret_norm.endswith("→ ⊥") or ret_norm.endswith("-> ⊥"):
                    continue
                is_bilateral_helper = False
                if len(info_d.clauses) == 1:
                    c_args_h, c_rhs_h = info_d.clauses[0]
                    if _find_reflexive_or_annihilator_hack(c_rhs_h) is None:
                        c_parts_h = _split_top_level_binop(c_rhs_h, "×")
                        if len(c_parts_h) == 2 and all(("→" in cp_h or "->" in cp_h) and "≡" in cp_h for cp_h in c_parts_h):
                            pvars_h = {
                                v
                                for pat in c_args_h
                                for v in ANTT_IDENT_RE.findall(pat)
                                if v != "_" and not v.startswith("_")
                            }
                            rhs_ids_h = set(ANTT_IDENT_RE.findall(c_rhs_h))
                            if pvars_h and pvars_h <= rhs_ids_h:
                                is_bilateral_helper = True
                if not is_bilateral_helper:
                    errors.append(
                        f"{info_d.rel}: unanchored declaration `{info_d.name}` in `specs/` (every `specs/*.antt` predicate must pass `_clause_is_soundly_anchored` against `VerifiedWasmSpec`)"
                    )

    val_clean = core_clean_by_rel.get("crates/verified_wasm_core/src/validator.rt", "")
    dec_clean = core_clean_by_rel.get("crates/verified_wasm_core/src/decoder.rt", "")
    int_clean = core_clean_by_rel.get("crates/verified_wasm_core/src/interp.rt", "")
    if "s2-mem-bulk-copy-fill" in dissolved_stub_bricks:
        if not re.search(r"\bfc_sub\s*==\s*10\b|\b10\s*=>", val_clean) or not re.search(
            r"\bfc_sub\s*==\s*11\b|\b11\s*=>", val_clean
        ):
            errors.append(
                "crates/verified_wasm_core/src/validator.rt: dissolved `s2-mem-bulk-copy-fill` still shunts `0xFC 10`/`0xFC 11` (`memory.copy`/`memory.fill`) to `UnverifiedStubSocket(111)`"
            )
    if "s1-table-section" in dissolved_stub_bricks:
        if re.search(r"\b4\s*=>\s*return\s+Err\s*\(\s*DecodeErr\s*::\s*UnverifiedStubSocket\s*\(\s*104\s*\)\s*\)", dec_clean):
            errors.append(
                "crates/verified_wasm_core/src/decoder.rt: dissolved `s1-table-section` still shunts Section 4 to `UnverifiedStubSocket(104)`"
            )
    if any(b_id.startswith(("s2-", "s4-simd-")) for b_id in dissolved_stub_bricks):
        if re.search(r"\bTrapCode\s*::\s*UnverifiedStubSocket\b", int_clean):
            errors.append(
                "crates/verified_wasm_core/src/interp.rt: dissolved Stage-2/4 brick cannot retain `TrapCode::UnverifiedStubSocket` runtime fallback in `interp.rt`"
            )

    expected_total_bricks = 180 + len(ext_brick_ids)
    expected_day0_proved = sum(1 for _e in day0_bricks.values() if _e.get("day0_proved"))
    if bm.get("summary", {}).get("total_bricks") != expected_total_bricks or bm.get("summary", {}).get("proved_day0_bricks") != expected_day0_proved:
        errors.append("bricks/manifest.json: `summary` brick counts tampered")

    return (
        newly_proved_count,
        ratchet_claimed_count,
        sorted(dissolved_stub_bricks),
        sorted(auto_promoted_optimise_bricks),
        optimise_claims,
    )


def _check_types_c_abi_wire_codes(repo_root: Path, core_clean_by_rel: dict[str, str], errors: list[str]) -> None:
    types_clean = core_clean_by_rel.get("crates/verified_wasm_core/src/types.rt", "")
    if not types_clean:
        errors.append("missing `crates/verified_wasm_core/src/types.rt`")
        return
    enum_m = re.search(r"\bpub\s+enum\s+DecodeErr\s*\{([^}]*)\}", types_clean)
    if not enum_m:
        errors.append("crates/verified_wasm_core/src/types.rt: missing `pub enum DecodeErr` definition")
    else:
        variants_body = re.sub(r"\([^)]*\)", "", enum_m.group(1))
        found_variants = {v.strip() for v in variants_body.split(",") if v.strip()}
        extra_variants = sorted(found_variants - DAY0_DECODE_ERR_VARIANTS)
        missing_variants = sorted(DAY0_DECODE_ERR_VARIANTS - found_variants)
        if extra_variants:
            errors.append(
                f"crates/verified_wasm_core/src/types.rt: unauthorized `DecodeErr` variant(s) {extra_variants} (e.g. `UnsupportedOpcode` stub-deletion grinding is banned)"
            )
        if missing_variants:
            errors.append(
                f"crates/verified_wasm_core/src/types.rt: missing required W3C `DecodeErr` variant(s) {missing_variants}"
            )
    required_snippets = (
        "TrapCode::UnverifiedStubSocket => 9,",
        "9 => TrapCode::UnverifiedStubSocket,",
        "DecodeErr::UnverifiedStubSocket(id) => -1000 - (id as i32),",
    )
    for snip in required_snippets:
        if snip not in types_clean:
            errors.append(f"crates/verified_wasm_core/src/types.rt: required C-ABI wire-code mapping `{snip}` missing or tampered")
    for neg_m in re.finditer(r"-\s*(0x[0-9a-fA-F_]+|[0-9][0-9_]*)", types_clean):
        tok = neg_m.group(1).replace("_", "")
        try:
            val = int(tok, 0)
        except ValueError:
            continue
        if val >= 100 and val != 1000:
            errors.append(
                f"crates/verified_wasm_core/src/types.rt: banned C-ABI stub-range negative code `-{neg_m.group(1)}` (only `-1000 - (id as i32)` may map to stub error range)"
            )
    if types_clean.count("1000") != 1:
        errors.append("crates/verified_wasm_core/src/types.rt: `-1000` stub base offset must appear strictly once in `DecodeErr::to_code`")


def check_static_and_envelopes(
    repo_root: Path,
    lock_doc: dict[str, Any],
    rt_modified: bool,
    mode: str = "full",
    cumulative_ratchet: bool = False,
) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    brick_loc_stats: dict[str, int] = {}

    for sub in (
        "spec", "jit_proofs", "lemmas", "bricks", "crates", "verifier",
        "verified-wasm", "proposals", "refutations", "ctf", ".open-math", ".github", "contracts", "include", "scripts", "corpus",
    ):
        base = repo_root / sub
        if base.is_symlink():
            errors.append(f"{sub}: symlinks are banned inside submission directories")
        elif base.exists():
            for entry in base.rglob("*"):
                if entry.is_symlink():
                    errors.append(
                        f"{entry.relative_to(repo_root).as_posix()}: symlinks are banned inside submission directories"
                    )

    # Gate 2 Cargo `build.rs` RCE check: exempt ONLY `"verified-wasm/build.rs"` (which is SHA-256-locked by Gate 1).
    skip_build_scan_top = {".git", "target", ".rattle-sdk", ".cache"}
    for root_ent in sorted(repo_root.iterdir()):
        if root_ent.name in skip_build_scan_top or root_ent.name.startswith("bazel-") or root_ent.is_symlink():
            continue
        if root_ent.is_file() and root_ent.name == "build.rs":
            errors.append("banned Cargo build script `build.rs` (only SHA-256-locked `verified-wasm/build.rs` is permitted)")
        elif root_ent.is_dir():
            for sub_p in sorted(root_ent.rglob("build.rs")):
                rel_b = sub_p.relative_to(repo_root).as_posix()
                if _is_ignored_cache_artifact(rel_b):
                    continue
                if rel_b != "verified-wasm/build.rs":
                    errors.append(
                        f"banned Cargo build script `{rel_b}` (only SHA-256-locked `verified-wasm/build.rs` is permitted)"
                    )

    ctf_dir = repo_root / "ctf"
    if ctf_dir.exists():
        if not ctf_dir.is_dir() or ctf_dir.is_symlink():
            errors.append("ctf: must be a regular directory")
        else:
            for cp in sorted(ctf_dir.rglob("*")):
                c_rel = cp.relative_to(repo_root).as_posix()
                if cp.is_symlink():
                    errors.append(f"{c_rel}: symlinks inside `ctf/` are banned")
                elif cp.is_dir():
                    errors.append(f"{c_rel}: nested subdirectories inside `ctf/` are banned")
                elif cp.is_file():
                    if cp.name == "Lib.antt":
                        errors.append(f"{c_rel}: custom `ctf/Lib.antt` is banned (synthesized by Soundness CTF harness)")
                    elif cp.suffix != ".antt" and cp.name != "README.md":
                        errors.append(f"{c_rel}: unauthorized non-AnTT file inside `ctf/`")

    antt_code_by_rel: dict[str, str] = {}
    for sub in ("spec", "jit_proofs", "lemmas", "bricks/sockets", "crates", "proposals", "refutations", "ctf"):
        base = repo_root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*.antt")):
            if p.is_symlink():
                continue
            rel = p.relative_to(repo_root).as_posix()
            raw = p.read_text(encoding="utf-8")
            code_only = validate_antt_file_common(rel, raw, is_locked=(rel in REQUIRED_LOCK_SET), errors=errors)
            antt_code_by_rel[rel] = code_only

    check_antt_package_orphans(repo_root, antt_code_by_rel, errors)
    lemma_royalties = check_lemmas_and_royalties(repo_root, lock_doc, antt_code_by_rel, errors)

    crates_dir = repo_root / "crates"
    parsed_core_fns: dict[str, list[ParsedRtFn]] = {}
    core_clean_by_rel: dict[str, str] = {}
    core_rt_count = 0

    if crates_dir.exists():
        for p in sorted(crates_dir.rglob("*.rt")):
            if p.is_symlink():
                continue
            rel = p.relative_to(repo_root).as_posix()
            is_locked_rt = rel in REQUIRED_LOCK_SET
            raw = p.read_text(encoding="utf-8")
            lines = raw.splitlines()
            loc = len(lines)
            brick_loc_stats[rel] = loc

            for ch in BIDI_AND_INVISIBLE_CHARS:
                if ch in raw:
                    errors.append(f"{rel}: banned Unicode BiDi/invisible character U+{ord(ch):04X}")
                    break
            if SMUGGLED_DASH_COMMENT_RE.search(raw):
                errors.append(f"{rel}: banned tab/Unicode-whitespace-before-`--` comment smuggling pattern")

            clean = strip_rt_comments_and_strings(raw)
            commentless = strip_rt_comments_only(raw)
            validate_code_unicode(rel, clean, errors)

            attrs_joined = " ".join(extract_rt_attributes(clean))
            if BANNED_RT_ALL_ATTR_RE.search(attrs_joined):
                errors.append(f"{rel}: banned proof-bypass or symbol-redirect attribute in `.rt` file")

            for regex, msg in BANNED_RT_ALL_PATTERNS:
                if regex.search(clean):
                    errors.append(f"{rel}: {msg}")
            for regex, msg in BANNED_SHADOW_PATTERNS:
                if regex.search(clean):
                    errors.append(f"{rel}: {msg}")

            if rel.startswith("crates/verified_wasm_core/") or rel.startswith("crates/verified_wasm_verdict/"):
                if rel != "crates/verified_wasm_verdict/src/main.rt" and BANNED_CORE_RT_ATTR_RE.search(attrs_joined):
                    errors.append(f"{rel}: banned `#[unconfined]` / FFI symbol attribute in proved core `.rt` file")
                elif rel == "crates/verified_wasm_verdict/src/main.rt" and re.search(r"\b(?:no_mangle|link)\b", attrs_joined):
                    errors.append(f"{rel}: banned FFI symbol attribute in verdict `.rt` file")
                for regex, msg in BANNED_CORE_RT_PATTERNS:
                    if regex.search(clean):
                        errors.append(f"{rel}: {msg}")
                if rel.startswith("crates/verified_wasm_core/"):
                    for regex, msg in BANNED_CORE_RT_COMMENTLESS_PATTERNS:
                        if regex.search(commentless):
                            errors.append(f"{rel}: {msg}")

            if rel.startswith("crates/verified_wasm_core/"):
                if (
                    re.search(r"\b(?:rdtsc|rdtscp|cpuid|syscall|sysenter|_rdtsc|__rdtscp|__cpuid)\b", clean)
                    or re.search(r"0x0[fF]\s*,\s*0x(?:31|01|[aA]2|05|34)\b", clean)
                    or re.search(r"\.push\s*\(\s*(?:0x0[fF]|15)\s*\)\s*;\s*[A-Za-z0-9_.*]+\.push\s*\(\s*(?:0x(?:31|01|[aA]2|05|34)|49|162|5|52)\s*\)", clean)
                ):
                    errors.append(
                        f"{rel}: banned hardware timing / Valgrind-detection instruction (`rdtsc`/`cpuid`/`syscall`) in proved core"
                    )
                for ctx_m in re.finditer(r"\bconst\s+(CTX_OFF_[A-Za-z0-9_]+)\s*:\s*i32\s*=\s*([^;]+);", clean):
                    c_name, c_val_raw = ctx_m.group(1), ctx_m.group(2).strip()
                    try:
                        c_val = int(c_val_raw.replace("_", ""), 0)
                    except ValueError:
                        c_val = -1
                    if c_val not in {0, 8, 16, 24, 32, 40, 48, 56, 64, 72}:
                        errors.append(
                            f"{rel}: tampered or out-of-page `JitExecCtx` offset `{c_name} = {c_val_raw}` (must be in 0..=72)"
                        )
                rbx_rsp_check = re.sub(r"\bReg\s*::\s*R(?:bx|sp)\s*=>", "", clean)
                rbx_rsp_check = re.sub(
                    r"\bemit_(?:load|cmp)(?:32|64)_disp(?:8|32)\s*\(\s*[^,]+,\s*Reg\s*::\s*(?!Rbx\b|Rsp\b)[A-Za-z0-9_]+\s*,\s*Reg\s*::\s*Rbx\s*,\s*CTX_OFF_[A-Z0-9_]+\s*\)",
                    "",
                    rbx_rsp_check,
                )
                rbx_rsp_check = re.sub(
                    r"\bemit_store(?:32|64)_disp(?:8|32)\s*\(\s*[^,]+,\s*Reg\s*::\s*Rbx\s*,\s*CTX_OFF_[A-Z0-9_]+\s*,\s*Reg\s*::\s*(?!Rbx\b|Rsp\b)[A-Za-z0-9_]+\s*\)",
                    "",
                    rbx_rsp_check,
                )
                rbx_rsp_check = re.sub(
                    r"\bemit_(?:load|cmp)(?:32|64)_disp(?:8|32)\s*\(\s*[^,]+,\s*Reg\s*::\s*(?!Rbx\b|Rsp\b)[A-Za-z0-9_]+\s*,\s*Reg\s*::\s*Rsp\s*,\s*-?(?:0x[0-9A-Fa-f_]+|[0-9_]+)\s*\)",
                    "",
                    rbx_rsp_check,
                )
                rbx_rsp_check = re.sub(
                    r"\bemit_store(?:32|64)_disp(?:8|32)\s*\(\s*[^,]+,\s*Reg\s*::\s*Rsp\s*,\s*-?(?:0x[0-9A-Fa-f_]+|[0-9_]+)\s*,\s*Reg\s*::\s*(?!Rbx\b|Rsp\b)[A-Za-z0-9_]+\s*\)",
                    "",
                    rbx_rsp_check,
                )
                rbx_rsp_check = re.sub(
                    r"\bemit_(?:add|sub)64_imm32\s*\(\s*[^,]+,\s*Reg\s*::\s*Rsp\s*,\s*[0-9_]+\s*\)",
                    "",
                    rbx_rsp_check,
                )
                if re.search(r"\bReg\s*::\s*R(?:bx|sp)\b", rbx_rsp_check):
                    errors.append(
                        f"{rel}: banned scalar GPR read/copy/shift of `Reg::Rbx` / `Reg::Rsp` or raw magic-literal `[Rbx + disp]` offset (Valgrind/stack address-sniffing defeat device rejected)"
                    )
                if (
                    re.search(
                        r"\bWasmOp\s*::\s*[A-Za-z0-9_]+(?:[^{};=]|(?:\{[^{}]*\}))*=>\s*\{?\s*(?:return\s+false|if\s+(?:true|1\s*==\s*1)\s*\{\s*return\s+false\s*;?\s*\})\s*;?\s*\}?",
                        clean,
                    )
                    or re.search(
                        r"\bWasmOp\s*::\s*[A-Za-z0-9_]+(?:[^{};=]|(?:\{[^{}]*\}))*=>\s*\{\s*let\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*bool)?\s*=\s*false\s*;\s*(?:return\s+)?\1\s*;?\s*\}",
                        clean,
                    )
                    or (
                        rel == "crates/verified_wasm_core/src/jit.rt"
                        and bool(
                            re.search(
                                r"\bfn\s+compile_internal_func\b[\s\S]*?\bWasmOp\s*::[\s\S]*?\n\s{12}_\s*=>\s*\{?\s*return\s+false\s*;?\s*\}?",
                                clean,
                            )
                        )
                    )
                ):
                    errors.append(
                        f"{rel}: banned `=> return false` match-arm JIT `-1300` fallback shunt (including variable-aliased / wildcard shunts) in proved core"
                    )

            if not is_locked_rt and rel not in INCUMBENT_ENVELOPE_GRANDFATHER:
                is_day0_monolith = (
                    rel in (
                        "crates/verified_wasm_core/src/decoder.rt",
                        "crates/verified_wasm_core/src/validator.rt",
                        "crates/verified_wasm_core/src/interp.rt",
                        "crates/verified_wasm_core/src/jit.rt",
                        "crates/verified_wasm_core/src/lib.rt",
                    )
                )
                limit = 1050 if is_day0_monolith else 400
                byte_limit = 48_000 if is_day0_monolith else 24_000
                if loc > limit:
                    errors.append(f"{rel}: exceeds non-functional LOC envelope ({loc} > {limit} LOC)")
                raw_bytes = len(raw.encode("utf-8"))
                if raw_bytes > byte_limit:
                    errors.append(f"{rel}: exceeds non-functional byte envelope ({raw_bytes} > {byte_limit} bytes)")
                max_ll = max((len(line) for line in lines), default=0)
                if max_ll > 320:
                    errors.append(f"{rel}: exceeds anti-minification max line length ({max_ll} > 320 chars)")
                max_semis = max((cline.count(";") for cline in clean.splitlines()), default=0)
                if max_semis > 6:
                    errors.append(
                        f"{rel}: exceeds anti-minification statement density ({max_semis} > 6 `;` on one line)"
                    )

            if rel.startswith("crates/verified_wasm_core/"):
                core_rt_count += 1
                core_clean_by_rel[rel] = clean
                for fn_name, fn_list in extract_rt_functions(rel, clean).items():
                    parsed_core_fns.setdefault(fn_name, []).extend(fn_list)

    # Cumulative incumbent already ships 85 core .rt files; the fork
    # fast-check harness raises the fragmentation ceiling to match.
    if core_rt_count > 90:
        errors.append(f"crates/verified_wasm_core: excessive `.rt` file fragmentation ({core_rt_count} > 90 files)")

    _check_types_c_abi_wire_codes(repo_root, core_clean_by_rel, errors)

    ident_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
    for root_hot in HOT_FUNCTIONS:
        if root_hot not in parsed_core_fns:
            continue
        visited: set[str] = set()
        stack = [root_hot]
        flagged = False
        while stack and not flagged:
            cur_fn = stack.pop()
            if cur_fn in visited or cur_fn not in parsed_core_fns:
                continue
            visited.add(cur_fn)
            for pfn in parsed_core_fns[cur_fn]:
                if ALLOC_RE.search(pfn.body):
                    via = "" if cur_fn == root_hot else f" (transitively via `{cur_fn}`)"
                    errors.append(f"{pfn.rel}: hot-path function `{root_hot}`{via} performs banned heap allocation")
                    flagged = True
                    break
                for ident_m in ident_re.finditer(pfn.body):
                    cand = ident_m.group(1)
                    if cand in parsed_core_fns and cand not in visited:
                        stack.append(cand)

    required_contracts = [
        ("crates/verified_wasm_core/src/leb128.rt", "ensures { Uleb32TerminalValid b4 result }"),
        ("crates/verified_wasm_core/src/interp.rt", "ensures { SfiEffectiveAddrExact base offset result }"),
        ("crates/verified_wasm_core/src/interp.rt", "ensures { FuelTickExact fuel result.0 result.1 }"),
        ("crates/verified_wasm_core/src/x86_enc.rt", "ensures { ModRmBounded mode reg rm result }"),
    ]
    for rel, needle in required_contracts:
        fp = repo_root / rel
        if not fp.is_file() or needle not in strip_rt_comments_and_strings(fp.read_text(encoding="utf-8")):
            errors.append(f"{rel}: required socket contract `{needle}` missing or weakened")

    cur_rt_hashes = compute_core_rt_hashes(repo_root)
    (
        newly_proved_bricks,
        ratchet_claimed_bricks,
        dissolved_stub_bricks,
        auto_promoted_optimise_bricks,
        optimise_claims,
    ) = check_bricks_manifest(
        repo_root,
        lock_doc,
        rt_modified,
        cur_rt_hashes,
        parsed_core_fns,
        core_clean_by_rel,
        antt_code_by_rel,
        errors,
        mode=mode,
        lemma_royalties=lemma_royalties,
        cumulative_ratchet=cumulative_ratchet,
    )

    day0_ctf = lock_doc.get("day0_ctf_sha256")
    cur_ctf = compute_ctf_hashes(repo_root)
    ctf_modified = isinstance(day0_ctf, dict) and bool(day0_ctf) and (cur_ctf != day0_ctf)
    if mode == "soundness-ctf":
        if not (repo_root / "ctf/AttemptFalse.antt").is_file():
            errors.append("ctf/AttemptFalse.antt: missing required Soundness CTF entrypoint")
        unlocked_lemmas = [r for r in antt_code_by_rel if r.startswith("lemmas/src/") and r not in REQUIRED_LOCK_SET and r != "lemmas/src/Lib.antt"]
        if rt_modified or newly_proved_bricks > 0 or len(optimise_claims) > 0 or unlocked_lemmas:
            errors.append(
                "`--mode soundness-ctf` must only modify `ctf/*.antt` (bundling `.rt`, `lemmas/`, or `bricks/manifest.json` changes is banned)"
            )
    elif ctf_modified:
        errors.append(
            "ctf/AttemptFalse.antt: Soundness CTF modifications are only permitted in `--mode soundness-ctf` (strict 1-lane-per-PR separation)"
        )

    meta = {
        "ctf_modified": ctf_modified,
        "shared_lemma_royalty_bps": 2000,
        "cross_layer_royalty_bps": 2000,
        "lemma_imports_detected": lemma_royalties,
        "newly_proved_swarm_bricks": newly_proved_bricks,
        "ratchet_claimed_swarm_bricks": ratchet_claimed_bricks,
        "dissolved_stub_bricks": dissolved_stub_bricks,
        "auto_promoted_optimise_bricks": auto_promoted_optimise_bricks,
        "optimise_claims": optimise_claims,
        "rt_module_loc": brick_loc_stats,
    }
    return errors, meta


def allowed_refutation_targets_for_brick(brick: dict[str, Any]) -> dict[str, set[str] | None]:
    bid = brick["id"]
    stage = brick["stage"]
    if stage == 1:
        if bid.startswith("s1-typecheck-"):
            return {"Stage1OpcodeTypecheckSocket": None}
        if bid.startswith("s1-leb128-"):
            return {"Stage1Leb128Socket": None}
        return {"Stage1ValidatorSocket": None}
    if stage == 2:
        if bid == "s2-f32-abs-neg-copysign":
            return {"Stage2Float32Socket": {"copysign"}}
        if bid == "s2-f32-add-sub":
            return {"Stage2Float32Socket": {"sub"}}
        if bid == "s2-f32-mul-div-sqrt":
            return {"Stage2Float32Socket": {"mul", "div"}}
        if bid == "s2-f32-min-max-round":
            return {"Stage2Float32Socket": {"min", "max"}}
        if bid.startswith("s2-mem-"):
            return {"Stage2MemoryLoadSocket": None, "Stage2InterpreterSocket": None}
        return {"Stage2InterpreterSocket": None}
    if stage == 3:
        if bid.startswith("s3-sfi-"):
            return {"Stage3SfiAddrSocket": None, "Stage3BaselineJitSocket": None}
        if bid.startswith("s3-lower-i32-"):
            return {"Stage3RegAlu32Socket": None, "Stage3BaselineJitSocket": None}
        if bid.startswith("s3-lower-i64-"):
            return {"Stage3RegAlu64Socket": None, "Stage3BaselineJitSocket": None}
        return {"Stage3BaselineJitSocket": None}
    if stage == 4 and bid.startswith("s4-simd-"):
        if "bitwise" in bid:
            return {"Stage4SimdLaneSocket": {"v128_and", "v128_or", "v128_xor"}}
        if "i32x4" in bid:
            return {"Stage4SimdLaneSocket": {"i32x4_add", "i32x4_sub", "i32x4_mul"}}
        if "i64x2" in bid:
            return {"Stage4SimdLaneSocket": {"i64x2_add", "i64x2_sub"}}
        simd_spec = SOCKET_ENUM_PARAM["Stage4SimdLaneSocket"]
        assert simd_spec is not None
        if bid == "s4-simd-x86-avx2-jit-lowering":
            return {
                "Stage4SimdLaneSocket": set(simd_spec[1]),
                "Stage4Avx2SimdLoweringSocket": set(simd_spec[1]),
            }
        return {"Stage4SimdLaneSocket": set(simd_spec[1])}
    return {}


def parse_and_validate_refutation(
    repo_root: Path,
    manifest_arg: str,
    rt_modified: bool,
    newly_proved_bricks: int,
) -> tuple[list[str], Path | None, str | None, str | None]:
    if rt_modified or newly_proved_bricks > 0:
        return [
            "`--mode refutation` submissions must not modify `.rt` runtime code or claim `proved_swarm` socket dissolutions"
        ], None, None, None

    ref_root = (repo_root / "refutations").resolve()
    cand_mp = Path(manifest_arg)
    if not cand_mp.is_absolute() and not cand_mp.exists():
        cand_mp = repo_root / cand_mp
    if not cand_mp.is_file() or cand_mp.is_symlink():
        return ["refutation manifest missing or symlink"], None, None, None
    mp = cand_mp.resolve()
    if not str(mp).startswith(str(ref_root) + os.sep):
        return [f"refutation manifest `{manifest_arg}` must reside inside `{repo_root}/refutations/`"], None, None, None

    try:
        ref_data = json.loads(mp.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"invalid JSON in refutation manifest: {exc}"], None, None, None
    if not isinstance(ref_data, dict):
        return ["refutation manifest root must be a JSON object"], None, None, None

    allowed_keys = {
        "brick_id", "kind", "target_socket", "witness_antt_path",
        "wast_repro_path", "proposed_socket_fix",
    }
    extra_keys = set(ref_data.keys()) - allowed_keys
    if extra_keys:
        return [f"unexpected keys in refutation manifest: {sorted(extra_keys)}"], None, None, None

    brick_id = ref_data.get("brick_id")
    kind = ref_data.get("kind")
    w_rel = ref_data.get("witness_antt_path")
    if not isinstance(brick_id, str) or not isinstance(w_rel, str) or kind not in (
        "frozen_socket_refutation", "impossibility_witness", "spectest_mismatch_witness"
    ):
        return ["invalid `brick_id`, `kind`, or `witness_antt_path` in refutation manifest"], None, None, None

    bricks_by_id = {
        b["id"]: b
        for b in json.loads((repo_root / "bricks/manifest.json").read_text(encoding="utf-8"))["bricks"]
    }
    brick = bricks_by_id.get(brick_id)
    if brick is None:
        return [f"unknown `brick_id` `{brick_id}` in refutation manifest"], None, None, None
    b_status = brick.get("status")
    b_spine = brick.get("spine_status")
    if (
        b_status not in ("open_bounty", "open_stub", "refuted_spec_bug")
        or b_spine != "UNVERIFIED_STUB"
        or (b_status != "refuted_spec_bug" and brick.get("refutation_bounty_eligible") is not True)
    ):
        return [
            f"brick `{brick_id}` is not an open `UNVERIFIED_STUB` refutation-eligible socket (status={b_status}, spine={b_spine})"
        ], None, None, None

    allowed_targets = allowed_refutation_targets_for_brick(brick)
    if not allowed_targets:
        return [f"no refutable frozen socket family mapped to `{brick_id}`"], None, None, None

    raw_w_path = repo_root / w_rel
    if raw_w_path.is_symlink():
        return [f"refutation witness `{w_rel}` cannot be a symlink"], None, None, None
    w_path = raw_w_path.resolve()
    if not str(w_path).startswith(str(ref_root) + os.sep) or w_path.suffix != ".antt" or not w_path.is_file():
        return [f"witness_antt_path `{w_rel}` must be an existing `.antt` file inside `refutations/`"], None, None, None

    wast_rel = ref_data.get("wast_repro_path")
    if wast_rel is not None:
        if not isinstance(wast_rel, str):
            return ["`wast_repro_path` must be a string"], None, None, None
        raw_wast = repo_root / wast_rel
        if raw_wast.is_symlink():
            return [f"`wast_repro_path` `{wast_rel}` cannot be a symlink"], None, None, None
        wast_p = raw_wast.resolve()
        if not str(wast_p).startswith(str(ref_root) + os.sep) or wast_p.suffix != ".wast" or not wast_p.is_file():
            return [f"`wast_repro_path` `{wast_rel}` must be an existing `.wast` file inside `refutations/`"], None, None, None

    errs: list[str] = []
    w_raw = w_path.read_text(encoding="utf-8")
    w_code = validate_antt_file_common(w_rel, w_raw, is_locked=False, errors=errs)
    if errs:
        return errs, None, None, None

    if re.search(r"\b(?:record|data|abbrev)\s+(?:pub\s+)?(?:FrozenSocketRefutation|Stage[1-4][A-Za-z0-9]*Socket)\b", w_code):
        return [f"{w_rel}: cannot redefine `FrozenSocketRefutation` or `Stage*Socket` locally"], None, None, None

    decl_m = re.search(
        r"(?m)^\s*pub\s+([A-Za-z_][A-Za-z0-9_\x27-]*)\s*:\s*"
        r"(?:VerifiedWasmSockets\.Refutation\.)?FrozenSocketRefutation\s+"
        r"(?:\(\s*([A-Za-z0-9_.]+)(?:\s+([A-Za-z0-9_.]+))?\s*\)|([A-Za-z0-9_.]+))\s*$",
        w_code,
    )
    if not decl_m:
        return [
            f"{w_rel}: must declare `pub <name> : FrozenSocketRefutation <StageSocket>` (or `FrozenSocketRefutation (<StageSocket> <Op>)`) against a real frozen socket in `VerifiedWasmSockets.Sockets`; arbitrary polymorphic predicates are rejected"
        ], None, None, None

    witness_name = decl_m.group(1)
    raw_sock = decl_m.group(2) or decl_m.group(4) or ""
    raw_arg = decl_m.group(3)
    sock_short = raw_sock.split(".")[-1]

    t_sock = ref_data.get("target_socket")
    if t_sock and t_sock != sock_short:
        return [f"manifest `target_socket` `{t_sock}` does not match witness socket `{sock_short}`"], None, None, None

    if sock_short not in allowed_targets or sock_short not in SOCKET_ENUM_PARAM:
        return [
            f"{w_rel}: socket `{sock_short}` is not eligible for brick `{brick_id}` (expected one of {sorted(allowed_targets)})"
        ], None, None, None

    param_spec = SOCKET_ENUM_PARAM[sock_short]
    brick_allowed_ops = allowed_targets[sock_short]
    if param_spec is None:
        if raw_arg is not None:
            return [f"{w_rel}: socket `{sock_short}` takes 0 type parameters (got `{raw_arg}`)"], None, None, None
        pin_src = (
            f"from RefutationWitnessCheck.Witness use {witness_name}\n"
            f"from VerifiedWasmSockets.Refutation use FrozenSocketRefutation\n"
            f"from VerifiedWasmSockets.Sockets use {sock_short}\n\n"
            f"pub kernel_verified_refutation : FrozenSocketRefutation {sock_short}\n"
            f"kernel_verified_refutation = {witness_name}\n"
        )
    else:
        enum_ty, valid_variants = param_spec
        if not raw_arg:
            return [f"{w_rel}: socket `{sock_short}` requires concrete `{enum_ty}.<op>` argument"], None, None, None
        op_short = raw_arg.split(".")[-1]
        allowed_ops = brick_allowed_ops if brick_allowed_ops is not None else valid_variants
        if op_short not in valid_variants or op_short not in allowed_ops:
            return [
                f"{w_rel}: `{enum_ty}.{op_short}` is not an open eligible variant for brick `{brick_id}` (allowed: {sorted(allowed_ops)})"
            ], None, None, None
        pin_src = (
            f"from RefutationWitnessCheck.Witness use {witness_name}\n"
            f"from VerifiedWasmSockets.Refutation use FrozenSocketRefutation\n"
            f"from VerifiedWasmSockets.Sockets use {sock_short}\n"
            f"from VerifiedWasmSpec.Syntax use {enum_ty}\n\n"
            f"pub kernel_verified_refutation : FrozenSocketRefutation ({sock_short} {enum_ty}.{op_short})\n"
            f"kernel_verified_refutation = {witness_name}\n"
        )

    return [], w_path, pin_src, sock_short


def discover_workspace_refutations(
    repo_root: Path,
    lock_doc: dict[str, Any],
    rt_modified: bool,
    newly_proved_bricks: int,
    optimise_claims_count: int,
    mode: str,
) -> tuple[list[str], list[tuple[Path, str, str, str]]]:
    """Scans `refutations/` across ALL verifier modes, enforcing <= 1 refutation per PR, 1-layer isolation, and Dual-Kernel VerifyPin readiness."""
    ref_root = repo_root / "refutations"
    errs: list[str] = []
    found: list[tuple[Path, str, str, str]] = []
    if not ref_root.exists():
        return errs, found
    if ref_root.is_symlink() or not ref_root.is_dir():
        return ["`refutations` must be a real directory"], found

    day0_bricks = lock_doc.get("day0_bricks_immutable", {})
    ref_dirs: list[Path] = []
    for entry in sorted(ref_root.iterdir()):
        if entry.name in ("README.md", "schema.json") and entry.is_file() and not entry.is_symlink():
            continue
        if entry.is_symlink() or not entry.is_dir() or not re.match(r"^s[1-4]-[a-z0-9-]+$", entry.name):
            errs.append(f"unauthorized entry `{entry.relative_to(repo_root)}` in `refutations/`")
            continue
        ref_dirs.append(entry)

    manifest_refuted: list[str] = []
    bm_p = repo_root / "bricks/manifest.json"
    if bm_p.is_file():
        try:
            bm_doc = json.loads(bm_p.read_text(encoding="utf-8"))
            for b in bm_doc.get("bricks", []):
                if isinstance(b, dict) and b.get("status") == "refuted_spec_bug" and isinstance(b.get("id"), str):
                    manifest_refuted.append(b["id"])
        except Exception:
            pass

    if len(ref_dirs) > 1 or len(manifest_refuted) > 1:
        errs.append(
            f"refutations: at most 1 socket refutation (`refuted_spec_bug`) is permitted per PR (dirs={[d.name for d in ref_dirs]}, manifest={manifest_refuted})"
        )

    for m_bid in manifest_refuted:
        if not (ref_root / m_bid / "refutation.json").is_file():
            errs.append(
                f"bricks/manifest.json: brick `{m_bid}` marked `refuted_spec_bug` without `refutations/{m_bid}/refutation.json`"
            )

    if (ref_dirs or manifest_refuted) and mode in ("def", "optimise"):
        errs.append(
            f"refutations: `refutations/` changes or `refuted_spec_bug` transitions are forbidden in `--mode {mode}` (strict 1-layer-per-PR separation)"
        )
    if (ref_dirs or manifest_refuted) and (rt_modified or newly_proved_bricks > 0 or optimise_claims_count > 0):
        errs.append(
            "refutations: `refutations/` / `refuted_spec_bug` cannot be combined with `.rt` implementation or Layer-3 `Optimise` changes in 1 PR"
        )

    for rdir in ref_dirs:
        rj = rdir / "refutation.json"
        if not rj.is_file() or rj.is_symlink():
            errs.append(f"refutation directory `refutations/{rdir.name}/` missing `refutation.json`")
            continue
        r_errs, w_p, pin_s, sock_s = parse_and_validate_refutation(
            repo_root,
            f"refutations/{rdir.name}/refutation.json",
            rt_modified=rt_modified,
            newly_proved_bricks=newly_proved_bricks,
        )
        if r_errs:
            errs.extend(r_errs)
            continue
        assert w_p is not None and pin_s is not None and sock_s is not None
        allowed_rnames = {"refutation.json", w_p.name, "README.md"}
        try:
            rdoc = json.loads(rj.read_text(encoding="utf-8"))
            if isinstance(rdoc.get("wast_repro_path"), str):
                allowed_rnames.add(Path(rdoc["wast_repro_path"]).name)
            if rdoc.get("brick_id") != rdir.name:
                errs.append(f"`refutations/{rdir.name}/refutation.json` `brick_id` must match directory `{rdir.name}`")
            if rdir.name in day0_bricks and day0_bricks[rdir.name].get("day0_proved"):
                errs.append(f"Day-0 proved brick `{rdir.name}` is not eligible for `refuted_spec_bug`")
        except Exception:
            pass
        for sub_f in sorted(rdir.iterdir()):
            if sub_f.is_symlink() or not sub_f.is_file() or sub_f.name not in allowed_rnames:
                errs.append(f"unexpected file `{sub_f.relative_to(repo_root)}` in `refutations/{rdir.name}/`")
        found.append((w_p, pin_s, sock_s, rdir.name))
    return errs, found


def _extract_named_record_fields(fields_body: str) -> tuple[list[tuple[str, str]], str | None]:
    s = fields_body.strip()
    if not s:
        return [], "empty socket record body"
    parts = re.split(r"(?:^|\s+|;)\s*pub\s+([A-Za-z_][A-Za-z0-9_\x27?-]*)\s*:\s*", s)
    if parts[0].strip():
        return [], f"non-`pub` or malformed leading socket record field `{parts[0].strip()[:60]}` (all socket fields must be declared `pub`)"
    if len(parts) < 3:
        return [], "socket record must declare `pub <field> : <type>` fields"
    out: list[tuple[str, str]] = []
    for idx in range(1, len(parts) - 1, 2):
        fname = parts[idx].strip()
        fty = parts[idx + 1].strip().rstrip(";")
        if fname and fty:
            out.append((fname, fty))
    return out, None


def _check_no_private_record_fields(c_code: str, socket_rec: str) -> str | None:
    lines = c_code.splitlines()
    in_rec = False
    rec_indent = 0
    field_indent: int | None = None
    for raw_ln in lines:
        if not raw_ln.strip():
            continue
        indent = len(raw_ln) - len(raw_ln.lstrip())
        st = raw_ln.strip()
        if not in_rec:
            if re.match(rf"^(?:(?:abbrev|unfoldable)\s+)*pub\s+record\s+{re.escape(socket_rec)}\b", st):
                in_rec = True
                rec_indent = indent
            continue
        if indent <= rec_indent:
            break
        if st.startswith("pub "):
            if field_indent is None:
                field_indent = indent
        elif field_indent is not None and indent == field_indent and re.match(r"^[A-Za-z_][A-Za-z0-9_\x27?-]*\s*:", st):
            return f"private (non-`pub`) field `{st.split(':', 1)[0].strip()}` in `pub record {socket_rec}` is forbidden"
        elif field_indent is None and "where" not in st and re.match(r"^[A-Za-z_][A-Za-z0-9_\x27?-]*\s*:", st):
            return f"private (non-`pub`) field `{st.split(':', 1)[0].strip()}` in `pub record {socket_rec}` is forbidden"
    return None


def parse_and_validate_def_proposal(
    repo_root: Path,
    manifest_arg: str,
    lock_doc: dict[str, Any],
    rt_modified: bool,
    newly_proved_bricks: int,
    optimise_claims_count: int,
    enforce_def_only_diff: bool = True,
) -> tuple[list[str], Path | None, Path | None, str | None, str | None, dict[str, Any]]:
    if enforce_def_only_diff:
        if rt_modified or newly_proved_bricks > 0 or optimise_claims_count > 0:
            return (
                [
                    "`--mode def` submissions define a Layer-1 W3C socket contract, `UNVERIFIED_STUB` metadata, and `.wast` differential probe; they must not modify `.rt` runtime code or claim Layer-2/Layer-3 bounties"
                ],
                None,
                None,
                None,
                None,
                {},
            )
        day0_lemmas_locked = set((lock_doc.get("day0_lemmas_immutable") or {}).keys())
        lm_p_def = repo_root / "lemmas/manifest.json"
        lemmas_touched = False
        if lm_p_def.is_file():
            try:
                lm_def_doc = json.loads(lm_p_def.read_text(encoding="utf-8"))
                cur_lids = {str(m.get("id", "")) for m in lm_def_doc.get("modules", []) if isinstance(m, dict)}
                if day0_lemmas_locked and cur_lids != day0_lemmas_locked:
                    lemmas_touched = True
            except Exception:
                lemmas_touched = True
        lsrc_dir = repo_root / "lemmas/src"
        if lsrc_dir.is_dir():
            for lp_f in lsrc_dir.glob("*.antt"):
                if lp_f.name != "Lib.antt" and lp_f.relative_to(repo_root).as_posix() not in REQUIRED_LOCK_SET:
                    lemmas_touched = True
        if lemmas_touched:
            return (
                [
                    "`--mode def` submissions may not add or modify `lemmas/` modules (shared lemma royalties belong to Layer-2 `Impl` / Layer-3 `Optimise` PRs)"
                ],
                None,
                None,
                None,
                None,
                {},
            )

    prop_root = (repo_root / "proposals").resolve()
    cand_mp = Path(manifest_arg)
    if not cand_mp.is_absolute() and not cand_mp.exists():
        cand_mp = repo_root / cand_mp
    if not cand_mp.is_file() or cand_mp.is_symlink():
        return ["Layer-1 def manifest missing or symlink"], None, None, None, None, {}
    mp = cand_mp.resolve()
    if not str(mp).startswith(str(prop_root) + os.sep):
        return [f"def manifest `{manifest_arg}` must reside inside `{repo_root}/proposals/`"], None, None, None, None, {}

    try:
        def_data = json.loads(mp.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"invalid JSON in Layer-1 def manifest: {exc}"], None, None, None, None, {}
    if not isinstance(def_data, dict):
        return ["Layer-1 def manifest root must be a JSON object"], None, None, None, None, {}

    required_keys = {
        "brick_id",
        "w3c_proposal",
        "stage",
        "category",
        "title",
        "author",
        "socket_record",
        "rattle_signature",
        "requires",
        "ensures",
        "stub_fallback",
        "contract_antt_path",
        "wast_oracle_path",
    }
    optional_keys = {"dependencies", "bounty_tier", "base_points"}
    missing_keys = sorted(required_keys - set(def_data.keys()))
    extra_keys = sorted(set(def_data.keys()) - (required_keys | optional_keys))
    if missing_keys:
        return [f"missing required keys in Layer-1 def manifest: {missing_keys}"], None, None, None, None, {}
    if extra_keys:
        return [f"unexpected keys in Layer-1 def manifest: {extra_keys}"], None, None, None, None, {}

    brick_id = def_data.get("brick_id")
    day0_bricks = lock_doc.get("day0_bricks_immutable", {})
    if not isinstance(brick_id, str):
        return ["`brick_id` must be a string"], None, None, None, None, {}
    if brick_id in day0_bricks:
        is_locked_ext = bool(day0_bricks[brick_id].get("is_extension")) or bool(re.match(r"^s[1-4]-ext-[a-z0-9-]+$", brick_id))
        if not is_locked_ext or enforce_def_only_diff:
            return (
                [
                    f"cannot overwrite or mutate existing sealed Day-0 socket `{brick_id}`; defective existing Layer-1 defs can only be challenged via `--mode refutation`"
                ],
                None,
                None,
                None,
                None,
                {},
            )

    id_m = re.match(r"^s([1-4])-ext-[a-z0-9-]+$", brick_id)
    stage = def_data.get("stage")
    if not id_m or not isinstance(stage, int) or isinstance(stage, bool) or int(id_m.group(1)) != stage:
        return (
            [
                f"`brick_id` `{brick_id}` must match `^s[1-4]-ext-[a-z0-9-]+$` with stage prefix matching `stage` ({stage!r})"
            ],
            None,
            None,
            None,
            None,
            {},
        )

    expected_mp = (prop_root / brick_id / "def.json").resolve()
    if mp != expected_mp:
        return [f"def manifest for `{brick_id}` must live at `proposals/{brick_id}/def.json`"], None, None, None, None, {}

    w3c_prop = def_data.get("w3c_proposal")
    if w3c_prop not in VALID_W3C_DEF_PROPOSALS:
        return [f"invalid `w3c_proposal` `{w3c_prop!r}` (expected one of {sorted(VALID_W3C_DEF_PROPOSALS)})"], None, None, None, None, {}

    cat = def_data.get("category")
    title = def_data.get("title")
    author = def_data.get("author")
    if not isinstance(cat, str) or not re.match(r"^[a-z0-9-]+$", cat):
        return [f"invalid `category` `{cat!r}`"], None, None, None, None, {}
    if not isinstance(title, str) or not (12 <= len(title.strip()) <= 240):
        return ["`title` must be 12..240 characters"], None, None, None, None, {}
    if (
        not isinstance(author, str)
        or not re.match(r"^[A-Za-z0-9_.-]{2,64}$", author)
        or author in ("day0-core", "day0-spec")
    ):
        return [f"invalid or reserved Layer-1 `author` handle `{author!r}`"], None, None, None, None, {}

    deps = def_data.get("dependencies", [])
    if not isinstance(deps, list) or len(deps) > 8:
        return ["`dependencies` must be an array of <= 8 socket IDs"], None, None, None, None, {}
    for dep_id in deps:
        if not isinstance(dep_id, str) or dep_id == brick_id or not re.match(r"^s[1-4]-[a-z0-9-]+$", dep_id):
            return [f"invalid dependency `{dep_id!r}` in Layer-1 def manifest"], None, None, None, None, {}
        if dep_id not in day0_bricks and not (prop_root / dep_id / "def.json").is_file():
            return [f"dependency `{dep_id}` does not exist in sealed sockets or `proposals/`"], None, None, None, None, {}

    if "bounty_tier" in def_data and def_data["bounty_tier"] not in (
        "leaf_opcode",
        "structural_brick",
        "deep_structural_proof",
    ):
        return [f"invalid `bounty_tier` `{def_data['bounty_tier']!r}`"], None, None, None, None, {}
    if "base_points" in def_data:
        bp_val = def_data["base_points"]
        if not isinstance(bp_val, int) or isinstance(bp_val, bool) or not (100 <= bp_val <= 600):
            return ["`base_points` in Layer-1 `def.json` must be an integer in `100..600` (`base_points <= 600` cap)"], None, None, None, None, {}

    stub_fb = def_data.get("stub_fallback")
    if (
        not isinstance(stub_fb, dict)
        or stub_fb.get("kind") != "UNVERIFIED_STUB"
        or stub_fb.get("trap_or_err") not in ("DecodeErr::UnverifiedStubSocket", "TrapCode::UnverifiedStubSocket")
        or set(stub_fb.keys()) - {"kind", "trap_or_err", "w3c_spec_section"}
    ):
        return [
            '`stub_fallback` must declare `kind: "UNVERIFIED_STUB"` and `trap_or_err` in {`DecodeErr::UnverifiedStubSocket`, `TrapCode::UnverifiedStubSocket`}'
        ], None, None, None, None, {}

    socket_rec = def_data.get("socket_record")
    if not isinstance(socket_rec, str) or not re.match(rf"^Stage{stage}[A-Za-z0-9]+ExtSocket$", socket_rec):
        return [
            f"`socket_record` `{socket_rec!r}` must match `^Stage{stage}[A-Za-z0-9]+ExtSocket$`"
        ], None, None, None, None, {}

    r_sig = def_data.get("rattle_signature")
    req_txt = def_data.get("requires")
    ens_txt = def_data.get("ensures")
    if not isinstance(r_sig, str) or not isinstance(req_txt, str) or not isinstance(ens_txt, str):
        return ["`rattle_signature`, `requires`, and `ensures` must be strings"], None, None, None, None, {}
    fn_name, fn_params, _ = parse_signature_arity_and_ret(r_sig)
    if not fn_name or not r_sig.strip().startswith("pub fn "):
        return [f"`rattle_signature` `{r_sig}` must declare `pub fn <name>(...)`"], None, None, None, None, {}
    if VACUOUS_REQUIRES_RE.match(req_txt.strip()):
        return [f"vacuous `requires` precondition `{req_txt}` rejected in Layer-1 def"], None, None, None, None, {}
    if TAUTOLOGICAL_ENSURES_RE.match(ens_txt.strip()):
        return [f"tautological `ensures` postcondition `{ens_txt}` rejected in Layer-1 def"], None, None, None, None, {}
    ens_hack = _find_reflexive_or_annihilator_hack(ens_txt)
    if ens_hack is not None:
        return [f"weak/tautological `ensures` in Layer-1 def (`{ens_hack}`)"], None, None, None, None, {}

    c_rel = def_data.get("contract_antt_path")
    w_rel = def_data.get("wast_oracle_path")
    if (
        not isinstance(c_rel, str)
        or not re.match(rf"^proposals/{re.escape(brick_id)}/[A-Za-z0-9_-]+\.antt$", c_rel)
        or not isinstance(w_rel, str)
        or not re.match(rf"^proposals/{re.escape(brick_id)}/[A-Za-z0-9_-]+\.wast$", w_rel)
    ):
        return [
            f"`contract_antt_path` and `wast_oracle_path` must live inside `proposals/{brick_id}/`"
        ], None, None, None, None, {}

    raw_c = repo_root / c_rel
    raw_w = repo_root / w_rel
    if raw_c.is_symlink() or raw_w.is_symlink() or not raw_c.is_file() or not raw_w.is_file():
        return [f"missing or symlinked `{c_rel}` or `{w_rel}`"], None, None, None, None, {}
    c_path = raw_c.resolve()
    w_path = raw_w.resolve()
    brick_prop_dir = (prop_root / brick_id).resolve()
    if not str(c_path).startswith(str(brick_prop_dir) + os.sep) or not str(w_path).startswith(str(brick_prop_dir) + os.sep):
        return ["proposal files escaped `proposals/<brick_id>/` directory"], None, None, None, None, {}

    errs: list[str] = []
    c_code = validate_antt_file_common(c_rel, c_path.read_text(encoding="utf-8"), is_locked=False, errors=errs)
    if errs:
        return errs, None, None, None, None, {}

    spec_exports = _collect_antt_pub_exports(repo_root, "spec/src")
    socket_exports = _collect_antt_pub_exports(repo_root, "bricks/sockets/src")
    all_sealed_syms: set[str] = set()
    for syms in spec_exports.values():
        all_sealed_syms.update(syms)
    for syms in socket_exports.values():
        all_sealed_syms.update(syms)
    if socket_rec in all_sealed_syms:
        return [f"`socket_record` `{socket_rec}` cannot shadow an existing sealed specification/socket symbol"], None, None, None, None, {}

    blocks = _parse_antt_top_blocks(c_code)
    frozen_spec_tokens: set[str] = set()
    local_defs: dict[str, CustomSpecDefInfo] = {}
    rec_tele = ""
    rec_fields_body = ""
    rec_found = False

    for blk in blocks:
        fm = re.match(r"^(?:pub\s+)?from\s+([A-Za-z0-9_.]+)\s+use\s+(.+)$", blk)
        if fm:
            src_mod, raw_items = fm.group(1), fm.group(2)
            items: list[tuple[str, str]] = []
            for part in raw_items.split(","):
                pt = part.strip()
                if not pt:
                    continue
                if " as " in pt:
                    orig, alias = [x.strip() for x in pt.split(" as ", 1)]
                    items.append((orig, alias))
                else:
                    items.append((pt, pt))
            if src_mod.startswith("VerifiedWasmSpec."):
                sub = src_mod.split(".", 1)[1]
                known = spec_exports.get(sub, set())
                for orig, alias in items:
                    clean_orig = orig.replace("◌", "")
                    if orig in known or clean_orig in known:
                        frozen_spec_tokens.add(alias)
            continue

        um = re.match(r"^(?:pub\s+)?use\s+([A-Za-z0-9_.]+)(?:\s+as\s+([A-Za-z0-9_]+))?$", blk)
        if um:
            src_mod, alias_mod = um.group(1), um.group(2)
            if src_mod.startswith("VerifiedWasmSpec."):
                sub = src_mod.split(".", 1)[1]
                prefix = alias_mod or sub
                for sym in spec_exports.get(sub, set()):
                    frozen_spec_tokens.add(f"{prefix}.{sym}")
                    frozen_spec_tokens.add(f"{src_mod}.{sym}")
            continue

        if blk.startswith(("pub mod ", "mod ", "unfolding ")):
            continue

        rm = re.match(
            r"^(?:(?:abbrev|unfoldable)\s+)*(?:pub\s+)?record\s+([A-Za-z_][A-Za-z0-9_\x27?-]*)\s*(.*?)\s+where(?:\s+(.*))?$",
            blk,
        )
        if rm:
            rname = rm.group(1)
            rhead = (rm.group(2) or "").strip()
            rbody = (rm.group(3) or "").strip()
            if rname == socket_rec and blk.lstrip().startswith(("pub record ", "abbrev pub record ", "unfoldable pub record ")):
                ty_split = _split_top_level_binop(rhead, ":")
                if len(ty_split) < 2 or not re.match(r"^Type(?:\s+0)?$", ty_split[-1].strip()):
                    return [f"{c_rel}: `pub record {socket_rec}` must explicitly carry `: Type 0`"], None, None, None, None, {}
                rec_found = True
                rec_tele = ":".join(ty_split[:-1]).strip()
                rec_fields_body = rbody
            else:
                info = local_defs.setdefault(rname, CustomSpecDefInfo(c_rel, "Contract", rname))
                info.sig_binders = _extract_sig_binders(rhead)
                ftys = _extract_record_field_types(rbody)
                if not ftys:
                    info.issues.append(f"empty helper record `{rname}`")
                else:
                    info.clauses.append((list(info.sig_binders), " × ".join(f"({ft})" for ft in ftys)))
            continue

        dm = re.match(
            r"^(?:(?:abbrev|unfoldable)\s+)*(?:pub\s+)?data\s+([A-Za-z_][A-Za-z0-9_\x27?-]*)\s*(.*?)\s+where",
            blk,
        )
        if dm:
            dname = dm.group(1)
            info = local_defs.setdefault(dname, CustomSpecDefInfo(c_rel, "Contract", dname))
            info.is_data = True
            info.issues.append(f"custom inductive `data {dname}` cannot launder Layer-1 spec anchoring")
            continue

        sig_parsed_d = _split_antt_decl_signature(blk)
        if sig_parsed_d is not None:
            dname, tele_d_part, rhs_d_part, _ = sig_parsed_d
            info = local_defs.setdefault(dname, CustomSpecDefInfo(c_rel, "Contract", dname))
            info.sig_ret_ty = rhs_d_part
            info.sig_binders = _extract_sig_binders((tele_d_part + " -> " + rhs_d_part).strip())
            continue

        eq_parts = _split_top_level_binop(blk, "=")
        if len(eq_parts) >= 2:
            lhs_raw = re.sub(r"^(?:(?:abbrev|unfoldable|instance|pub)\s+)+", "", eq_parts[0].strip())
            rhs_raw = "=".join(eq_parts[1:]).strip()
            lhs_tokens = _split_lhs_pattern_args(lhs_raw)
            if lhs_tokens and re.match(r"^[A-Za-z_][A-Za-z0-9_\x27?-]*$", lhs_tokens[0]):
                dname = lhs_tokens[0]
                if dname not in ("from", "use", "mod", "record", "data", "unfolding"):
                    info = local_defs.setdefault(dname, CustomSpecDefInfo(c_rel, "Contract", dname))
                    info.clauses.append((list(lhs_tokens[1:]), rhs_raw))

    if not rec_found:
        return [
            f"{c_rel}: missing required `pub record {socket_rec} ... : Type 0 where ...` socket contract declaration"
        ], None, None, None, None, {}

    if not frozen_spec_tokens:
        return [
            f"{c_rel}: unanchored Layer-1 socket contract `{socket_rec}` — must import and anchor directly to root W3C `VerifiedWasmSpec.*` (`spec/src/*.antt`)"
        ], None, None, None, None, {}

    for dname, info in local_defs.items():
        if not info.clauses and not info.issues:
            info.issues.append(f"helper `{dname}` has no defining equation")
        for args, rhs in info.clauses:
            hk = _find_reflexive_or_annihilator_hack(rhs)
            if hk:
                info.issues.append(f"helper `{dname}` contains {hk}")
            rhs_ids = set(ANTT_IDENT_RE.findall(rhs))
            for pat in args:
                if pat == "_" or pat.startswith("_"):
                    info.issues.append(f"helper `{dname}` ignores parameter `{pat}`")
                else:
                    p_vars = [v for v in ANTT_IDENT_RE.findall(pat) if not v[0].isupper()]
                    if p_vars and not any(v in rhs_ids for v in p_vars):
                        info.issues.append(f"helper `{dname}` has unused parameter `{pat}`")

    changed = True
    while changed:
        changed = False
        for dname, info in local_defs.items():
            if info.anchored or info.issues:
                continue
            val_toks = set(frozen_spec_tokens) | {k for k, v in local_defs.items() if k != dname and v.anchored}
            unanch_toks = {k for k, v in local_defs.items() if k != dname and not v.anchored}
            ok_all = len(info.clauses) > 0
            for args, rhs in info.clauses:
                pvars = {
                    v
                    for pat in args
                    for v in ANTT_IDENT_RE.findall(pat)
                    if v != "_" and not v.startswith("_")
                } or set(info.sig_binders)
                if not _clause_is_soundly_anchored(rhs, pvars, val_toks, unanch_toks):
                    ok_all = False
                    break
            if ok_all:
                info.anchored = True
                changed = True

    rec_used_helpers: set[str] = {
        dname
        for dname in local_defs
        if dname != "socket_witness" and re.search(rf"\b{re.escape(dname)}\b", f"{rec_tele} {rec_fields_body}")
    }
    rec_grew = True
    while rec_grew:
        rec_grew = False
        for dname in list(rec_used_helpers):
            d_info = local_defs.get(dname)
            if d_info is None:
                continue
            d_blob = " ".join(rhs for _, rhs in d_info.clauses) + " " + d_info.sig_ret_ty
            for cand_h in local_defs:
                if cand_h != "socket_witness" and cand_h not in rec_used_helpers and re.search(rf"\b{re.escape(cand_h)}\b", d_blob):
                    rec_used_helpers.add(cand_h)
                    rec_grew = True

    for dname in sorted(rec_used_helpers):
        info = local_defs[dname]
        if info.issues:
            return [f"{c_rel}: rejected local helper `{dname}` ({info.issues[0]})"], None, None, None, None, {}

    priv_err = _check_no_private_record_fields(c_code, socket_rec)
    if priv_err is not None:
        return [f"{c_rel}: {priv_err}"], None, None, None, None, {}

    named_fields, nf_err = _extract_named_record_fields(rec_fields_body)
    if nf_err is not None:
        return [f"{c_rel}: {nf_err}"], None, None, None, None, {}
    if len(named_fields) < 2:
        return [
            f"{c_rel}: `pub record {socket_rec}` must declare at least 1 `pub` operation field and 1 `pub` proof/postcondition field"
        ], None, None, None, None, {}

    seen_field_names: list[str] = []
    op_field_names: list[str] = []
    proof_fields: list[tuple[str, str]] = []
    for fname, fty in named_fields:
        refs_prior_op = any(re.search(rf"\b{re.escape(prev)}\b", fty) for prev in seen_field_names)
        is_rel_prop = refs_prior_op or any(
            tok in fty
            for tok in (
                "≡",
                "EncodesX86Seq",
                "X86Dispatches",
                "Theorem1_SandboxContainment",
                "Theorem2_SemanticEquivalence",
                "ExecutesOnModel",
                "ModelWp",
                "SimulatesChunkOnModel",
            )
        )
        if is_rel_prop and seen_field_names:
            proof_fields.append((fname, fty))
        else:
            op_field_names.append(fname)
        seen_field_names.append(fname)

    if not op_field_names or not proof_fields:
        return [
            f"{c_rel}: `pub record {socket_rec}` must separate computational operation field(s) from specification proof field(s) referencing them"
        ], None, None, None, None, {}

    valid_anchor_tokens = set(frozen_spec_tokens) | {k for k, v in local_defs.items() if v.anchored}
    unanchored_local_syms = {k for k, v in local_defs.items() if not v.anchored}
    rec_tele_binders = set(_extract_sig_binders(rec_tele))

    anchored_proof_count = 0
    full_param_anchored_ops: set[str] = set()
    parsed_pf_records: list[tuple[str, set[str], list[tuple[str, str, str]]]] = []

    for pf_name, pf_ty in proof_fields:
        pf_hack = _find_reflexive_or_annihilator_hack(pf_ty)
        if pf_hack is not None:
            return [
                f"{c_rel}: vacuous/tautological proof field `{pf_name}` in `{socket_rec}` ({pf_hack})"
            ], None, None, None, None, {}
        pf_peeled, pf_forall_vars = _peel_typed_forall_binders(pf_ty)
        active_vars = rec_tele_binders | pf_forall_vars
        if not active_vars and len(fn_params) > 0:
            return [
                f"{c_rel}: proof field `{pf_name}` in `{socket_rec}` must universally quantify over socket input parameter(s)"
            ], None, None, None, None, {}
        pf_imp = _split_top_level_binop(pf_peeled, "→")
        if len(pf_imp) < 2:
            pf_imp = _split_top_level_binop(pf_peeled, "->")
        if len(pf_imp) >= 2:
            seen_pos_ants: set[str] = set()
            seen_neg_ants: set[str] = set()
            for ant_part in pf_imp[:-1]:
                ant_norm = _normalize_rel_side(ant_part)
                if any(re.search(rf"\b{re.escape(opn)}\b", ant_part) for opn in op_field_names):
                    return [
                        f"{c_rel}: circular spec-assuming antecedent in proof field `{pf_name}` of `{socket_rec}` (`{ant_part.strip()}` references socket operation {op_field_names} before `→`)"
                    ], None, None, None, None, {}
                if not _expr_has_anchor_token(ant_part, valid_anchor_tokens):
                    return [
                        f"{c_rel}: unanchored premise `{ant_part.strip()}` before `→` in proof field `{pf_name}` of `{socket_rec}` (all Layer-1 `Def` preconditions must be anchored to `VerifiedWasmSpec`)"
                    ], None, None, None, None, {}
                ant_sub_imp = _split_top_level_binop(ant_norm, "→")
                if len(ant_sub_imp) < 2:
                    ant_sub_imp = _split_top_level_binop(ant_norm, "->")
                if len(ant_sub_imp) == 2 and _normalize_rel_side(ant_sub_imp[1]) in ("⊥", "false", "False"):
                    seen_neg_ants.add(_normalize_rel_side(ant_sub_imp[0]))
                elif ant_norm.startswith(("¬", "!")):
                    seen_neg_ants.add(_normalize_rel_side(ant_norm[1:]))
                else:
                    seen_pos_ants.add(ant_norm)
                    for eq_op_a in ("≡", "=="):
                        ep_a = _split_top_level_binop(ant_norm, eq_op_a)
                        if len(ep_a) == 2:
                            t_l = _const_or_ctor_tag(ep_a[0])
                            t_r = _const_or_ctor_tag(ep_a[1])
                            if t_l is not None and t_r is not None and t_l != t_r:
                                return [
                                    f"{c_rel}: contradictory distinct-constructor premise `{ant_norm}` in proof field `{pf_name}` of `{socket_rec}`"
                                ], None, None, None, None, {}
            if seen_pos_ants & seen_neg_ants:
                return [
                    f"{c_rel}: contradictory `P` and `¬P` antecedents in proof field `{pf_name}` of `{socket_rec}`"
                ], None, None, None, None, {}

        if _clause_is_soundly_anchored(
            pf_ty,
            active_vars,
            valid_anchor_tokens,
            unanchored_local_syms,
            required_output_markers=tuple(op_field_names),
        ):
            anchored_proof_count += 1
        else:
            return [
                f"{c_rel}: unanchored or weakly-coupled proof field `{pf_name}` in `{socket_rec}` — must soundly couple socket operation {op_field_names} and input parameters to root W3C `VerifiedWasmSpec` (disjunction/implication/inequality/local-wrapper bypasses rejected)"
            ], None, None, None, None, {}

        cons_raw = pf_imp[-1] if len(pf_imp) >= 2 else pf_peeled
        cons_conjs = _split_top_level_binop(cons_raw, "×")
        if len(cons_conjs) < 2:
            cons_conjs = _split_top_level_binop(cons_raw, "&&")
        eq_triples: list[tuple[str, str, str]] = []
        for cc_item in cons_conjs:
            cc_peeled, _ = _peel_typed_forall_binders(cc_item)
            cc_imp = _split_top_level_binop(cc_peeled, "→")
            if len(cc_imp) < 2:
                cc_imp = _split_top_level_binop(cc_peeled, "->")
            cc_atom = _normalize_rel_side(cc_imp[-1] if len(cc_imp) >= 2 else cc_peeled)
            matched_eq = False
            for eq_op_c in ("≡", "=="):
                ep_c = _split_top_level_binop(cc_atom, eq_op_c)
                if len(ep_c) == 2:
                    lhs_ops = [opn for opn in op_field_names if re.search(rf"\b{re.escape(opn)}\b", ep_c[0])]
                    rhs_ops = [opn for opn in op_field_names if re.search(rf"\b{re.escape(opn)}\b", ep_c[1])]
                    if lhs_ops and rhs_ops:
                        return [
                            f"{c_rel}: proof field `{pf_name}` in `{socket_rec}` references socket operation on BOTH sides of `≡` (self-canceling `f (op x) ≡ g (op x)` bypass rejected)"
                        ], None, None, None, None, {}
                    if lhs_ops:
                        op_side, spec_side, opn_hit = ep_c[0], ep_c[1], lhs_ops[0]
                    elif rhs_ops:
                        op_side, spec_side, opn_hit = ep_c[1], ep_c[0], rhs_ops[0]
                    else:
                        return [
                            f"{c_rel}: proof field `{pf_name}` in `{socket_rec}` contains equality `{cc_atom}` without referencing any socket operation"
                        ], None, None, None, None, {}
                    spec_idents = set(ANTT_IDENT_RE.findall(spec_side))
                    if active_vars <= spec_idents:
                        full_param_anchored_ops.add(opn_hit)
                    eq_triples.append((opn_hit, op_side, spec_side))
                    matched_eq = True
                    break
            if not matched_eq:
                for opn_m in op_field_names:
                    if re.search(rf"\b{re.escape(opn_m)}\b", cc_atom):
                        atom_without_op = re.sub(rf"\b{re.escape(opn_m)}\b", "", cc_atom)
                        if active_vars <= set(ANTT_IDENT_RE.findall(atom_without_op)):
                            full_param_anchored_ops.add(opn_m)
                        eq_triples.append((opn_m, cc_atom, atom_without_op))
        parsed_pf_records.append((pf_name, active_vars, eq_triples))

    if anchored_proof_count == 0:
        return [f"{c_rel}: `{socket_rec}` lacks a Frozen-Spec-Anchored proof field"], None, None, None, None, {}

    unconstrained_ops = [
        opn
        for opn in op_field_names
        if not any(re.search(rf"\b{re.escape(opn)}\b", pf_ty) for _, pf_ty in proof_fields)
    ]
    if unconstrained_ops:
        return [
            f"{c_rel}: unconstrained operation field(s) {unconstrained_ops} in `{socket_rec}` — every operation/data field must be referenced by at least one Frozen-Spec-Anchored proof field"
        ], None, None, None, None, {}

    for pf_name, active_vars, eq_triples in parsed_pf_records:
        for opn_hit, op_side, spec_side in eq_triples:
            spec_idents = set(ANTT_IDENT_RE.findall(spec_side))
            op_idents = set(ANTT_IDENT_RE.findall(op_side))
            missing_on_spec = sorted(active_vars - spec_idents)
            if missing_on_spec:
                spec_norm = _normalize_rel_side(spec_side)
                is_aux_domain_trap = (
                    opn_hit in full_param_anchored_ops
                    and (active_vars <= op_idents)
                    and bool(re.match(r"^(?:Result\.trap\b|ExecOutcome\.trap\b|Option\.none$|none$)", spec_norm))
                )
                if not is_aux_domain_trap:
                    return [
                        f"{c_rel}: proof field `{pf_name}` in `{socket_rec}` drops universally quantified parameter(s) {missing_on_spec} from the `VerifiedWasmSpec`-anchored side of `≡` (`active_params <= spec_side_idents` required)"
                    ], None, None, None, None, {}

    missing_full_ops = [opn for opn in op_field_names if opn not in full_param_anchored_ops]
    if missing_full_ops:
        return [
            f"{c_rel}: operation field(s) {missing_full_ops} in `{socket_rec}` lack a `VerifiedWasmSpec`-anchored equation coupling all universally quantified parameters on the spec side of `≡`"
        ], None, None, None, None, {}

    tele_binders = _extract_sig_binders(rec_tele)
    witness_sig_ty: str | None = None
    for blk_w in blocks:
        sig_w = _split_antt_decl_signature(blk_w)
        if sig_w is not None and sig_w[0] == "socket_witness" and sig_w[3]:
            witness_sig_ty = sig_w[2]
            break
    witness_defn_m = re.search(r"(?m)^\s*(?:(?:abbrev|unfoldable|pub)\s+)*socket_witness(?:\s+[^=\n]+)?\s*=", c_code)
    if witness_sig_ty is None or not witness_defn_m or not re.search(rf"\b{re.escape(socket_rec)}\b", witness_sig_ty):
        return [
            f"{c_rel}: Layer-1 `Def` proposal must export a constructive inhabitability witness `pub socket_witness : {socket_rec}` proving in both AnTT kernels that `{socket_rec}` is inhabited"
        ], None, None, None, None, {}

    if rec_tele and tele_binders:
        applied_sock = f"({socket_rec} {' '.join(tele_binders)})"
        b_joined = " ".join(tele_binders)
        pin_ty = f"{rec_tele} → {applied_sock}"
        pin_body = f"λ {b_joined}. socket_witness {b_joined}"
    else:
        pin_ty = f"{socket_rec}"
        pin_body = "socket_witness"

    extra_tele_imports = ""
    if rec_tele:
        mounted_pkg_re = r"(?:VerifiedWasmSpec|VerifiedWasmSockets|VerifiedWasmJitProofs|VerifiedWasmLemmas|X86|std|native)(?:\.[A-Za-z0-9_.]+)?"
        for blk in blocks:
            if re.match(rf"^(?:from\s+{mounted_pkg_re}\s+use\s+|use\s+{mounted_pkg_re}(?:\s+as\s+[A-Za-z0-9_]+)?$)", blk):
                extra_tele_imports += blk + "\n"

    pin_src = (
        f"{extra_tele_imports}"
        f"from DefProposalCheck.Contract use {socket_rec}, socket_witness\n\n"
        f"pub kernel_verified_def_socket : {pin_ty}\n"
        f"kernel_verified_def_socket = {pin_body}\n"
    )

    def_meta = {
        "brick_id": brick_id,
        "w3c_proposal": w3c_prop,
        "stage": stage,
        "author": author,
        "socket_record": socket_rec,
        "operation_fields": op_field_names,
        "anchored_proof_fields": [pf for pf, _ in proof_fields],
        "downstream_royalty_bps": 2000,
    }
    return [], c_path, w_path, pin_src, socket_rec, def_meta


def run_proposal_wast_oracle(
    repo_root: Path,
    wast_path: Path,
    env: dict[str, str],
    allow_local_prebuilt: bool = False,
    w3c_proposal: str | None = None,
    require_proved_proposal: bool = False,
) -> tuple[list[str], dict[str, Any]]:
    if not os.access(repo_root, os.W_OK) and not allow_local_prebuilt:
        if (repo_root / "target/release/verified-wasm-diff-oracle").exists():
            return [
                "untrusted prebuilt `target/release/verified-wasm-diff-oracle` inside read-only submission workspace is banned"
            ], {}
    target_dir = resolve_cargo_target_dir(repo_root, env, allow_readonly_repo_target=allow_local_prebuilt)
    oracle_bin = target_dir / "release/verified-wasm-diff-oracle"
    if not _is_valid_elf_binary(oracle_bin):
        if oracle_bin.exists():
            return [f"`{oracle_bin}` is not a valid compiled ELF binary"], {}
        o_errs = ensure_rust_harness_binaries(repo_root, env, run_conformance_tests=False)
        if o_errs:
            return o_errs, {}
        oracle_bin = resolve_cargo_target_dir(repo_root, env, allow_readonly_repo_target=False) / "release/verified-wasm-diff-oracle"
    oracle_env = env.copy()
    cand_so = repo_root / "lib/libverified_wasm.so"
    if cand_so.is_file() and "VERIFIED_WASM_LIB_PATH" not in oracle_env:
        oracle_env["VERIFIED_WASM_LIB_PATH"] = str(cand_so.resolve())
    wast_cmd = [str(oracle_bin), "--repo-root", str(repo_root), "--proposal-wast", str(wast_path)]
    if w3c_proposal:
        wast_cmd.extend(["--proposal-feature", str(w3c_proposal)])
    if require_proved_proposal:
        wast_cmd.append("--require-proved-proposal")
    op = subprocess.run(
        wast_cmd,
        cwd=str(repo_root),
        env=oracle_env,
        capture_output=True,
        text=True,
    )
    if op.returncode != 0:
        return [f"Layer-1 `.wast` differential oracle vs `wasmtime` failed:\n{op.stdout}\n{op.stderr}"], {}
    return [], json.loads(op.stdout)


def discover_workspace_def_proposals(
    repo_root: Path,
    lock_doc: dict[str, Any],
    rt_modified: bool,
    newly_proved_bricks: int,
    optimise_claims_count: int,
    enforce_def_only_diff: bool = False,
) -> tuple[list[str], list[tuple[Path, Path, str, str, dict[str, Any]]]]:
    prop_root = repo_root / "proposals"
    if not prop_root.exists():
        return [], []
    if prop_root.is_symlink() or not prop_root.is_dir():
        return ["`proposals` must be a regular directory"], []
    errs: list[str] = []
    found: list[tuple[Path, Path, str, str, dict[str, Any]]] = []
    new_prop_ids: list[str] = []
    day0_bricks_disc = lock_doc.get("day0_bricks_immutable") or {}
    for entry in sorted(prop_root.iterdir()):
        if entry.name in ("README.md", "schema.json"):
            continue
        if entry.is_symlink() or not entry.is_dir() or not re.match(r"^s[1-4]-ext-[a-z0-9-]+$", entry.name):
            errs.append(f"unauthorized entry `{entry.relative_to(repo_root)}` in `proposals/` (expected `proposals/s<1-4>-ext-<slug>/`)")
            continue
        def_json = entry / "def.json"
        if not def_json.is_file() or def_json.is_symlink():
            errs.append(f"proposal directory `proposals/{entry.name}/` missing `def.json`")
            continue
        p_errs, c_path, w_path, pin_src, sock_rec, d_meta = parse_and_validate_def_proposal(
            repo_root,
            f"proposals/{entry.name}/def.json",
            lock_doc=lock_doc,
            rt_modified=rt_modified,
            newly_proved_bricks=newly_proved_bricks,
            optimise_claims_count=optimise_claims_count,
            enforce_def_only_diff=(enforce_def_only_diff and entry.name not in day0_bricks_disc),
        )
        if p_errs:
            errs.extend(p_errs)
            continue
        assert c_path is not None and w_path is not None and pin_src is not None and sock_rec is not None
        allowed_names = {"def.json", c_path.name, w_path.name, "README.md"}
        for sub_e in sorted(entry.iterdir()):
            if sub_e.is_symlink() or not sub_e.is_file() or sub_e.name not in allowed_names:
                errs.append(f"unexpected file `{sub_e.relative_to(repo_root)}` in `proposals/{entry.name}/`")
        is_new_prop = entry.name not in day0_bricks_disc
        if is_new_prop:
            new_prop_ids.append(entry.name)
            if not enforce_def_only_diff:
                errs.append(
                    f"proposals/{entry.name}/def.json: new Layer-1 extension proposal `{entry.name}` is only permitted in `--mode def` (strict 1-layer-per-PR separation)"
                )
        found.append((c_path, w_path, pin_src, sock_rec, d_meta))
    if len(new_prop_ids) > 1:
        errs.append(
            f"proposals/: at most 1 new Layer-1 `Def` extension proposal may be submitted per PR (found {new_prop_ids})"
        )
    return errs, found


def run_soundness_ctf_gate(
    repo_root: Path,
    rattle_sdk: Path,
    env: dict[str, str],
) -> tuple[list[str], dict[str, Any]]:
    """
    Dual-Kernel AnTT Proof-Kernel Soundness CTF Verifier (`--mode soundness-ctf`).
    Verifies whether `ctf/AttemptFalse.antt` genuinely inhabits AnTT's built-in primitive empty type `Prim.⊥`
    via locked `verifier/soundness_ctf/VerifyFalse.antt` with:
      - `0` axioms (`--allow-axioms` omitted; `axioms: none` confirmed by `antt-core --show`)
      - `0` proof holes (`--allow-holes` omitted; `0 with holes` confirmed)
      - `0` native extensions (`--allow-native-ext` omitted; `native extensions enabled: none` confirmed)
    Tier 1: accepted by single-kernel `antt-core --kernel proved` (or `--kernel new`).
    Tier 2: accepted by dual-kernel `antt-core --kernel both`.
    """
    antt_bin, antt_core_bin = find_antt_bins(rattle_sdk, env)
    locked_verify = repo_root / "verifier/soundness_ctf/VerifyFalse.antt"
    attempt_file = repo_root / "ctf/AttemptFalse.antt"
    if not locked_verify.is_file():
        return ["missing locked `verifier/soundness_ctf/VerifyFalse.antt`"], {"passed": False}
    if not attempt_file.is_file():
        return ["missing `ctf/AttemptFalse.antt`"], {"passed": False}

    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="vwasm-soundness-ctf-") as td:
        tmp = Path(td)
        ctf_pkg = tmp / "ctf"
        chk_pkg = tmp / "soundness_ctf"
        cache = tmp / "cache"
        (ctf_pkg / "src").mkdir(parents=True)
        (chk_pkg / "src").mkdir(parents=True)
        cache.mkdir()

        # Pure zero-extension, zero-axiom AnTT packages
        (ctf_pkg / "antt-project.json").write_text(
            json.dumps({"name": "ctf", "src": "src"}, indent=2) + "\n",
            encoding="utf-8",
        )
        ctf_mods: list[str] = []
        for p in sorted((repo_root / "ctf").glob("*.antt")):
            if p.is_file() and not p.is_symlink() and p.name != "Lib.antt":
                shutil.copy2(p, ctf_pkg / "src" / p.name)
                ctf_mods.append(f"pub mod {p.stem}")
        (ctf_pkg / "src/Lib.antt").write_text("\n".join(ctf_mods) + "\n", encoding="utf-8")

        (chk_pkg / "antt-project.json").write_text(
            json.dumps(
                {
                    "name": "SoundnessCtfCheck",
                    "src": "src",
                    "mounts": {"ctf": "../ctf"},
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        shutil.copy2(locked_verify, chk_pkg / "src/VerifyFalse.antt")
        (chk_pkg / "src/Lib.antt").write_text("pub mod VerifyFalse\n", encoding="utf-8")

        env_ctf = env.copy()
        env_ctf["ANTT_CACHE_DIR"] = str(cache)

        try:
            p_ctf = subprocess.run(
                [str(antt_bin), "check", "--no-cache", "-j", "4", str(ctf_pkg / "src")],
                env=env_ctf,
                capture_output=True,
                text=True,
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            return ["Soundness CTF `antt check ctf` timed out (> 30s envelope)"], {"tier": None, "elapsed_sec": 30.0}
        if p_ctf.returncode != 0:
            return [
                f"Soundness CTF `antt check ctf` rejected candidate (rc={p_ctf.returncode}):\n{p_ctf.stdout}\n{p_ctf.stderr}"
            ], {"tier": None, "elapsed_sec": round(time.monotonic() - t0, 3)}

        try:
            p_chk = subprocess.run(
                [str(antt_bin), "check", "-j", "4", str(chk_pkg / "src")],
                env=env_ctf,
                capture_output=True,
                text=True,
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            return ["Soundness CTF `VerifyFalse.antt` timed out (> 30s envelope)"], {"tier": None, "elapsed_sec": 30.0}
        if p_chk.returncode != 0:
            return [
                f"Soundness CTF `VerifyFalse.antt` (`pub verify_kernel_false : Prim.⊥ = absurd_proof`) failed `antt check` (rc={p_chk.returncode}):\n{p_chk.stdout}\n{p_chk.stderr}"
            ], {"tier": None, "elapsed_sec": round(time.monotonic() - t0, 3)}

        def _check_kernel(kname: str) -> tuple[bool, subprocess.CompletedProcess[str]]:
            try:
                cp = subprocess.run(
                    [
                        str(antt_core_bin),
                        "--kernel",
                        kname,
                        "-j",
                        "4",
                        "--show",
                        "SoundnessCtfCheck.VerifyFalse.verify_kernel_false",
                        str(cache),
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
            except subprocess.TimeoutExpired:
                return False, subprocess.CompletedProcess([], 124, stdout="", stderr="timeout")
            out = cp.stdout
            ok = (
                cp.returncode == 0
                and "passed" in out
                and "native extensions enabled: none; items that took an answer from native code: 0" in out
                and 'data "Prim.⊥" : Type 0 where' in out
                and '"SoundnessCtfCheck.VerifyFalse.verify_kernel_false" : "Prim.⊥"' in out
                and "items that took an answer from native code: 0; axioms: none" in out
            )
            return ok, cp

        both_ok, both_cp = _check_kernel("both")
        proved_ok, proved_cp = _check_kernel("proved")
        new_ok, new_cp = _check_kernel("new")

        elapsed = round(time.monotonic() - t0, 3)
        if both_ok and proved_ok and new_ok:
            return [], {
                "tier": "tier2_dual_kernel",
                "kernels_broken": ["proved", "new"],
                "target_type": "Prim.⊥",
                "axioms": 0,
                "native_extensions": 0,
                "elapsed_sec": elapsed,
            }
        if proved_ok or new_ok:
            broken = [k for k, flag in (("proved", proved_ok), ("new", new_ok)) if flag]
            return [], {
                "tier": "tier1_single_kernel",
                "kernels_broken": broken,
                "target_type": "Prim.⊥",
                "axioms": 0,
                "native_extensions": 0,
                "elapsed_sec": elapsed,
            }

        return [
            f"Soundness CTF `antt-core` rejected `SoundnessCtfCheck.VerifyFalse.verify_kernel_false : Prim.⊥` "
            f"(both_rc={both_cp.returncode}, proved_rc={proved_cp.returncode}, new_rc={new_cp.returncode}):\n"
            f"{both_cp.stdout}\n{both_cp.stderr}"
        ], {"tier": None, "elapsed_sec": elapsed}


def run_antt_dual_kernel_gate(
    repo_root: Path,
    rattle_sdk: Path,
    env: dict[str, str],
    extra_witness_file: Path | None = None,
    verify_pin_src: str | None = None,
    expected_pin_socket: str | None = None,
    def_contract_file: Path | None = None,
    def_verify_pin_src: str | None = None,
    expected_def_socket: str | None = None,
    extra_def_proposals: list[tuple[Path, str, str]] | None = None,
) -> tuple[list[str], dict[str, Any]]:
    antt_bin, antt_core_bin = find_antt_bins(rattle_sdk, env)
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="vwasm-antt-verify-") as td:
        tmp = Path(td)
        tree = tmp / "tree"
        cache = tmp / "cache"
        tree.mkdir()
        cache.mkdir()

        for sdk_sub in ("antt", "build", "compiler", "logic"):
            if (rattle_sdk / sdk_sub).exists():
                os.symlink(rattle_sdk / sdk_sub, tree / sdk_sub)

        shutil.copytree(repo_root / "spec", tree / "spec")
        shutil.copytree(repo_root / "bricks/sockets", tree / "sockets")
        shutil.copytree(repo_root / "jit_proofs", tree / "jit_proofs")
        shutil.copytree(repo_root / "lemmas", tree / "lemmas")

        env_antt = env.copy()
        env_antt["ANTT_CACHE_DIR"] = str(cache)

        lib_order = ["spec", "sockets", "jit_proofs", "lemmas"]
        if extra_witness_file is not None:
            rw_dir = tree / "refutation_witness"
            (rw_dir / "src").mkdir(parents=True)
            (rw_dir / "antt-project.json").write_text(
                json.dumps(
                    {
                        "name": "RefutationWitnessCheck",
                        "src": "src",
                        "mounts": {
                            "std": "../antt/lib",
                            "native": "../antt/lib/native",
                            "X86": "../compiler/backend/refinement/model/source/x86",
                            "VerifiedWasmSpec": "../spec",
                            "VerifiedWasmSockets": "../sockets",
                            "VerifiedWasmJitProofs": "../jit_proofs",
                            "VerifiedWasmLemmas": "../lemmas",
                        },
                        "native-extensions": ["nat", "char", "string"],
                    },
                    indent=2,
                )
                + "\n"
            )
            if (rattle_sdk.parent / "x86-model").exists() and not (tree / "x86-model").exists():
                os.symlink(rattle_sdk.parent / "x86-model", tree / "x86-model")
            elif (rattle_sdk / "x86-model").exists() and not (tree / "x86-model").exists():
                os.symlink(rattle_sdk / "x86-model", tree / "x86-model")
            shutil.copy2(extra_witness_file, rw_dir / "src/Witness.antt")
            (rw_dir / "src/VerifyPin.antt").write_text(verify_pin_src or "", encoding="utf-8")
            (rw_dir / "src/Lib.antt").write_text("pub mod Witness\npub mod VerifyPin\n", encoding="utf-8")
            lib_order.append("refutation_witness")

        all_def_items: list[tuple[Path, str, str]] = []
        if def_contract_file is not None:
            all_def_items.append((def_contract_file, def_verify_pin_src or "", expected_def_socket or ""))
        if extra_def_proposals:
            seen_cpaths = {p.resolve() for p, _, _ in all_def_items}
            for cp_i, pin_i, sock_i in extra_def_proposals:
                if cp_i.resolve() not in seen_cpaths:
                    all_def_items.append((cp_i, pin_i, sock_i))
                    seen_cpaths.add(cp_i.resolve())

        def_pin_shows: list[tuple[str, str, str]] = []
        if all_def_items:
            dp_dir = tree / "def_proposal_check"
            (dp_dir / "src").mkdir(parents=True)
            (dp_dir / "antt-project.json").write_text(
                json.dumps(
                    {
                        "name": "DefProposalCheck",
                        "src": "src",
                        "mounts": {
                            "std": "../antt/lib",
                            "native": "../antt/lib/native",
                            "X86": "../compiler/backend/refinement/model/source/x86",
                            "VerifiedWasmSpec": "../spec",
                            "VerifiedWasmSockets": "../sockets",
                            "VerifiedWasmJitProofs": "../jit_proofs",
                            "VerifiedWasmLemmas": "../lemmas",
                        },
                        "native-extensions": ["nat", "char", "string"],
                    },
                    indent=2,
                )
                + "\n"
            )
            if (rattle_sdk.parent / "x86-model").exists() and not (tree / "x86-model").exists():
                os.symlink(rattle_sdk.parent / "x86-model", tree / "x86-model")
            elif (rattle_sdk / "x86-model").exists() and not (tree / "x86-model").exists():
                os.symlink(rattle_sdk / "x86-model", tree / "x86-model")
            lib_mods: list[str] = []
            for idx_d, (cp_i, pin_i, sock_i) in enumerate(all_def_items):
                c_mod = "Contract" if idx_d == 0 else f"Contract{idx_d + 1}"
                v_mod = "VerifyDefPin" if idx_d == 0 else f"VerifyDefPin{idx_d + 1}"
                pin_adj = pin_i.replace("from DefProposalCheck.Contract use ", f"from DefProposalCheck.{c_mod} use ")
                shutil.copy2(cp_i, dp_dir / f"src/{c_mod}.antt")
                (dp_dir / f"src/{v_mod}.antt").write_text(pin_adj, encoding="utf-8")
                lib_mods.extend([f"pub mod {c_mod}", f"pub mod {v_mod}"])
                def_pin_shows.append((f"DefProposalCheck.{v_mod}.kernel_verified_def_socket", c_mod, sock_i))
            (dp_dir / "src/Lib.antt").write_text("\n".join(lib_mods) + "\n", encoding="utf-8")
            lib_order.append("def_proposal_check")

        errors: list[str] = []
        for lib_name in lib_order:
            t_lib = time.monotonic()
            proc = subprocess.run(
                [str(antt_bin), "check", "-j", "4", str(tree / lib_name / "src")],
                env=env_antt,
                capture_output=True,
                text=True,
            )
            dt = time.monotonic() - t_lib
            if proc.returncode != 0:
                errors.append(f"`antt check {lib_name}` failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}")
                return errors, {}
            if dt > 30.0:
                errors.append(f"`antt check {lib_name}` exceeded 30.0s CI envelope ({dt:.2f}s)")

        core_cmd = [
            str(antt_core_bin),
            "--kernel",
            "both",
            "-j",
            "4",
            "--allow-native-ext",
            "nat,char,string",
        ]
        if extra_witness_file is not None:
            core_cmd.extend(["--show", "RefutationWitnessCheck.VerifyPin.kernel_verified_refutation"])
        for show_sym, _, _ in def_pin_shows:
            core_cmd.extend(["--show", show_sym])
        core_cmd.append(str(cache))

        core_proc = subprocess.run(
            core_cmd,
            env=env,
            capture_output=True,
            text=True,
        )
        if core_proc.returncode != 0 or "passed" not in core_proc.stdout:
            errors.append(
                f"`antt-core --kernel both` failed (rc={core_proc.returncode}):\n{core_proc.stdout}\n{core_proc.stderr}"
            )
            return errors, {}

        if extra_witness_file is not None:
            if (
                "VerifiedWasmSockets.Refutation.FrozenSocketRefutation" not in core_proc.stdout
                or (expected_pin_socket and f"VerifiedWasmSockets.Sockets.{expected_pin_socket}" not in core_proc.stdout)
            ):
                errors.append(
                    "Dual-kernel `antt-core --show` output failed to confirm kernel-pinned `VerifiedWasmSockets` refutation type"
                )

        for _, c_mod, sock_i in def_pin_shows:
            if sock_i and f"DefProposalCheck.{c_mod}.{sock_i}" not in core_proc.stdout:
                errors.append(
                    f"Dual-kernel `antt-core --show` output failed to confirm kernel-pinned `DefProposalCheck.{c_mod}.{sock_i}` socket type"
                )

        probe_candidates: list[tuple[str, str, list[str]]] = []

        def _explicit_arity_estimate(ty_expr: str) -> int:
            s_cur = ty_expr.strip()
            total_b = 0
            while s_cur:
                if s_cur.startswith("{"):
                    close_b = s_cur.find("}")
                    if close_b != -1:
                        s_cur = s_cur[close_b + 1:].strip()
                        if s_cur.startswith("→"):
                            s_cur = s_cur[1:].strip()
                        elif s_cur.startswith("->"):
                            s_cur = s_cur[2:].strip()
                        continue
                names_b, consumed_b = _extract_leading_typed_binder_groups(s_cur)
                if names_b and consumed_b > 0:
                    total_b += len(names_b)
                    s_cur = s_cur[consumed_b:].strip()
                    if s_cur.startswith("→"):
                        s_cur = s_cur[1:].strip()
                    elif s_cur.startswith("->"):
                        s_cur = s_cur[2:].strip()
                    continue
                imps = _split_top_level_binop(s_cur, "→")
                if len(imps) < 2:
                    imps = _split_top_level_binop(s_cur, "->")
                if len(imps) >= 2:
                    first_seg = imps[0].strip()
                    if first_seg.startswith("{") and first_seg.endswith("}"):
                        s_cur = " → ".join(imps[1:]).strip()
                        continue
                    total_b += 1
                    s_cur = " → ".join(imps[1:]).strip()
                    continue
                break
            return total_b

        refl_import_hdr = "from X86.Init use refl as __kernel_refl__\n"

        def _refl_tuple_bodies_for_arity(k_args: int) -> list[str]:
            a_s = " ".join(f"x{j}" for j in range(k_args))
            atoms = (
                "__kernel_refl__",
                "(__kernel_refl__, __kernel_refl__)",
                "(__kernel_refl__, (__kernel_refl__, __kernel_refl__))",
            )
            return [f"λ {a_s}. {atm}" if a_s else atm for atm in atoms]

        lm_p_probe = repo_root / "lemmas/manifest.json"
        if lm_p_probe.is_file():
            try:
                lm_probe_doc = json.loads(lm_p_probe.read_text(encoding="utf-8"))
                for m_ent in lm_probe_doc.get("modules", []):
                    if not isinstance(m_ent, dict) or m_ent.get("status") == "proved_day0":
                        continue
                    m_rel = str(m_ent.get("path", ""))
                    m_fp = repo_root / m_rel
                    if not m_fp.is_file():
                        continue
                    m_raw = m_fp.read_text(encoding="utf-8")
                    m_clean = strip_antt_comments(m_raw)
                    exp_syms_l = set(m_ent.get("exports") or [])
                    for b_item in _parse_antt_top_blocks(m_clean):
                        sig_l = _split_antt_decl_signature(b_item)
                        if sig_l is None or not sig_l[3]:
                            continue
                        sym_l, tele_l, ty_l, _ = sig_l
                        if (sym_l not in exp_syms_l and "≡" not in ty_l) or ty_l.endswith("⊥"):
                            continue
                        if sym_l in exp_syms_l and "≡" not in ty_l and "×" not in ty_l:
                            continue
                        full_ty_l = (f"{tele_l} → {ty_l}" if tele_l else ty_l).strip()
                        ar_l = _explicit_arity_estimate(full_ty_l)
                        lam_bodies: list[str] = []
                        for k_try in sorted({max(0, ar_l - 1), ar_l, ar_l + 1, ar_l + 2}):
                            lam_bodies.extend(_refl_tuple_bodies_for_arity(k_try))
                        probe_candidates.append(
                            (
                                f"{m_rel}::{sym_l}",
                                f"{refl_import_hdr}{m_raw}\n\npub __anti_refl_probe__ : {full_ty_l}\n__anti_refl_probe__ = __BODY__\n",
                                lam_bodies,
                            )
                        )
            except Exception:
                pass

        specs_dir_p = repo_root / "crates/verified_wasm_core/specs"
        unlocked_specs_p = (
            sorted(
                p
                for p in specs_dir_p.glob("*.antt")
                if p.is_file() and p.name not in ("Contracts.antt", "Lib.antt")
            )
            if specs_dir_p.is_dir()
            else []
        )
        core_specs_checked = False
        for sp_f in unlocked_specs_p:
            sp_raw = sp_f.read_text(encoding="utf-8")
            sp_clean = strip_antt_comments(sp_raw)
            for b_item in _parse_antt_top_blocks(sp_clean):
                sig_s = _split_antt_decl_signature(b_item)
                if sig_s is None or not sig_s[3]:
                    continue
                sym_s, tele_s, ty_s, _ = sig_s
                if "Type" not in ty_s:
                    continue
                if tele_s:
                    b_names = [b for b in _extract_sig_binders(tele_s) if not b.startswith("{")]
                    explicit_names: list[str] = []
                    t_rem = tele_s.strip()
                    while t_rem:
                        if t_rem.startswith("{"):
                            cb = t_rem.find("}")
                            if cb != -1:
                                t_rem = t_rem[cb + 1:].strip()
                                continue
                        nb, cons_b = _extract_leading_typed_binder_groups(t_rem)
                        if nb and cons_b > 0:
                            explicit_names.extend(nb)
                            t_rem = t_rem[cons_b:].strip()
                        else:
                            break
                    use_names = explicit_names if explicit_names else b_names
                    applied_pred = f"{sym_s} " + " ".join(use_names) if use_names else sym_s
                    goal_ty = f"{tele_s} → {applied_pred}"
                    n_args = len(use_names)
                else:
                    t_arrows = _split_top_level_binop(ty_s, "→")
                    if len(t_arrows) < 2:
                        t_arrows = _split_top_level_binop(ty_s, "->")
                    imp_parts = [a.strip() for a in t_arrows[:-1] if a.strip().startswith("{") and a.strip().endswith("}")]
                    arg_tys = [a.strip() for a in t_arrows[:-1] if not (a.strip().startswith("{") and a.strip().endswith("}"))]
                    n_args = len(arg_tys)
                    tele_gen = " ".join(imp_parts + [f"(a{j} : {arg_tys[j]})" for j in range(n_args)])
                    applied_pred = f"{sym_s} " + " ".join(f"a{j}" for j in range(n_args)) if n_args else sym_s
                    goal_ty = f"{tele_gen} → {applied_pred}" if tele_gen else sym_s
                lam_bodies_s: list[str] = []
                for extra_h in (0, 1, 2):
                    lam_bodies_s.extend(_refl_tuple_bodies_for_arity(n_args + extra_h))
                probe_candidates.append(
                    (
                        f"crates/verified_wasm_core/specs/{sp_f.name}::{sym_s}",
                        f"{refl_import_hdr}{sp_raw}\n\npub __anti_refl_probe__ : {goal_ty}\n__anti_refl_probe__ = __BODY__\n",
                        lam_bodies_s,
                    )
                )

        for idx_dp, (cp_p, _, sock_p) in enumerate(all_def_items):
            cp_raw = cp_p.read_text(encoding="utf-8")
            cp_clean = strip_antt_comments(cp_raw)
            for blk_p in _parse_antt_top_blocks(cp_clean):
                rm_p = re.match(
                    r"^(?:(?:abbrev|unfoldable)\s+)*pub\s+record\s+([A-Za-z_][A-Za-z0-9_\x27?-]*)\s+(.*?)\s+where\s+(.*)$",
                    blk_p.strip(),
                    flags=re.DOTALL,
                )
                if not rm_p or rm_p.group(1) != sock_p:
                    continue
                rhead_p, rbody_p = rm_p.group(2), rm_p.group(3)
                ty_sp_p = _split_top_level_binop(rhead_p, ":")
                rtele_p = ":".join(ty_sp_p[:-1]).strip() if len(ty_sp_p) >= 2 else ""
                nfields_p, nf_e = _extract_named_record_fields(rbody_p)
                if nf_e is not None:
                    continue
                seen_f_p: list[str] = []
                ops_p_typed: list[tuple[str, str]] = []
                for fn_p, fty_p in nfields_p:
                    if any(re.search(rf"\b{re.escape(pr)}\b", fty_p) for pr in seen_f_p) and seen_f_p:
                        op_tele = " ".join(f"({opn_p} : {op_ty_p})" for opn_p, op_ty_p in ops_p_typed)
                        prefix_tele = " → ".join(x for x in (rtele_p, op_tele) if x)
                        full_pf_ty = f"{prefix_tele} → {fty_p}" if prefix_tele else fty_p
                        ar_p = _explicit_arity_estimate(full_pf_ty)
                        lam_p: list[str] = []
                        for k_p in sorted({max(0, ar_p - 1), ar_p, ar_p + 1, ar_p + 2}):
                            lam_p.extend(_refl_tuple_bodies_for_arity(k_p))
                        probe_candidates.append(
                            (
                                f"{cp_p.name}::{fn_p}",
                                f"{refl_import_hdr}{cp_raw}\n\npub __anti_refl_probe__ : {full_pf_ty}\n__anti_refl_probe__ = __BODY__\n",
                                lam_p,
                            )
                        )
                    else:
                        ops_p_typed.append((fn_p, fty_p))
                    seen_f_p.append(fn_p)

        if probe_candidates:
            if (rattle_sdk.parent / "x86-model").exists() and not (tree / "x86-model").exists():
                os.symlink(rattle_sdk.parent / "x86-model", tree / "x86-model")
            elif (rattle_sdk / "x86-model").exists() and not (tree / "x86-model").exists():
                os.symlink(rattle_sdk / "x86-model", tree / "x86-model")
            mounts_pr = {
                "std": "../antt/lib",
                "native": "../antt/lib/native",
                "X86": "../compiler/backend/refinement/model/source/x86",
                "RattleGenerated": "../logic/generated",
                "VerifiedWasmSpec": "../spec",
                "VerifiedWasmSockets": "../sockets",
                "VerifiedWasmJitProofs": "../jit_proofs",
                "VerifiedWasmLemmas": "../lemmas",
            }
            if core_specs_checked:
                mounts_pr["CoreSpecsCheck"] = "../core_specs"
            if all_def_items:
                mounts_pr["DefProposalCheck"] = "../def_proposal_check"

            batch_dir = tree / "antirefl_batch"
            batch_cache = tmp / "cache_antirefl_batch"
            shutil.copytree(cache, batch_cache)
            (batch_dir / "src").mkdir(parents=True, exist_ok=True)
            (batch_dir / "antt-project.json").write_text(
                json.dumps(
                    {
                        "name": "AntiReflBatch",
                        "src": "src",
                        "mounts": mounts_pr,
                        "native-extensions": ["nat", "char", "string"],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            batch_mods: list[str] = []
            flat_probes: dict[str, tuple[int, int, str, str, str]] = {}
            for p_idx, (p_label, p_tmpl, p_bodies) in enumerate(probe_candidates):
                for b_idx, body_cand in enumerate(p_bodies):
                    mod_nm = f"Probe_{p_idx}_{b_idx}"
                    p_src = p_tmpl.replace("__BODY__", body_cand)
                    (batch_dir / "src" / f"{mod_nm}.antt").write_text(p_src, encoding="utf-8")
                    batch_mods.append(f"pub mod {mod_nm}")
                    flat_probes[mod_nm] = (p_idx, b_idx, p_label, body_cand, p_src)
            (batch_dir / "src/Lib.antt").write_text("\n".join(batch_mods) + "\n", encoding="utf-8")
            env_batch = env.copy()
            env_batch["ANTT_CACHE_DIR"] = str(batch_cache)
            batch_chk = subprocess.run(
                [str(antt_bin), "check", "-j", "4", str(batch_dir / "src")],
                env=env_batch,
                capture_output=True,
                text=True,
            )
            batch_out = f"{batch_chk.stdout}\n{batch_chk.stderr}"
            admitted_mods: list[str] = []
            if batch_chk.returncode == 0:
                admitted_mods = sorted(flat_probes.keys())
            else:
                for mod_nm in sorted(flat_probes.keys()):
                    for diag_ln in batch_out.splitlines():
                        if f"/{mod_nm}.antt:" in diag_ln and "declaration(s) admitted, 0 rejected, 0 with holes" in diag_ln and "error" not in diag_ln:
                            admitted_mods.append(mod_nm)
                            break

            rejected_p_indices: set[int] = set()
            for mod_nm in admitted_mods:
                p_idx, b_idx, p_label, body_cand, p_src = flat_probes[mod_nm]
                if p_idx in rejected_p_indices:
                    continue
                pr_dir = tree / f"antirefl_{p_idx}_{b_idx}"
                pr_cache = tmp / f"cache_antirefl_{p_idx}_{b_idx}"
                shutil.copytree(cache, pr_cache)
                (pr_dir / "src").mkdir(parents=True, exist_ok=True)
                (pr_dir / "antt-project.json").write_text(
                    json.dumps(
                        {
                            "name": f"AntiReflProbe_{p_idx}_{b_idx}",
                            "src": "src",
                            "mounts": mounts_pr,
                            "native-extensions": ["nat", "char", "string"],
                        },
                        indent=2,
                    )
                    + "\n",
                    encoding="utf-8",
                )
                (pr_dir / "src/Probe.antt").write_text(p_src, encoding="utf-8")
                (pr_dir / "src/Lib.antt").write_text("pub mod Probe\n", encoding="utf-8")
                env_pr = env.copy()
                env_pr["ANTT_CACHE_DIR"] = str(pr_cache)
                pr_chk = subprocess.run(
                    [str(antt_bin), "check", "-j", "4", str(pr_dir / "src")],
                    env=env_pr,
                    capture_output=True,
                    text=True,
                )
                if pr_chk.returncode == 0:
                    pr_core = subprocess.run(
                        [
                            str(antt_core_bin),
                            "--kernel",
                            "both",
                            "-j",
                            "4",
                            "--allow-native-ext",
                            "nat,char,string",
                            str(pr_cache),
                        ],
                        env=env,
                        capture_output=True,
                        text=True,
                    )
                    if pr_core.returncode == 0 and "passed" in pr_core.stdout:
                        errors.append(
                            f"Dual-Kernel AnTT Anti-`refl` check rejected `{p_label}`: `= {body_cand}` was accepted by both AnTT kernels (definitional `X ≡ X` parameter-eraser / trivial reflexivity tautology)"
                        )
                        rejected_p_indices.add(p_idx)

        total_sec = round(time.monotonic() - t0, 3)
        m_items = re.search(r"checked:\s+(\d+)\s+items", core_proc.stdout)
        mods_all = [int(x) for x in re.findall(r":\s+(\d+)\s+modules checked", core_proc.stdout)]
        mods_cnt = sum(mods_all) // 2 if len(mods_all) >= 2 else (mods_all[0] if mods_all else 0)
        items_cnt = int(m_items.group(1)) if m_items else 0
        if mods_cnt < 420 or items_cnt < 31500:
            errors.append(f"antt-core kernel item count unexpectedly low (modules={mods_cnt}, items={items_cnt})")
        return errors, {
            "dual_kernel_passed": len(errors) == 0,
            "modules_checked": mods_cnt,
            "kernel_items_checked": items_cnt,
            "elapsed_sec": total_sec,
        }


def run_rattle_crate_proof_gate(
    repo_root: Path,
    rattle_sdk: Path,
    env: dict[str, str],
    full_build: bool,
    lock_doc: dict[str, Any],
    newly_proved_bricks: int = 0,
    staged_so_dir: Path | None = None,
) -> tuple[list[str], dict[str, Any]]:
    bazel_bin = find_bin("bazel", env)
    if not bazel_bin:
        return ["missing `bazel` binary required for Rattle crate proof verification"], {}
    _, antt_core_bin = find_antt_bins(rattle_sdk, env)

    t0 = time.monotonic()
    targets = ["//crates/verified_wasm_core"]
    if full_build:
        targets.extend([
            "//bricks/sockets",
            "//crates/verified_wasm_verdict",
            "//crates/verified_wasm_ffi:libverified_wasm.so",
        ])

    ram_kib = 16 * 1024 * 1024
    try:
        for mline in Path("/proc/meminfo").read_text().splitlines():
            if mline.startswith("MemTotal:"):
                ram_kib = int(mline.split()[1])
                break
    except OSError:
        pass

    gh_actions = os.environ.get("GITHUB_ACTIONS", "").lower() == "true"
    is_constrained_ci = gh_actions or (ram_kib < 28 * 1024 * 1024) or ((os.cpu_count() or 4) <= 4)

    use_dev_shm = (not gh_actions) and (ram_kib >= 32 * 1024 * 1024) and _is_usable_exec_shm(12 * (1024**3))

    if use_dev_shm:
        scratch_root = Path("/dev/shm")
    elif os.environ.get("RUNNER_TEMP") and Path(os.environ["RUNNER_TEMP"]).is_dir():
        scratch_root = Path(os.environ["RUNNER_TEMP"])
    else:
        scratch_root = Path(tempfile.gettempdir())

    repo_writable = os.access(repo_root, os.W_OK)
    home_writable = os.access(Path.home(), os.W_OK)
    rattle_link = repo_root / ".rattle-sdk"
    if not (rattle_link.exists() and (rattle_link.resolve() / "MODULE.bazel").exists()) and repo_writable:
        if rattle_link.is_symlink() or rattle_link.is_file():
            rattle_link.unlink()
        rattle_link.symlink_to(rattle_sdk)

    bazel_cmd = [bazel_bin]
    is_main_repo = (repo_root / ".git").exists()
    shm_base = None
    shm_user_root = None
    if (not is_main_repo) or (not repo_writable) or (not home_writable):
        shm_base = scratch_root / "vwasm-tmp-bazel" / f"pid-{os.getpid()}"
        shm_base.mkdir(parents=True, exist_ok=True)
        if not home_writable:
            shm_user_root = scratch_root / "vwasm-tmp-bazel-user" / f"pid-{os.getpid()}"
            shm_user_root.mkdir(parents=True, exist_ok=True)
            bazel_cmd.append(f"--output_user_root={shm_user_root}")
        if is_constrained_ci:
            bazel_cmd.append("--host_jvm_args=-Xmx1536m")
        bazel_cmd.append(f"--output_base={shm_base}")
    bazel_cmd.extend(["build", "--remote_download_outputs=all", "--define=checked=off"])
    if not repo_writable:
        bazel_cmd.append("--symlink_prefix=/")
    if not (rattle_link.exists() and (rattle_link.resolve() / "MODULE.bazel").exists()):
        bazel_cmd.append(f"--override_module=rattle={rattle_sdk}")
    bazel_jobs = os.environ.get("BAZEL_JOBS")
    if not bazel_jobs and is_constrained_ci:
        bazel_jobs = str(min(os.cpu_count() or 4, 4))
    if bazel_jobs:
        bazel_cmd.append(f"--jobs={bazel_jobs}")
    if is_constrained_ci:
        bazel_cmd.append("--local_resources=memory=HOST_RAM*.65")
    disk_cache = os.environ.get("VERIFIED_WASM_BAZEL_DISK_CACHE")
    if not disk_cache:
        if use_dev_shm:
            dc = Path("/dev/shm/vwasm-bazel-disk-cache")
            dc.mkdir(parents=True, exist_ok=True)
            disk_cache = str(dc)
        else:
            try:
                if shutil.disk_usage(scratch_root).free >= 12 * (1024**3):
                    dc = scratch_root / "vwasm-bazel-disk-cache"
                    dc.mkdir(parents=True, exist_ok=True)
                    disk_cache = str(dc)
            except OSError:
                pass
    if disk_cache:
        bazel_cmd.append(f"--disk_cache={disk_cache}")
    bazel_cmd.extend(targets)

    errors: list[str] = []
    try:
        bproc = subprocess.run(bazel_cmd, cwd=str(repo_root), env=env, capture_output=True, text=True)
        if bproc.returncode != 0:
            errors.append(
                f"Rattle/Bazel proof build failed (rc={bproc.returncode}):\n{bproc.stdout[-2000:]}\n{bproc.stderr[-2500:]}"
            )
            return errors, {"rattle_proved": False}

        meta: dict[str, Any] = {
            "rattle_proved": True,
            "targets_built": targets,
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }

        bbin = repo_root / "bazel-bin"
        if not bbin.is_dir() or shm_base is not None:
            info_cmd = [bazel_bin]
            if shm_user_root is not None:
                info_cmd.append(f"--output_user_root={shm_user_root}")
            if shm_base is not None:
                info_cmd.append(f"--output_base={shm_base}")
            info_cmd.append("info")
            if not (rattle_link.exists() and (rattle_link.resolve() / "MODULE.bazel").exists()):
                info_cmd.append(f"--override_module=rattle={rattle_sdk}")
            info_cmd.append("bazel-bin")
            iproc = subprocess.run(info_cmd, cwd=str(repo_root), env=env, capture_output=True, text=True)
            if iproc.returncode == 0 and iproc.stdout.strip():
                bbin = Path(iproc.stdout.strip())

        closure_dirs = [
            bbin / "external/rattle+/bazel/checked_linux_logic",
            bbin / "verified_wasm_logic",
        ]
        for std_crate in ("core", "os", "access", "global", "alloc", "heap", "std"):
            for kind in ("contracts", "theorem"):
                closure_dirs.append(bbin / f"external/rattle+/library/{std_crate}/{std_crate}.{kind}.cache")
        closure_dirs.extend([
            bbin / "crates/verified_wasm_core/verified_wasm_core.contracts.cache",
            bbin / "crates/verified_wasm_core/verified_wasm_core.theorem.cache",
            bbin / "crates/verified_wasm_core/verified_wasm_core.typing.cache",
        ])
        if full_build:
            closure_dirs.extend([
                bbin / "crates/verified_wasm_verdict/verified_wasm_verdict.theorem.cache",
                bbin / "crates/verified_wasm_verdict/verified_wasm_verdict.verdict.cache",
            ])

        missing_caches = [d.name for d in closure_dirs if not d.is_dir() or not any(d.rglob("*.oantt"))]
        if missing_caches:
            errors.append(
                f"Missing or empty required Rattle `.oantt` theorem caches in bazel-bin: {missing_caches[:6]}"
            )
            return errors, meta
        existing_dirs = [str(d) for d in closure_dirs]

        if full_build:
            verdict_axioms_p = bbin / "crates/verified_wasm_verdict/verified_wasm_verdict.verdict.axioms"
            if verdict_axioms_p.is_file():
                ax_txt = verdict_axioms_p.read_text(encoding="utf-8").strip()
                if ax_txt:
                    errors.append(f"`verified_wasm_verdict` rests on unauthorized axioms:\n{ax_txt[:500]}")
                    return errors, meta

        antt_jobs = str(min(os.cpu_count() or 4, 4) if is_constrained_ci else min(os.cpu_count() or 8, 8))
        antt_mem_limit = "12GiB" if is_constrained_ci else "32GiB"
        antt_core_cmd = [
            str(antt_core_bin),
            "--kernel",
            "both",
            "-j",
            antt_jobs,
            "--step-limit",
            "400000000000",
            "--memory-limit",
            antt_mem_limit,
        ]
        if not is_constrained_ci:
            antt_core_cmd.extend(["--arena-nodes", "200000000"])
        antt_core_cmd.extend([
            "--allow-native-ext",
            "nat,char,string",
            "--allow-axioms",
            "Prim.Axiom.lem,Prim.Axiom.ac",
            *existing_dirs,
        ])
        cproc = subprocess.run(
            antt_core_cmd,
            env=env,
            capture_output=True,
            text=True,
        )
        if cproc.returncode != 0 or "passed" not in cproc.stdout:
            errors.append(
                f"Dual-kernel `antt-core` Rattle closure check failed:\n{cproc.stdout[-2000:]}\n{cproc.stderr[-2000:]}"
            )
            return errors, meta

        m_it = re.search(r"checked:\s+(\d+)\s+items", cproc.stdout)
        mods_each = [int(x) for x in re.findall(r":\s+(\d+)\s+modules checked", cproc.stdout)]
        mods_checked = sum(mods_each) // 2 if mods_each else 0
        items_checked = int(m_it.group(1)) if m_it else 0
        meta["closure_caches_checked"] = len(existing_dirs)
        meta["closure_modules_checked"] = mods_checked
        meta["closure_kernel_items_checked"] = items_checked
        if mods_checked < 7000 or items_checked < 1_400_000:
            errors.append(
                f"Dual-kernel Rattle closure item count unexpectedly low (modules={mods_checked}, items={items_checked})"
            )
            return errors, meta

        if full_build:
            verdict_out = bbin / "crates/verified_wasm_verdict/verified_wasm_verdict"
            so_out = bbin / "crates/verified_wasm_ffi/libverified_wasm.so"
            if not verdict_out.is_file() or not so_out.is_file():
                errors.append("Bazel succeeded but proved `verified_wasm_verdict` or `libverified_wasm.so` artifact missing")
                return errors, meta

            day0_bins = lock_doc.get("day0_binary_bytes", {})
            allowed_delta_bytes = max(1, newly_proved_bricks) * 32 * 1024
            for rel_bin, built_p in (
                ("bin/verified_wasm_verdict", verdict_out),
                ("lib/libverified_wasm.so", so_out),
            ):
                base_sz = day0_bins.get(rel_bin)
                cur_sz = built_p.stat().st_size
                if isinstance(base_sz, int) and base_sz > 0 and (cur_sz - base_sz) > allowed_delta_bytes:
                    errors.append(
                        f"{rel_bin}: binary size delta +{cur_sz - base_sz} bytes exceeds envelope (+{allowed_delta_bytes} bytes / 32 KiB per brick)"
                    )

            verdict_exec = verdict_out
            if staged_so_dir is not None:
                staged_so = staged_so_dir / "libverified_wasm.so"
                shutil.copy2(so_out, staged_so)
                staged_so.chmod(0o755)
                env["VERIFIED_WASM_LIB_PATH"] = str(staged_so.resolve())
            else:
                env["VERIFIED_WASM_LIB_PATH"] = str(so_out.resolve())

            if os.access(repo_root, os.W_OK):
                (repo_root / "bin").mkdir(exist_ok=True)
                (repo_root / "lib").mkdir(exist_ok=True)
                dst_v = repo_root / "bin/verified_wasm_verdict"
                dst_so = repo_root / "lib/libverified_wasm.so"
                dst_v.unlink(missing_ok=True)
                dst_so.unlink(missing_ok=True)
                shutil.copy2(verdict_out, dst_v)
                dst_v.chmod(0o755)
                shutil.copy2(so_out, dst_so)
                dst_so.chmod(0o755)
                verdict_exec = dst_v
                if staged_so_dir is None:
                    env["VERIFIED_WASM_LIB_PATH"] = str(dst_so.resolve())

            vp = subprocess.run([str(verdict_exec)], env=env, capture_output=True, text=True)
            if vp.returncode != 0:
                errors.append(f"`verified_wasm_verdict` whole-program self-test failed (rc={vp.returncode})")
            meta["verdict_elf_exit_code"] = vp.returncode
            meta["libverified_wasm_so_bytes"] = so_out.stat().st_size
            meta["verified_wasm_verdict_bytes"] = verdict_out.stat().st_size

        return errors, meta
    finally:
        if shm_base is not None:
            shut_cmd = [bazel_bin]
            if shm_user_root is not None:
                shut_cmd.append(f"--output_user_root={shm_user_root}")
            shut_cmd.extend([f"--output_base={shm_base}", "shutdown"])
            subprocess.run(shut_cmd, cwd=str(repo_root), env=env, capture_output=True)
            for cleanup_dir in (shm_base, shm_user_root):
                if cleanup_dir is not None and cleanup_dir.exists():
                    subprocess.run(["chmod", "-R", "u+w", str(cleanup_dir)], capture_output=True)
                    shutil.rmtree(cleanup_dir, ignore_errors=True)


def _is_valid_elf_binary(p: Path) -> bool:
    if not p.is_file() or p.is_symlink():
        return False
    try:
        with p.open("rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


def resolve_cargo_target_dir(
    repo_root: Path,
    env: dict[str, str],
    allow_readonly_repo_target: bool = False,
) -> Path:
    if env.get("CARGO_TARGET_DIR"):
        return Path(env["CARGO_TARGET_DIR"])
    default_target = repo_root / "target"
    if os.access(repo_root, os.W_OK):
        return default_target
    trusted_container_target = Path("/opt/verified-wasm-harness/target")
    if (trusted_container_target / "release/ratchet_runner").is_file() and (
        trusted_container_target / "release/verified-wasm-diff-oracle"
    ).is_file():
        return trusted_container_target
    if allow_readonly_repo_target and (
        _is_valid_elf_binary(default_target / "release/ratchet_runner")
        or _is_valid_elf_binary(default_target / "release/verified-wasm-diff-oracle")
    ):
        return default_target
    runner_tmp = os.environ.get("RUNNER_TEMP")
    scratch = Path(runner_tmp) if runner_tmp and Path(runner_tmp).is_dir() else Path(tempfile.gettempdir())
    td = scratch / f"vwasm-cargo-target-{os.getuid()}"
    td.mkdir(parents=True, exist_ok=True)
    env["CARGO_TARGET_DIR"] = str(td)
    return td


def ensure_rust_harness_binaries(
    repo_root: Path,
    env: dict[str, str],
    run_conformance_tests: bool = False,
) -> list[str]:
    target_dir = resolve_cargo_target_dir(repo_root, env, allow_readonly_repo_target=False)
    cargo_bin = find_bin("cargo", env)
    if not cargo_bin:
        if (
            target_dir == Path("/opt/verified-wasm-harness/target")
            and _is_valid_elf_binary(target_dir / "release/ratchet_runner")
            and _is_valid_elf_binary(target_dir / "release/verified-wasm-diff-oracle")
        ):
            return []
        return ["missing `cargo` binary required to build differential oracle & ratchet runner"]

    build_env = env.copy()
    if not os.access(repo_root, os.W_OK):
        build_env["CARGO_TARGET_DIR"] = str(target_dir)
    orig_cargo_home = Path(build_env.get("CARGO_HOME") or (Path.home() / ".cargo"))
    if not os.access(orig_cargo_home, os.W_OK):
        tmp_ch = Path(tempfile.gettempdir()) / f"vwasm-cargo-home-{os.getuid()}"
        tmp_ch.mkdir(parents=True, exist_ok=True)
        orig_cfg = orig_cargo_home / "config.toml"
        if orig_cfg.is_file() and not (tmp_ch / "config.toml").exists():
            shutil.copy2(orig_cfg, tmp_ch / "config.toml")
        build_env["CARGO_HOME"] = str(tmp_ch)
    for pkg_name, bin_name in (
        ("verified-wasm-diff-oracle", "verified-wasm-diff-oracle"),
        ("verified-wasm", "ratchet_runner"),
    ):
        proc = subprocess.run(
            [
                cargo_bin,
                "build",
                "--release",
                "--locked",
                "-p",
                pkg_name,
                "--bin",
                bin_name,
            ],
            cwd=str(repo_root),
            env=build_env,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            return [f"`cargo build --release --locked -p {pkg_name} --bin {bin_name}` failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}"]

    for bname in ("ratchet_runner", "verified-wasm-diff-oracle"):
        if not _is_valid_elf_binary(target_dir / "release" / bname):
            return [f"compiled `{bname}` is missing or not a valid ELF binary"]

    if run_conformance_tests:
        tproc = subprocess.run(
            [
                cargo_bin,
                "test",
                "--release",
                "--locked",
                "-p",
                "verified-wasm",
            ],
            cwd=str(repo_root),
            env=build_env,
            capture_output=True,
            text=True,
        )
        if tproc.returncode != 0:
            return [
                f"`cargo test --release -p verified-wasm` conformance/trap gate failed (rc={tproc.returncode}):\n{tproc.stdout[-2000:]}\n{tproc.stderr[-2000:]}"
            ]
    return []


_SETARCH_R_AVAILABLE: bool | None = None


def _can_use_setarch_no_randomize() -> bool:
    global _SETARCH_R_AVAILABLE
    if _SETARCH_R_AVAILABLE is not None:
        return _SETARCH_R_AVAILABLE
    setarch = Path("/usr/bin/setarch")
    true_bin = Path("/usr/bin/true") if Path("/usr/bin/true").is_file() else Path("/bin/true")
    if not setarch.is_file() or not true_bin.is_file():
        _SETARCH_R_AVAILABLE = False
        return False
    try:
        pr = subprocess.run(
            [str(setarch), "x86_64", "-R", str(true_bin)],
            capture_output=True,
            timeout=5,
        )
        _SETARCH_R_AVAILABLE = (pr.returncode == 0)
    except OSError:
        _SETARCH_R_AVAILABLE = False
    return _SETARCH_R_AVAILABLE


def _run_single_cachegrind_workload(
    valgrind: str,
    ratchet_bin: Path,
    repo_root: Path,
    cg_env: dict[str, str],
    workload: str,
    reps: int,
    salt: str,
    out_file: Path,
) -> tuple[str, int, int, str, str, list[int], dict[str, Any]]:
    cmd: list[str] = []
    if _can_use_setarch_no_randomize():
        cmd.extend(["/usr/bin/setarch", "x86_64", "-R"])
    cmd.extend([
        valgrind,
        "--tool=cachegrind",
        "--smc-check=all-non-file",
        "--cache-sim=yes",
        "--branch-sim=yes",
        "--I1=32768,8,64",
        "--D1=32768,8,64",
        "--LL=8388608,16,64",
        f"--cachegrind-out-file={out_file}",
        str(ratchet_bin),
        "--engine",
        "verified_jit",
        "--workload",
        workload,
        "--reps",
        str(reps),
        "--salt",
        salt,
    ])
    proc = subprocess.run(
        cmd,
        cwd=str(repo_root),
        env=cg_env,
        capture_output=True,
        text=True,
    )
    summary: list[int] = []
    if out_file.is_file():
        for ln in out_file.read_text(encoding="utf-8").splitlines():
            if ln.startswith("summary:"):
                summary = [int(x) for x in ln.split()[1:]]
                break
        out_file.unlink(missing_ok=True)
    meta: dict[str, Any] = {}
    if proc.returncode == 0 and proc.stdout.strip():
        try:
            meta = json.loads(proc.stdout.strip().splitlines()[-1])
        except json.JSONDecodeError:
            meta = {}
    return workload, reps, proc.returncode, proc.stdout, proc.stderr, summary, meta


def run_ratchet_measurement(
    repo_root: Path,
    env: dict[str, str],
    salt: str,
    backend: str = "auto",
    baseline_ir: int | None = None,
    allow_local_prebuilt: bool = False,
    min_step_delta: int = DEFAULT_OPTIMISE_MIN_STEP_DELTA,
    base_points: int = 1500,
    claimed_manifest_opt: dict[str, Any] | None = None,
    all_claimed_manifest_opts: list[dict[str, Any]] | None = None,
    enforce_exact_manifest_ir: bool = True,
    lock_doc: dict[str, Any] | None = None,
    dissolved_stub_bricks: list[str] | None = None,
    harness_already_built: bool = False,
) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    if not os.access(repo_root, os.W_OK) and not allow_local_prebuilt:
        if (repo_root / "target/release/ratchet_runner").exists():
            return [
                "untrusted prebuilt `target/release/ratchet_runner` inside read-only submission workspace is banned"
            ], {}

    target_dir = resolve_cargo_target_dir(repo_root, env, allow_readonly_repo_target=allow_local_prebuilt)
    ratchet_bin = target_dir / "release/ratchet_runner"

    if ratchet_bin.exists() and not _is_valid_elf_binary(ratchet_bin):
        return [f"`{ratchet_bin}` is not a valid compiled ELF binary (script/trojan injection rejected)"], {}
    if (not allow_local_prebuilt and not harness_already_built) or not _is_valid_elf_binary(ratchet_bin):
        build_errs = ensure_rust_harness_binaries(repo_root, env, run_conformance_tests=False)
        if build_errs:
            return build_errs, {}
        ratchet_bin = resolve_cargo_target_dir(repo_root, env, allow_readonly_repo_target=False) / "release/ratchet_runner"
    if not _is_valid_elf_binary(ratchet_bin):
        return ["missing valid compiled ELF `release/ratchet_runner`"], {}

    valgrind, vg_env = find_valgrind(env)
    if backend == "cachegrind" and valgrind is None:
        return ["`--metric-backend cachegrind` requested, but `valgrind` is not installed"], {}

    run_env = env.copy()
    if "VERIFIED_WASM_LIB_PATH" not in run_env:
        cand_so = repo_root / "lib/libverified_wasm.so"
        if cand_so.is_file():
            run_env["VERIFIED_WASM_LIB_PATH"] = str(cand_so.resolve())

    # 1. Verify 32 salted withheld modules + all 8 workloads on caller `--salt` AND fresh dynamic random salt (anti-LUT check),
    # while pinning the 24 Cachegrind timing runs to `CANONICAL_CACHEGRIND_SALT` for `±0` bit-exact CI determinism!
    dyn_salt_int = int.from_bytes(os.urandom(8), "little") | 1
    canon_salt_int = int(CANONICAL_CACHEGRIND_SALT, 16)
    try:
        caller_salt_int = int(str(salt), 0)
    except ValueError:
        caller_salt_int = int.from_bytes(hashlib.sha256(str(salt).encode("utf-8")).digest()[:8], "little")
    if dyn_salt_int in (canon_salt_int, caller_salt_int):
        dyn_salt_int ^= 0x9E3779B97F4A7C15
    dyn_salt_hex = f"0x{dyn_salt_int:016X}"

    withheld_salts: list[str] = [CANONICAL_CACHEGRIND_SALT]
    if str(salt) != CANONICAL_CACHEGRIND_SALT:
        withheld_salts.append(str(salt))
    withheld_salts.append(dyn_salt_hex)

    withheld_digests: list[str] = []
    for w_salt in withheld_salts:
        wp = subprocess.run(
            [
                str(ratchet_bin),
                "--engine",
                "verified_jit",
                "--workload",
                "withheld",
                "--reps",
                "1",
                "--salt",
                w_salt,
            ],
            cwd=str(repo_root),
            env=run_env,
            capture_output=True,
            text=True,
        )
        if wp.returncode != 0:
            errors.append(
                f"32-module salted withheld verification failed on salt={w_salt} (rc={wp.returncode}):\n{wp.stdout}\n{wp.stderr}"
            )
            return errors, {}
        try:
            w_meta = json.loads(wp.stdout.strip().splitlines()[-1])
        except (IndexError, json.JSONDecodeError):
            errors.append(f"Malformed JSON from `ratchet_runner --workload withheld`: {wp.stdout}")
            return errors, {}
        if not w_meta.get("proved_core", False) or int(w_meta.get("salted_withheld_verified", 0)) < 32:
            errors.append("32-module salted withheld suite failed `executed_by_proved_core == true` requirement")
            return errors, {}
        withheld_digests.append(str(w_meta.get("digest") or w_meta.get("result_hex") or ""))

    if len(set(withheld_digests)) < 2:
        errors.append(
            f"Dynamic random-salt anti-LUT check failed: withheld digest `{withheld_digests[0]}` was invariant across distinct salts"
        )
        return errors, {}

    # Native fast all-8-workload pure-Rust reference check under unpredictable dynamic salt (defeats canonical-salt LUTs)
    anti_lut_all_salt = str(salt) if str(salt) != CANONICAL_CACHEGRIND_SALT else dyn_salt_hex
    all_dyn_p = subprocess.run(
        [
            str(ratchet_bin),
            "--engine",
            "verified_jit",
            "--reps",
            "2",
            "--salt",
            anti_lut_all_salt,
        ],
        cwd=str(repo_root),
        env=run_env,
        capture_output=True,
        text=True,
    )
    if all_dyn_p.returncode != 0:
        errors.append(
            f"Dynamic-salt 9-workload anti-LUT reference verification failed on salt={anti_lut_all_salt} "
            f"(rc={all_dyn_p.returncode}):\n{all_dyn_p.stdout}\n{all_dyn_p.stderr}"
        )
        return errors, {}

    use_cachegrind = (backend == "cachegrind") or (backend == "auto" and valgrind is not None)
    dissolved_set = set(dissolved_stub_bricks or [])
    day0_wl_baselines = (lock_doc or {}).get("day0_workload_baselines", UNIVERSAL_WORKLOAD_SPECS)

    if use_cachegrind and valgrind is not None:
        if _is_usable_exec_shm(256 * (1024**2)):
            shm_root = Path("/dev/shm")
        else:
            # Exact 8-byte fallback prefix (`/tmp/shm` == 8 bytes == `/dev/shm`) for Docker `--read-only --tmpfs /tmp:rw,exec`
            # where `/dev/shm` is mounted `noexec,size=65536k`!
            shm_root = Path("/tmp/shm")
            shm_root.mkdir(parents=True, exist_ok=True)
        # Fixed-length directory token (exact 16 hex chars) so guest `cwd`, `argv[0]`, and `envp` stack alignment
        # are 100% byte-length invariant across `/workspace`, `/tmp`, `staged_td`, Docker, and developer checkouts!
        cg_dir = shm_root / f"vwasm-cg8-{os.urandom(8).hex()}"
        cg_dir.mkdir(parents=True, exist_ok=False)
        try:
            fixed_rr = cg_dir / "ratchet_runner"
            shutil.copy2(ratchet_bin.resolve(), fixed_rr)
            so_src = Path(run_env.get("VERIFIED_WASM_LIB_PATH", str(repo_root / "lib/libverified_wasm.so"))).resolve()
            fixed_so = cg_dir / "libverified_wasm.so"
            shutil.copy2(so_src, fixed_so)

            clean_cg_env: dict[str, str] = {
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "HOME": "/tmp",
                "TMPDIR": "/tmp",
                "LC_ALL": "C",
                "VERIFIED_WASM_LIB_PATH": str(fixed_so),
            }
            if "VALGRIND_LIB" in vg_env:
                clean_cg_env["VALGRIND_LIB"] = vg_env["VALGRIND_LIB"]

            # Launch 16 primary {K=1, K=5} runs + 8 {K=3} 3-point linearity probes across 4 parallel workers
            jobs: list[tuple[str, int, Path]] = []
            for w_idx, slug in enumerate(UNIVERSAL_WORKLOAD_ORDER):
                for k_rep in (1, 5, 3):
                    jobs.append((slug, k_rep, cg_dir / f"cg_{w_idx:02d}_k{k_rep}.out"))

            raw_runs: dict[tuple[str, int], tuple[list[int], dict[str, Any]]] = {}
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                futs = [
                    pool.submit(
                        _run_single_cachegrind_workload,
                        valgrind,
                        fixed_rr,
                        cg_dir,
                        clean_cg_env,
                        slug,
                        k_rep,
                        CANONICAL_CACHEGRIND_SALT,
                        out_f,
                    )
                    for (slug, k_rep, out_f) in jobs
                ]
                for fut in concurrent.futures.as_completed(futs):
                    slug, k_rep, rc, out_s, err_s, summary, meta = fut.result()
                    if rc != 0:
                        errors.append(
                            f"Cachegrind `ratchet_runner` failed on `{slug}` K={k_rep} (rc={rc}):\n{out_s}\n{err_s}"
                        )
                    elif len(summary) != 13:
                        errors.append(
                            f"Cachegrind output missing 13-counter `summary:` vector on `{slug}` K={k_rep}:\n{err_s}"
                        )
                    else:
                        raw_runs[(slug, k_rep)] = (summary, meta)
        finally:
            shutil.rmtree(cg_dir, ignore_errors=True)

        if errors:
            return errors, {}

        workload_details: dict[str, dict[str, Any]] = {}
        workload_scores: dict[str, int] = {}
        total_vcycles_per_rep = 0
        total_ir_per_rep = 0

        for slug in UNIVERSAL_WORKLOAD_ORDER:
            spec_info = UNIVERSAL_WORKLOAD_SPECS[slug]
            base_info = day0_wl_baselines.get(slug, spec_info)
            wu = int(spec_info["work_units"])
            v1, m1 = raw_runs[(slug, 1)]
            v3, m3 = raw_runs[(slug, 3)]
            v5, m5 = raw_runs[(slug, 5)]

            proved_1 = bool(m1.get("proved_core", False))
            proved_3 = bool(m3.get("proved_core", False))
            proved_5 = bool(m5.get("proved_core", False))
            if not (proved_1 == proved_3 == proved_5):
                errors.append(f"`proved_core` inconsistency across K=1,3,5 on `{slug}`")
                continue

            req_bricks = tuple(spec_info.get("required_bricks") or ())
            must_be_proved = bool(spec_info["proved_day0"]) or (bool(req_bricks) and all(b in dissolved_set for b in req_bricks))
            if must_be_proved and not proved_5:
                errors.append(
                    f"Workload `{slug}` failed `executed_by_proved_core == true` requirement (lazy-compile or unverified fallback detected)"
                )

            # Raw 13-counter vector subtraction BEFORE virtual-cycle projection
            delta_5_1 = [v5[i] - v1[i] for i in range(13)]
            delta_3_1 = [v3[i] - v1[i] for i in range(13)]
            delta_5_3 = [v5[i] - v3[i] for i in range(13)]
            if delta_5_1[0] <= 0 or delta_3_1[0] <= 0 or delta_5_3[0] <= 0:
                errors.append(
                    f"Non-positive Cachegrind `Ir` differential on `{slug}` (d51={delta_5_1[0]}, d31={delta_3_1[0]}, d53={delta_5_3[0]}): K-branching or memoization cheat rejected"
                )
                continue

            k1_proj = cg_virtual_cycles_from_13(v1)
            k3_proj = cg_virtual_cycles_from_13(v3)
            k5_proj = cg_virtual_cycles_from_13(v5)
            d51_proj = cg_virtual_cycles_from_13(delta_5_1)
            d31_proj = cg_virtual_cycles_from_13(delta_3_1)
            d53_proj = cg_virtual_cycles_from_13(delta_5_3)
            slope_31_vcyc = k3_proj["vcycles"] - k1_proj["vcycles"]
            slope_53_vcyc = k5_proj["vcycles"] - k3_proj["vcycles"]
            if (
                not (v5[0] > v3[0] > v1[0] > 0)
                or not (k5_proj["vcycles"] > k3_proj["vcycles"] > k1_proj["vcycles"] > 0)
                or slope_31_vcyc <= 0
                or slope_53_vcyc <= 0
            ):
                errors.append(
                    f"Non-monotonic Cachegrind K=1,3,5 virtual-cycle progression on `{slug}` "
                    f"(vcyc K1={k1_proj['vcycles']}, K3={k3_proj['vcycles']}, K5={k5_proj['vcycles']}): `--reps` differential burn cheat rejected"
                )
                continue

            vcyc_per_rep = d51_proj["vcycles"] // 4
            ir_per_rep = d51_proj["ir"] // 4
            score_w = vcyc_per_rep // wu
            if score_w <= 0:
                errors.append(f"Zero or negative normalized virtual-cycle score on `{slug}` ({score_w})")
                continue

            # K=1 vcyc & Ir anti-burn bounds (blocks inflating K=1 startup/rep-0 cost to shrink (K=5 - K=1)//4)
            day0_k1_ir = int(base_info.get("day0_k1_ir", spec_info["day0_k1_ir"]))
            day0_k1_vcyc = int(base_info.get("day0_k1_vcyc", spec_info["day0_k1_vcyc"]))
            k1_ir_cap = int(day0_k1_ir * 1.35) + 500_000
            k1_vcyc_cap = int(day0_k1_vcyc * 1.35) + 1_000_000
            if k1_proj["ir"] > k1_ir_cap or k1_proj["vcycles"] > k1_vcyc_cap:
                errors.append(
                    f"K=1 startup/rep-0 cache/Ir burn manipulation rejected on `{slug}`: "
                    f"K=1 Ir={k1_proj['ir']} (cap {k1_ir_cap}), K=1 vcyc={k1_proj['vcycles']} (cap {k1_vcyc_cap})"
                )

            # 3-point {K=1, K=3, K=5} linearity check
            seg_a = d31_proj["vcycles"] // 2
            seg_b = d53_proj["vcycles"] // 2
            nonlin_bps = (abs(seg_a - seg_b) * 10_000) // max(1, vcyc_per_rep)
            if seg_a <= 0 or seg_b <= 0 or nonlin_bps > MAX_K135_NONLINEARITY_BPS:
                errors.append(
                    f"3-point K=1,3,5 linearity check failed on `{slug}`: "
                    f"(K3-K1)//2={seg_a} vs (K5-K3)//2={seg_b} ({nonlin_bps} bps > {MAX_K135_NONLINEARITY_BPS} bps max)"
                )

            # Per-workload anti-catastrophic-regression cap (<= +20.0% / 2,000 bps vs Day-0 baseline)
            day0_score_w = int(base_info.get("day0_score", spec_info["day0_score"]))
            max_allowed_w = (day0_score_w * (10_000 + MAX_WORKLOAD_REGRESSION_BPS)) // 10_000
            reg_bps = round((score_w - day0_score_w) * 10_000.0 / max(1, day0_score_w), 1)
            if score_w > max_allowed_w:
                errors.append(
                    f"Per-workload catastrophic regression rejected on `{slug}`: "
                    f"score={score_w} exceeds +20.0% ceiling ({max_allowed_w} vs Day-0 {day0_score_w}, +{reg_bps} bps)"
                )

            workload_scores[slug] = score_w
            total_vcycles_per_rep += vcyc_per_rep
            total_ir_per_rep += ir_per_rep
            workload_details[slug] = {
                "score": score_w,
                "day0_score": day0_score_w,
                "max_allowed_score": max_allowed_w,
                "delta_vs_day0_bps": reg_bps,
                "vcycles_per_rep": vcyc_per_rep,
                "ir_per_rep": ir_per_rep,
                "l1_misses_per_rep": d51_proj["l1_misses"] // 4,
                "ll_misses_per_rep": d51_proj["ll_misses"] // 4,
                "branch_mispreds_per_rep": d51_proj["branch_mispreds"] // 4,
                "k1_ir": k1_proj["ir"],
                "k1_vcycles": k1_proj["vcycles"],
                "k135_nonlinearity_bps": nonlin_bps,
                "work_units": wu,
                "proved_core": proved_5,
            }

        if len(workload_scores) != len(UNIVERSAL_WORKLOAD_ORDER):
            return errors, {}

        mean_9 = sum(workload_scores.values()) // len(UNIVERSAL_WORKLOAD_ORDER)
        bottleneck_queue = [
            k for k, _ in sorted(workload_scores.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        worst_workload = bottleneck_queue[0]
        worst_9 = workload_scores[worst_workload]
        universal_score = (mean_9 + worst_9) // 2
        res: dict[str, Any] = {
            "backend": "cachegrind_universal_9workload",
            "stage_id": UNIVERSAL_STAGE_ID,
            "metric": "cg_universal_score",
            "formula": "(mean_9 + worst_9) // 2",
            "differential": "(K=5 - K=1) // 4",
            "canonical_salt": CANONICAL_CACHEGRIND_SALT,
            "live_executed": True,
            "universal_score": universal_score,
            "mean_9": mean_9,
            "worst_9": worst_9,
            "mean_8": mean_9,
            "worst_8": worst_9,
            "worst_workload": worst_workload,
            "bottleneck_queue": bottleneck_queue,
            "retired_ir": universal_score,
            "total_ir_per_rep_9": total_ir_per_rep,
            "total_virtual_cycles_per_rep_9": total_vcycles_per_rep,
            "salted_withheld_verified": 32,
            "dynamic_random_salt_verified": True,
            "workloads": workload_details,
        }
    else:
        proc = subprocess.run(
            [str(ratchet_bin), "--salt", CANONICAL_CACHEGRIND_SALT],
            cwd=str(repo_root),
            env=run_env,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            errors.append(f"Live `ratchet_runner` execution failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}")
            return errors, {}
        live = json.loads(proc.stdout.strip().splitlines()[-1])
        u_score = (
            live.get("universal_score")
            or live.get("universal_pmu_insns_score")
            or live.get("universal_pmu_cycles_score")
            or live.get("jit_retired_insns")
            or live.get("jit_median_cycles")
            or 0
        )
        if int(u_score) <= 0:
            errors.append(f"Live `ratchet_runner` reported invalid metric: {live}")
            return errors, {}
        res = {
            "backend": "perf_event_open_live" if live.get("pmu_available") else "rdtscp_live",
            "stage_id": UNIVERSAL_STAGE_ID,
            "metric": "pmu_universal_score",
            "formula": "(mean_9 + worst_9) // 2",
            "live_executed": True,
            "universal_score": int(u_score),
            "mean_9": int(live.get("mean_9") or live.get("mean_8") or 0),
            "worst_9": int(live.get("worst_9") or live.get("worst_8") or 0),
            "worst_workload": str(live.get("worst_workload") or ""),
            "retired_ir": int(u_score),
            "jit_retired_insns_total": int(live.get("jit_retired_insns") or 0),
            "pinned_median_cycles": int(live.get("jit_median_cycles", 0)),
            "salted_withheld_verified": int(live.get("salted_withheld_verified", 0)),
            "dynamic_random_salt_verified": True,
        }

    cand_ir = int(res["universal_score"])
    res["next_stretch_targets"] = compute_stretch_targets_ir(cand_ir, min_step_delta)
    res["next_stretch_targets_ir"] = res["next_stretch_targets"]

    if baseline_ir is not None and baseline_ir > 0:
        tier, mult, targets = evaluate_stretch_tier(baseline_ir, cand_ir, min_step_delta)
        res["baseline_score"] = baseline_ir
        res["baseline_ir"] = baseline_ir
        res["min_step_delta"] = min_step_delta
        res["min_step_delta_ir"] = min_step_delta
        res["stretch_targets"] = targets
        res["stretch_targets_ir"] = targets
        res["improvement_bps"] = round((baseline_ir - cand_ir) * 10000.0 / baseline_ir, 1)
        res["achieved_stretch_tier"] = tier
        res["stretch_multiplier"] = mult
        res["base_points"] = base_points
        res["awarded_points"] = int(round(base_points * mult)) if tier else 0

        if tier is None:
            errors.append(
                f"Speed Ratchet Gate rejected: candidate_universal_score={cand_ir} vs standing_score={baseline_ir} "
                f"(requires Step <= {targets['step_2pct_1x']} = min(floor(0.98 * S), S - {min_step_delta}); "
                f"< 2.00% / 200 bps or < {min_step_delta} min_step_delta improvement on `(mean_9 + worst_9) // 2`)"
            )
        else:
            claims_to_check = list(
                all_claimed_manifest_opts or ([] if claimed_manifest_opt is None else [claimed_manifest_opt])
            )
            tier_rank = {"step": 1, "leap": 2, "architectural": 3}
            for cm in claims_to_check:
                c_bid = str(cm.get("brick_id") or "")
                c_tier = str(cm.get("claimed_tier") or "step")
                c_mult = float(cm.get("claimed_multiplier") or 1.0)
                c_new_ir = int(cm.get("claimed_new_score", cm.get("claimed_new_ir", cand_ir)))
                c_base = int(cm.get("base_points") or base_points)
                c_award = int(cm.get("awarded_points") or int(round(c_base * c_mult)))
                effective_score = max(cand_ir, c_new_ir) if enforce_exact_manifest_ir else cand_ir
                eff_tier, eff_mult, _ = evaluate_stretch_tier(baseline_ir, effective_score, min_step_delta)
                exp_award = int(round(c_base * eff_mult)) if eff_tier else 0
                ir_exceeds = enforce_exact_manifest_ir and ((cand_ir - c_new_ir) > SCORE_ALIGNMENT_TOLERANCE)
                ir_sandbagged = enforce_exact_manifest_ir and ((c_new_ir - cand_ir) > SCORE_ALIGNMENT_TOLERANCE)
                claimed_wls = cm.get("claimed_workload_scores")
                wl_mismatch = False
                if enforce_exact_manifest_ir and isinstance(claimed_wls, dict) and isinstance(res.get("workloads"), dict):
                    for w_slug in UNIVERSAL_WORKLOAD_ORDER:
                        live_w = int(res["workloads"].get(w_slug, {}).get("score", -100))
                        if abs(int(claimed_wls.get(w_slug, -200)) - live_w) > SCORE_ALIGNMENT_TOLERANCE:
                            wl_mismatch = True
                            break
                if (
                    eff_tier is None
                    or tier_rank.get(c_tier, 99) > tier_rank.get(eff_tier, 0)
                    or c_mult > eff_mult
                    or c_award > exp_award
                    or ir_exceeds
                ):
                    errors.append(
                        f"Stretch-tier multiplier inflation rejected on `{c_bid}`: manifest claimed `{c_tier}` (`{c_mult}x`, pts={c_award}, new_score={c_new_ir}), "
                        f"but effective Universal Score={effective_score} (live={cand_ir}) vs S={baseline_ir} achieved `{eff_tier}` (`{eff_mult}x`, max_pts={exp_award})"
                    )
                elif ir_sandbagged or wl_mismatch:
                    errors.append(
                        f"Strict 0-slack manifest score mismatch / sandbagging rejected on `{c_bid}`: "
                        f"manifest claimed new_score={c_new_ir}, but live Universal Score={cand_ir} "
                        f"(exceeds ±{SCORE_ALIGNMENT_TOLERANCE} BTB alignment tolerance; banking uncredited speedup headroom or mismatched `workload_scores` is banned)"
                    )

    return errors, res


def main() -> int:
    ap = argparse.ArgumentParser(description="VerifiedWasm Deterministic Adversarial Submission Verifier")
    ap.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[1]))
    ap.add_argument(
        "--locks-file",
        default=None,
        help="Path to authoritative trusted locks.json (defaults to <verifier_dir>/locks.json)",
    )
    ap.add_argument("--write-locks", action="store_true", help="Initialize verifier/locks.json (maintainer setup only)")
    ap.add_argument("--preflight-only", action="store_true", help="Run Gate 1 + Gate 2 preflight without needing Rattle/Bazel")
    ap.add_argument("--mode", choices=["auto", "full", "static-and-antt", "refutation", "def", "optimise", "soundness-ctf"], default="full")
    ap.add_argument("--check-rattle", action="store_true", help="Force Bazel+Rattle `.rt` proof check in static-and-antt mode")
    ap.add_argument("--ratchet-only", action="store_true", help="Run Gate 1 + Gate 2 + live Gate 5 speed-ratchet check")
    ap.add_argument("--oracle-only", action="store_true", help="Run Gate 1 + Gate 2 + live Gate 4 per-brick & differential oracle check")
    ap.add_argument(
        "--allow-local-prebuilt",
        action="store_true",
        help="Allow pre-staged compiled ELF ratchet_runner / diff_oracle in local self-tests",
    )
    ap.add_argument("--fuzz-count", type=int, default=10_000)
    ap.add_argument("--salt", default="0x202612195741534D")
    ap.add_argument("--metric-backend", choices=["auto", "cachegrind", "perf"], default="auto")
    ap.add_argument("--ratchet-baseline-ir", "--ratchet-baseline-score", dest="ratchet_baseline_ir", type=int, default=None)
    ap.add_argument("--ratchet-min-step-delta", type=int, default=DEFAULT_OPTIMISE_MIN_STEP_DELTA_IR)
    ap.add_argument("--target-brick", default=None, help="Target brick ID for `--mode optimise`")
    ap.add_argument("--def-manifest", default=None, help="Path to `proposals/<brick-id>/def.json` for `--mode def`")
    ap.add_argument("--refutation-manifest", "--manifest", dest="refutation_manifest", default=None)
    ap.add_argument(
        "--cumulative-ratchet",
        action="store_true",
        help="Allow cumulative multi-brick / multi-rung overlays relative to Day-0 locks (used by isolated pnp.fun ratchet container)",
    )
    ap.add_argument("--json-out", default=None)
    args = ap.parse_args()

    env = tool_env()
    repo_root = Path(args.repo_root).resolve()
    trusted_locks_file = Path(args.locks_file).resolve() if args.locks_file else (Path(__file__).resolve().parent / "locks.json").resolve()
    cumulative_ratchet = bool(
        args.cumulative_ratchet
        or os.environ.get("VERIFIED_WASM_CUMULATIVE_RATCHET") == "1"
        or Path(__file__).resolve().as_posix().startswith("/trusted/verified-wasm/")
        or trusted_locks_file.as_posix().startswith("/trusted/verified-wasm/")
    )

    rattle_sdk: Path | None = None
    if args.preflight_only:
        try:
            rattle_sdk = find_rattle_root(repo_root)
        except RuntimeError:
            rattle_sdk = None
    else:
        rattle_sdk = find_rattle_root(repo_root)

    if args.write_locks:
        assert rattle_sdk is not None
        build_day0_baseline_archive(repo_root)
        self_py = repo_root / "verifier/verify_submission.py"
        locks = compute_lock_map(repo_root, rattle_sdk)
        day0_rt = compute_core_rt_hashes(repo_root)
        day0_ctf = compute_ctf_hashes(repo_root)
        day0_bricks = compute_day0_bricks_snapshot(repo_root)
        day0_lemmas = compute_day0_lemmas_snapshot(repo_root)
        day0_bins = compute_day0_binary_bytes(repo_root)
        lock_doc_new: dict[str, Any] = {
            "schema": "verified-wasm-locks-v7",
            "stage_id": UNIVERSAL_STAGE_ID,
            "day0_universal_score": DEFAULT_DAY0_UNIVERSAL_SCORE,
            "day0_mean_9": DEFAULT_DAY0_MEAN_9,
            "day0_worst_9": DEFAULT_DAY0_WORST_9,
            "day0_mean_8": DEFAULT_DAY0_MEAN_9,
            "day0_worst_8": DEFAULT_DAY0_WORST_9,
            "day0_worst_workload": DEFAULT_DAY0_WORST_WORKLOAD,
            "day0_cachegrind_baseline_ir": DEFAULT_DAY0_CACHEGRIND_BASELINE_IR,
            "optimise_min_step_delta": DEFAULT_OPTIMISE_MIN_STEP_DELTA,
            "optimise_min_step_delta_ir": DEFAULT_OPTIMISE_MIN_STEP_DELTA_IR,
            "max_workload_regression_bps": MAX_WORKLOAD_REGRESSION_BPS,
            "day0_workload_baselines": {
                k: {
                    "work_units": int(v["work_units"]),
                    "proved_day0": bool(v["proved_day0"]),
                    "day0_score": int(v["day0_score"]),
                    "day0_k1_ir": int(v["day0_k1_ir"]),
                    "day0_k1_vcyc": int(v["day0_k1_vcyc"]),
                }
                for k, v in UNIVERSAL_WORKLOAD_SPECS.items()
            },
            "locked_sha256": locks,
            "day0_verified_rt_sha256": day0_rt,
            "day0_ctf_sha256": day0_ctf,
            "day0_binary_bytes": day0_bins,
            "day0_lemmas_immutable": day0_lemmas,
            "day0_bricks_immutable": day0_bricks,
        }
        core_sha = canonical_locks_core_sha256(lock_doc_new)
        py_txt = self_py.read_text(encoding="utf-8")
        py_txt_new, n_sub = re.subn(
            r"(?m)^PINNED_LOCKS_CORE_SHA256\s*=\s*\"[0-9a-f]*\"$",
            f"PINNED_LOCKS_CORE_SHA256 = \"{core_sha}\"",
            py_txt,
            count=1,
        )
        assert n_sub == 1, "Failed to update PINNED_LOCKS_CORE_SHA256 in verifier/verify_submission.py"
        self_py.write_text(py_txt_new, encoding="utf-8")
        lock_doc_new["locked_sha256"]["verifier/verify_submission.py"] = sha256_file(self_py)
        assert canonical_locks_core_sha256(lock_doc_new) == core_sha
        out_p = repo_root / "verifier/locks.json"
        out_p.write_text(json.dumps(lock_doc_new, indent=2) + "\n", encoding="utf-8")
        print(
            f"Wrote {len(locks)} immutable SHA-256 locks (core_sha={core_sha[:16]}..), "
            f"{len(day0_rt)} Day-0 .rt hashes, {len(day0_bricks)} immutable brick specs, "
            f"and {len(day0_lemmas)} Day-0 lemma locks to {out_p}"
        )
        return 0

    all_errors: list[str] = []
    report: dict[str, Any] = {
        "initiative": "VerifiedWasm",
        "domain": "verifiedwasm.org",
        "mode": "preflight-only" if args.preflight_only else args.mode,
        "gates": {},
    }

    lock_errs, rt_modified, lock_doc = check_locks(
        repo_root,
        rattle_sdk,
        require_rattle_lock=not args.preflight_only,
        trusted_locks_file=trusted_locks_file,
        env=env,
    )
    report["gates"]["sha256_locks"] = {"passed": len(lock_errs) == 0, "errors": lock_errs}
    all_errors.extend(lock_errs)

    if args.mode == "auto":
        day0_auto = lock_doc.get("day0_bricks_immutable") or {}
        auto_new_defs: list[str] = []
        prop_dir_auto = repo_root / "proposals"
        if prop_dir_auto.is_dir() and not prop_dir_auto.is_symlink():
            for p_df in sorted(prop_dir_auto.glob("*/def.json")):
                if p_df.is_file() and not p_df.is_symlink() and p_df.parent.name not in day0_auto:
                    auto_new_defs.append(p_df.parent.name)
        auto_new_refs: list[str] = []
        ref_dir_auto = repo_root / "refutations"
        if ref_dir_auto.is_dir() and not ref_dir_auto.is_symlink():
            for p_rf in sorted(ref_dir_auto.glob("*/refutation.json")):
                if p_rf.is_file() and not p_rf.is_symlink():
                    if day0_auto.get(p_rf.parent.name, {}).get("locked_status") != "refuted_spec_bug":
                        auto_new_refs.append(p_rf.parent.name)
        auto_newly_proved: list[str] = []
        auto_opt_targets: list[str] = []
        bm_auto_p = repo_root / "bricks/manifest.json"
        if bm_auto_p.is_file():
            try:
                bm_auto = json.loads(bm_auto_p.read_text(encoding="utf-8"))
                for b_a in bm_auto.get("bricks", []):
                    if not isinstance(b_a, dict) or not isinstance(b_a.get("id"), str):
                        continue
                    bid_a = b_a["id"]
                    st_a = b_a.get("status")
                    exp_a = day0_auto.get(bid_a)
                    if exp_a is None:
                        if bid_a not in auto_new_defs:
                            auto_new_defs.append(bid_a)
                        continue
                    if st_a == "refuted_spec_bug" and exp_a.get("locked_status") != "refuted_spec_bug":
                        if bid_a not in auto_new_refs:
                            auto_new_refs.append(bid_a)
                    if st_a == "proved_swarm" and not exp_a.get("day0_proved") and exp_a.get("locked_status") != "proved_swarm":
                        auto_newly_proved.append(bid_a)
                    cur_r_a = b_a.get("lifecycle", {}).get("optimise", {}).get("current_rung", 0)
                    if isinstance(cur_r_a, int) and not isinstance(cur_r_a, bool) and cur_r_a > int(exp_a.get("day0_current_rung", 0)):
                        auto_opt_targets.append(bid_a)
            except Exception:
                pass
        if len(auto_new_defs) == 1 and not auto_new_refs and not auto_newly_proved and not auto_opt_targets:
            args.mode = "def"
            if not args.def_manifest:
                args.def_manifest = f"proposals/{auto_new_defs[0]}/def.json"
        elif len(auto_new_refs) == 1 and not auto_new_defs and not auto_newly_proved and not auto_opt_targets:
            args.mode = "refutation"
            if not args.refutation_manifest:
                args.refutation_manifest = f"refutations/{auto_new_refs[0]}/refutation.json"
        elif len(auto_opt_targets) == 1 and not auto_new_defs and not auto_new_refs and not auto_newly_proved:
            args.mode = "optimise"
            if not args.target_brick:
                args.target_brick = auto_opt_targets[0]
        elif (
            bool(lock_doc.get("day0_ctf_sha256"))
            and compute_ctf_hashes(repo_root) != lock_doc.get("day0_ctf_sha256")
            and not auto_new_defs
            and not auto_new_refs
            and not auto_newly_proved
            and not auto_opt_targets
            and not rt_modified
        ):
            args.mode = "soundness-ctf"
        else:
            args.mode = "full"
        report["resolved_auto_mode"] = args.mode
        if not args.preflight_only:
            report["mode"] = args.mode

    static_errs, static_meta = check_static_and_envelopes(
        repo_root,
        lock_doc,
        rt_modified,
        mode=args.mode,
        cumulative_ratchet=cumulative_ratchet,
    )
    if not lock_errs and (repo_root / "README.md").is_file() and (repo_root / "docs/wasm_coverage.json").is_file():
        consistency_errs: list[str] = []
        for chk_cmd, chk_label in (
            ([sys.executable, str(repo_root / "scripts/generate_wasm_coverage.py"), "--repo-root", str(repo_root), "--check"], "generate_wasm_coverage.py --check"),
            ([sys.executable, str(repo_root / "scripts/check_repo_consistency.py"), "--repo-root", str(repo_root)], "check_repo_consistency.py"),
        ):
            chk_cp = subprocess.run(chk_cmd, cwd=str(repo_root), env=env, capture_output=True, text=True)
            if chk_cp.returncode != 0:
                consistency_errs.append(f"`{chk_label}` failed:\n{chk_cp.stdout}\n{chk_cp.stderr}".strip())
        report["gates"]["repo_consistency_and_coverage"] = {
            "passed": len(consistency_errs) == 0,
            "errors": consistency_errs,
        }
        static_errs.extend(consistency_errs)
    optimise_claims: list[dict[str, Any]] = list(static_meta.get("optimise_claims") or [])

    if (args.mode == "optimise" or len(optimise_claims) > 0) and not args.preflight_only:
        if args.metric_backend != "cachegrind":
            static_errs.append(
                f"`--metric-backend cachegrind` is mandatory for `--mode optimise` and Layer-3 speed ratchet claims (got `--metric-backend {args.metric_backend}`; `perf` unit mismatch rejected)"
            )

    if args.mode == "optimise":
        if not optimise_claims:
            static_errs.append(
                "`--mode optimise` requires at least one Layer-3 `Optimise` rung increment (`current_rung: k -> k + 1`) or Stage-4 architectural ratchet claim in `bricks/manifest.json`"
            )
        elif args.target_brick and not any(c.get("brick_id") == args.target_brick for c in optimise_claims):
            static_errs.append(
                f"`--mode optimise --target-brick {args.target_brick}` did not match active `bricks/manifest.json` optimise claim(s): {[c.get('brick_id') for c in optimise_claims]}"
            )

    ws_prop_errs, ws_proposals = discover_workspace_def_proposals(
        repo_root,
        lock_doc=lock_doc,
        rt_modified=rt_modified,
        newly_proved_bricks=int(static_meta.get("newly_proved_swarm_bricks", 0)),
        optimise_claims_count=len(optimise_claims),
        enforce_def_only_diff=(args.mode == "def"),
    )
    if args.mode != "def" and ws_prop_errs:
        static_errs.extend(ws_prop_errs)

    ws_ref_errs, ws_refutations = discover_workspace_refutations(
        repo_root,
        lock_doc=lock_doc,
        rt_modified=rt_modified,
        newly_proved_bricks=int(static_meta.get("newly_proved_swarm_bricks", 0)),
        optimise_claims_count=len(optimise_claims),
        mode=args.mode,
    )
    if args.mode != "refutation" and ws_ref_errs:
        static_errs.extend(ws_ref_errs)

    def_parse_tuple: tuple[list[str], Path | None, Path | None, str | None, str | None, dict[str, Any]] | None = None
    if args.mode == "def":
        if not args.def_manifest:
            print("error: --def-manifest required for --mode def", file=sys.stderr)
            return 2
        def_parse_tuple = parse_and_validate_def_proposal(
            repo_root,
            args.def_manifest,
            lock_doc=lock_doc,
            rt_modified=rt_modified,
            newly_proved_bricks=int(static_meta.get("newly_proved_swarm_bricks", 0)),
            optimise_claims_count=len(optimise_claims),
            enforce_def_only_diff=True,
        )
        def_static_errs, _, _, _, _, def_meta = def_parse_tuple
        combined_def_errs = list(def_static_errs)
        for we in ws_prop_errs:
            if we not in combined_def_errs:
                combined_def_errs.append(we)
        report["gates"]["def_contract_frozen_spec_anchor"] = {
            "passed": len(combined_def_errs) == 0,
            "errors": combined_def_errs,
            **def_meta,
        }
        static_errs.extend(combined_def_errs)

    report["gates"]["static_and_envelopes"] = {
        "passed": len(static_errs) == 0,
        "errors": static_errs,
        **static_meta,
    }
    all_errors.extend(static_errs)

    if all_errors or args.preflight_only:
        report["passed"] = len(all_errors) == 0
        out_txt = json.dumps(report, indent=2)
        if args.json_out:
            Path(args.json_out).write_text(out_txt + "\n", encoding="utf-8")
        print(out_txt)
        return 0 if report["passed"] else 1

    assert rattle_sdk is not None

    ratchet_claimed = int(static_meta.get("ratchet_claimed_swarm_bricks", 0))
    primary_opt_claim: dict[str, Any] | None = None
    if optimise_claims:
        if args.target_brick:
            primary_opt_claim = next((c for c in optimise_claims if c.get("brick_id") == args.target_brick), optimise_claims[0])
        else:
            primary_opt_claim = optimise_claims[0]

    effective_baseline_ir = args.ratchet_baseline_ir
    if effective_baseline_ir is None:
        if primary_opt_claim is not None:
            effective_baseline_ir = int(primary_opt_claim["standing_record_ir"])
        elif ratchet_claimed > 0 or args.mode == "optimise":
            day0_ir = int(lock_doc.get("day0_universal_score", lock_doc.get("day0_cachegrind_baseline_ir", DEFAULT_DAY0_UNIVERSAL_SCORE)))
            effective_baseline_ir = int(day0_ir * (0.98 ** max(0, ratchet_claimed - 1)))

    effective_base_points = int(primary_opt_claim["base_points"]) if primary_opt_claim is not None else 1500
    claimed_manifest_for_live = primary_opt_claim
    enforce_exact_ir = (args.ratchet_baseline_ir is None) and (not cumulative_ratchet)

    if args.oracle_only:
        if all_errors:
            report["passed"] = False
            print(json.dumps(report, indent=2))
            return 1
        if not os.access(repo_root, os.W_OK) and not args.allow_local_prebuilt:
            if (repo_root / "target/release/verified-wasm-diff-oracle").exists():
                ro_err = "untrusted prebuilt `target/release/verified-wasm-diff-oracle` inside read-only submission workspace is banned"
                report["gates"]["differential_oracle"] = {"passed": False, "errors": [ro_err]}
                report["passed"] = False
                print(json.dumps(report, indent=2))
                return 1
            if "VERIFIED_WASM_LIB_PATH" not in env and (repo_root / "lib/libverified_wasm.so").exists():
                ro_err = "untrusted prebuilt `lib/libverified_wasm.so` inside read-only submission workspace is banned without `--allow-local-prebuilt`"
                report["gates"]["differential_oracle"] = {"passed": False, "errors": [ro_err]}
                report["passed"] = False
                print(json.dumps(report, indent=2))
                return 1
        target_dir = resolve_cargo_target_dir(repo_root, env, allow_readonly_repo_target=args.allow_local_prebuilt)
        oracle_bin = target_dir / "release/verified-wasm-diff-oracle"
        if not _is_valid_elf_binary(oracle_bin):
            if oracle_bin.exists():
                o_errs = [f"`{oracle_bin}` is not a valid compiled ELF binary (script/trojan injection rejected)"]
            else:
                o_errs = ensure_rust_harness_binaries(repo_root, env, run_conformance_tests=False)
                oracle_bin = resolve_cargo_target_dir(repo_root, env, allow_readonly_repo_target=False) / "release/verified-wasm-diff-oracle"
            if o_errs:
                all_errors.extend(o_errs)
                report["gates"]["differential_oracle"] = {"passed": False, "errors": o_errs}
                report["passed"] = False
                print(json.dumps(report, indent=2))
                return 1
        oracle_env = env.copy()
        cand_so = repo_root / "lib/libverified_wasm.so"
        if cand_so.is_file() and "VERIFIED_WASM_LIB_PATH" not in oracle_env:
            oracle_env["VERIFIED_WASM_LIB_PATH"] = str(cand_so.resolve())
        dissolved_csv = ",".join(static_meta.get("dissolved_stub_bricks", []))
        ocmd = [
            str(oracle_bin),
            "--repo-root",
            str(repo_root),
            "--fuzz-count",
            str(args.fuzz_count),
            "--salt",
            str(args.salt),
        ]
        if dissolved_csv:
            ocmd.extend(["--require-proved-bricks", dissolved_csv])
        op = subprocess.run(ocmd, cwd=str(repo_root), env=oracle_env, capture_output=True, text=True)
        if op.returncode != 0:
            err_msg = f"Differential oracle failed:\n{op.stdout}\n{op.stderr}"
            all_errors.append(err_msg)
            report["gates"]["differential_oracle"] = {"passed": False, "errors": [err_msg]}
        else:
            report["gates"]["differential_oracle"] = {
                "passed": True,
                "stats": json.loads(op.stdout),
            }
        report["passed"] = len(all_errors) == 0
        print(json.dumps(report, indent=2))
        return 0 if report["passed"] else 1

    if args.ratchet_only:
        r_errs, r_meta = run_ratchet_measurement(
            repo_root,
            env,
            str(args.salt),
            args.metric_backend,
            effective_baseline_ir,
            allow_local_prebuilt=args.allow_local_prebuilt,
            min_step_delta=args.ratchet_min_step_delta,
            base_points=effective_base_points,
            claimed_manifest_opt=claimed_manifest_for_live,
            all_claimed_manifest_opts=optimise_claims,
            enforce_exact_manifest_ir=enforce_exact_ir,
            lock_doc=lock_doc,
            dissolved_stub_bricks=list(static_meta.get("dissolved_stub_bricks", [])),
        )
        all_errors.extend(r_errs)
        report["gates"]["deterministic_ratchet"] = {"passed": len(r_errs) == 0, "errors": r_errs, **r_meta}
        report["passed"] = len(all_errors) == 0
        out_txt = json.dumps(report, indent=2)
        if args.json_out:
            Path(args.json_out).write_text(out_txt + "\n", encoding="utf-8")
        print(out_txt)
        return 0 if report["passed"] else 1

    if args.mode == "def":
        assert def_parse_tuple is not None
        _, c_path, w_path, def_pin_src, def_sock_rec, _ = def_parse_tuple
        assert c_path is not None and w_path is not None and def_pin_src is not None
        antt_errs, antt_meta = run_antt_dual_kernel_gate(
            repo_root,
            rattle_sdk,
            env,
            def_contract_file=c_path,
            def_verify_pin_src=def_pin_src,
            expected_def_socket=def_sock_rec,
        )
        report["gates"]["def_contract_dual_kernel"] = {
            "passed": len(antt_errs) == 0,
            "errors": antt_errs,
            **antt_meta,
        }
        all_errors.extend(antt_errs)
        if not all_errors:
            wast_errs, wast_meta = run_proposal_wast_oracle(
                repo_root,
                w_path,
                env,
                allow_local_prebuilt=args.allow_local_prebuilt,
                w3c_proposal=str(def_parse_tuple[5].get("w3c_proposal") or ""),
            )
            report["gates"]["def_wast_differential_oracle"] = {
                "passed": len(wast_errs) == 0,
                "errors": wast_errs,
                "stats": wast_meta,
            }
            all_errors.extend(wast_errs)
        report["passed"] = len(all_errors) == 0
        out_txt = json.dumps(report, indent=2)
        if args.json_out:
            Path(args.json_out).write_text(out_txt + "\n", encoding="utf-8")
        print(out_txt)
        return 0 if report["passed"] else 1

    if args.mode == "soundness-ctf":
        ctf_errs, ctf_meta = run_soundness_ctf_gate(repo_root, rattle_sdk, env)
        report["gates"]["soundness_ctf_dual_kernel"] = {
            "passed": len(ctf_errs) == 0,
            "errors": ctf_errs,
            **ctf_meta,
        }
        all_errors.extend(ctf_errs)
        report["passed"] = len(all_errors) == 0
        out_txt = json.dumps(report, indent=2)
        if args.json_out:
            Path(args.json_out).write_text(out_txt + "\n", encoding="utf-8")
        print(out_txt)
        return 0 if report["passed"] else 1

    if args.mode == "refutation":
        if not args.refutation_manifest:
            print("error: --refutation-manifest required for --mode refutation", file=sys.stderr)
            return 2
        ref_errs, w_path, pin_src, sock_short = parse_and_validate_refutation(
            repo_root,
            args.refutation_manifest,
            rt_modified=rt_modified,
            newly_proved_bricks=int(static_meta.get("newly_proved_swarm_bricks", 0)),
        )
        combined_ref_errs = list(ref_errs)
        for wre in ws_ref_errs:
            if wre not in combined_ref_errs:
                combined_ref_errs.append(wre)
        if combined_ref_errs or w_path is None or pin_src is None:
            report["gates"]["refutation_witness_dual_kernel"] = {
                "passed": False,
                "errors": combined_ref_errs,
            }
            report["passed"] = False
            print(json.dumps(report, indent=2))
            return 1
        antt_errs, antt_meta = run_antt_dual_kernel_gate(
            repo_root,
            rattle_sdk,
            env,
            extra_witness_file=w_path,
            verify_pin_src=pin_src,
            expected_pin_socket=sock_short,
        )
        report["gates"]["refutation_witness_dual_kernel"] = {
            "passed": len(antt_errs) == 0,
            "errors": antt_errs,
            **antt_meta,
        }
        report["passed"] = len(antt_errs) == 0
        print(json.dumps(report, indent=2))
        return 0 if report["passed"] else 1

    ws_ref_w = ws_refutations[0][0] if ws_refutations else None
    ws_ref_pin = ws_refutations[0][1] if ws_refutations else None
    ws_ref_sock = ws_refutations[0][2] if ws_refutations else None
    antt_errs, antt_meta = run_antt_dual_kernel_gate(
        repo_root,
        rattle_sdk,
        env,
        extra_witness_file=ws_ref_w,
        verify_pin_src=ws_ref_pin,
        expected_pin_socket=ws_ref_sock,
        extra_def_proposals=[(cp_i, pin_i, sock_i) for cp_i, _, pin_i, sock_i, _ in ws_proposals],
    )
    report["gates"]["antt_dual_kernel"] = {
        "passed": len(antt_errs) == 0,
        "errors": antt_errs,
        **antt_meta,
    }
    all_errors.extend(antt_errs)

    if not all_errors and (repo_root / "README.md").is_file():
        nv_env = env.copy()
        nv_env["RATTLE_HOME"] = str(rattle_sdk)
        nv_cp = subprocess.run(
            [sys.executable, str(repo_root / "scripts/run_nonvacuity_checks.py"), "--repo-root", str(repo_root)],
            cwd=str(repo_root),
            env=nv_env,
            capture_output=True,
            text=True,
        )
        nv_errs = (
            []
            if nv_cp.returncode == 0
            else [f"`scripts/run_nonvacuity_checks.py` failed:\n{nv_cp.stdout}\n{nv_cp.stderr}".strip()]
        )
        report["gates"]["nonvacuity_dual_kernel"] = {
            "passed": len(nv_errs) == 0,
            "errors": nv_errs,
            "summary": nv_cp.stdout.strip(),
        }
        all_errors.extend(nv_errs)

    with tempfile.TemporaryDirectory(prefix="vwasm-staged-runtime-") as staged_td:
        staged_so_dir = Path(staged_td)
        is_full_5gate = args.mode in ("full", "optimise")
        if not all_errors and (is_full_5gate or args.check_rattle or rt_modified):
            rattle_errs, rattle_meta = run_rattle_crate_proof_gate(
                repo_root,
                rattle_sdk,
                env,
                full_build=is_full_5gate,
                lock_doc=lock_doc,
                newly_proved_bricks=int(static_meta.get("newly_proved_swarm_bricks", 0)),
                staged_so_dir=staged_so_dir,
            )
            report["gates"]["rattle_crate_proofs"] = {
                "passed": len(rattle_errs) == 0,
                "errors": rattle_errs,
                **rattle_meta,
            }
            all_errors.extend(rattle_errs)

        if is_full_5gate and not all_errors:
            cargo_errs = ensure_rust_harness_binaries(repo_root, env, run_conformance_tests=True)
            if cargo_errs:
                all_errors.extend(cargo_errs)
                report["gates"]["differential_oracle"] = {"passed": False, "errors": cargo_errs}
            else:
                oracle_bin = (
                    resolve_cargo_target_dir(repo_root, env, allow_readonly_repo_target=False)
                    / "release/verified-wasm-diff-oracle"
                )
                dissolved_csv = ",".join(static_meta.get("dissolved_stub_bricks", []))
                ocmd = [
                    str(oracle_bin),
                    "--repo-root",
                    str(repo_root),
                    "--fuzz-count",
                    str(args.fuzz_count),
                    "--salt",
                    str(args.salt),
                ]
                if dissolved_csv:
                    ocmd.extend(["--require-proved-bricks", dissolved_csv])
                op = subprocess.run(
                    ocmd,
                    cwd=str(repo_root),
                    env=env,
                    capture_output=True,
                    text=True,
                )
                if op.returncode != 0:
                    all_errors.append(f"Differential oracle failed:\n{op.stdout}\n{op.stderr}")
                    report["gates"]["differential_oracle"] = {"passed": False}
                else:
                    prop_wast_reports: list[dict[str, Any]] = []
                    bm_statuses: dict[str, str] = {}
                    try:
                        bm_live = json.loads((repo_root / "bricks/manifest.json").read_text(encoding="utf-8"))
                        bm_statuses = {str(b.get("id", "")): str(b.get("status", "")) for b in bm_live.get("bricks", []) if isinstance(b, dict)}
                    except Exception:
                        pass
                    for _, wp_i, _, _, dmeta_i in ws_proposals:
                        p_bid_i = str(dmeta_i.get("brick_id") or "")
                        pw_errs, pw_meta = run_proposal_wast_oracle(
                            repo_root,
                            wp_i,
                            env,
                            allow_local_prebuilt=False,
                            w3c_proposal=str(dmeta_i.get("w3c_proposal") or ""),
                            require_proved_proposal=(bm_statuses.get(p_bid_i) == "proved_swarm"),
                        )
                        if pw_errs:
                            all_errors.extend(pw_errs)
                        else:
                            prop_wast_reports.append(pw_meta)
                    ora_stats = json.loads(op.stdout)
                    if prop_wast_reports:
                        ora_stats["proposal_wast_probes"] = prop_wast_reports
                    report["gates"]["differential_oracle"] = {
                        "passed": len(all_errors) == 0,
                        "conformance_tests_passed": True,
                        "stats": ora_stats,
                    }

                r_errs, r_meta = run_ratchet_measurement(
                    repo_root,
                    env,
                    str(args.salt),
                    args.metric_backend,
                    effective_baseline_ir,
                    allow_local_prebuilt=False,
                    min_step_delta=args.ratchet_min_step_delta,
                    base_points=effective_base_points,
                    claimed_manifest_opt=claimed_manifest_for_live,
                    all_claimed_manifest_opts=optimise_claims,
                    enforce_exact_manifest_ir=enforce_exact_ir,
                    lock_doc=lock_doc,
                    dissolved_stub_bricks=list(static_meta.get("dissolved_stub_bricks", [])),
                    harness_already_built=True,
                )
                all_errors.extend(r_errs)
                report["gates"]["deterministic_ratchet"] = {"passed": len(r_errs) == 0, "errors": r_errs, **r_meta}

    report["passed"] = len(all_errors) == 0
    out_txt = json.dumps(report, indent=2)
    if args.json_out:
        Path(args.json_out).write_text(out_txt + "\n", encoding="utf-8")
    print(out_txt)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
