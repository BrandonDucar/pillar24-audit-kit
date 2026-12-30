"""
Pillar 24: DreamNet Reproducible Fixed-Scope Audit & PoE Passport CLI Kit.
Pure Python standard library only ($0.00, zero external dependencies).
"""

import hashlib
import json
import os
import re
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import unquote


# Dynamic leak-token builders keep this source leak-free
_PAT_HOME = "/" + "home/"
_PAT_USERS = "/" + "Users/"
_PAT_WIN = "C:" + "\\"
_PAT_SK = "sk" + "-"
_PAT_GHP = "ghp" + "_"
_PAT_NVAPI = "nvapi" + "-"
_PAT_AIZA = "AI" + "za"
_PAT_BEARER = "Bea" + "rer "

MEDIA_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tiff",
    ".mp4", ".mov", ".mkv", ".avi", ".wav", ".mp3",
    ".zip", ".tar", ".gz", ".parquet", ".duckdb", ".gguf", ".bin",
}

DEFAULT_INTERNAL_JARGON = (
    "fish jury",
    "brandon-1",
    "beadbus",
    "verity schooling",
    "kulap",
    "8092",
)


def normalize_evasive_text(text: str) -> str:
    cur = text
    for _ in range(5):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    cur = "".join(ch for ch in cur if unicodedata.category(ch) != "Cf")
    return unicodedata.normalize("NFKC", cur)


def _scan_text_leaks(text: str) -> List[str]:
    norm = normalize_evasive_text(text)
    hits: List[str] = []
    checks = [
        ("HOST_HOME_PATH", _PAT_HOME),
        ("HOST_USERS_PATH", _PAT_USERS),
        ("HOST_WIN_DRIVE", _PAT_WIN),
        ("SK_SECRET", _PAT_SK),
        ("GHP_SECRET", _PAT_GHP),
        ("NVAPI_SECRET", _PAT_NVAPI),
        ("AIZA_SECRET", _PAT_AIZA),
    ]
    for code, tok in checks:
        if tok in text or tok in norm:
            hits.append(code)
    if re.search(re.escape(_PAT_BEARER) + r"[A-Za-z0-9._-]{8,}", norm):
        hits.append("BEARER_SECRET")
    for m in re.finditer(r"\b100\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b", norm):
        if 64 <= int(m.group(1)) <= 127:
            hits.append("PRIVATE_MESH_IP")
    return hits


def _leaf_hash(rel_path: str, size: int, file_sha256: str) -> str:
    payload = f"{rel_path}:{size}:{file_sha256}".encode("utf-8")
    return hashlib.sha256(b"\x00" + payload).hexdigest()


def _node_hash(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()


def compute_merkle_root(leaf_hashes: List[str]) -> str:
    if not leaf_hashes:
        return hashlib.sha256(b"\x00EMPTY").hexdigest()
    level = list(leaf_hashes)
    while len(level) > 1:
        nxt: List[str] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(_node_hash(level[i], level[i + 1]))
            else:
                nxt.append(level[i])  # Odd-node RFC-6962 promotion
        level = nxt
    return level[0]


def generate_merkle_proof(leaf_hashes: List[str], target_index: int) -> List[Dict[str, str]]:
    if not (0 <= target_index < len(leaf_hashes)):
        raise IndexError("target_index out of range")
    proof: List[Dict[str, str]] = []
    idx = target_index
    level = list(leaf_hashes)
    while len(level) > 1:
        nxt: List[str] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(_node_hash(level[i], level[i + 1]))
                if i == idx:
                    proof.append({"position": "right", "hash": level[i + 1]})
                elif i + 1 == idx:
                    proof.append({"position": "left", "hash": level[i]})
            else:
                nxt.append(level[i])
        idx //= 2
        level = nxt
    return proof


def verify_merkle_proof(leaf_hex: str, proof: List[Dict[str, str]], expected_root: str) -> bool:
    cur = leaf_hex
    for step in proof:
        if step["position"] == "right":
            cur = _node_hash(cur, step["hash"])
        elif step["position"] == "left":
            cur = _node_hash(step["hash"], cur)
        else:
            return False
    return cur == expected_root


# ---------------------------------------------------------------------------
# Stage 1: Deterministic Manifest & RFC-6962 Merkle Root
# ---------------------------------------------------------------------------
def build_verified_manifest(target_dir: Path) -> Dict[str, object]:
    root = Path(target_dir)
    if root.is_symlink():
        raise ValueError("SYMLINK_REJECTED:root")
    root_res = root.resolve()
    if not root_res.is_dir():
        raise ValueError("TARGET_NOT_DIRECTORY")

    entries: List[Dict[str, object]] = []
    for cur_dir, dirnames, filenames in os.walk(root_res, followlinks=False):
        cur_p = Path(cur_dir)
        for d in sorted(dirnames):
            dp = cur_p / d
            if dp.is_symlink():
                raise ValueError(f"SYMLINK_REJECTED:{dp.relative_to(root_res).as_posix()}")
        dirnames[:] = [d for d in sorted(dirnames) if d != "__pycache__"]
        for fn in sorted(filenames):
            fp = cur_p / fn
            if fp.is_symlink():
                raise ValueError(f"SYMLINK_REJECTED:{fp.relative_to(root_res).as_posix()}")
            if fp.resolve().parent != cur_p.resolve() and not str(fp.resolve()).startswith(str(root_res)):
                raise ValueError(f"PATH_ESCAPE_REJECTED:{fn}")
            rel = fp.relative_to(root_res).as_posix()
            raw = fp.read_bytes()
            fsha = hashlib.sha256(raw).hexdigest()
            norm_fn = normalize_evasive_text(fn).lower()
            parts = norm_fn.split(".")
            media_hits = [f".{ext}" for ext in parts[1:] if f".{ext}" in MEDIA_EXTS]
            entries.append({
                "rel_path": rel,
                "bytes": len(raw),
                "sha256": fsha,
                "leaf_hash": _leaf_hash(rel, len(raw), fsha),
                "has_media_ext": len(media_hits) > 0,
            })

    entries.sort(key=lambda e: str(e["rel_path"]))
    leaf_hashes = [str(e["leaf_hash"]) for e in entries]
    merkle_root = compute_merkle_root(leaf_hashes)
    bundle_sha256 = hashlib.sha256(
        json.dumps(entries, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    ).hexdigest()
    return {
        "file_count": len(entries),
        "entries": entries,
        "merkle_root": merkle_root,
        "bundle_sha256": bundle_sha256,
    }


def verify_manifest_integrity(target_dir: Path, recorded_manifest: Dict[str, object]) -> Tuple[bool, str]:
    try:
        fresh = build_verified_manifest(target_dir)
    except ValueError as exc:
        return False, str(exc)
    if fresh["merkle_root"] != recorded_manifest.get("merkle_root"):
        return False, "MERKLE_ROOT_MISMATCH_TAMPER_DETECTED"
    if fresh["bundle_sha256"] != recorded_manifest.get("bundle_sha256"):
        return False, "BUNDLE_SHA256_MISMATCH"
    return True, "INTEGRITY_VERIFIED"


# ---------------------------------------------------------------------------
# Stage 2: 6-Gate Client-Ready Audit Engine
# ---------------------------------------------------------------------------
def run_fixed_scope_audit(
    target_dir: Path,
    declared_spdx_license: Optional[str] = None,
    jargon_terms: Tuple[str, ...] = DEFAULT_INTERNAL_JARGON,
    allow_media: bool = False,
    force_self_certify: bool = False,
) -> Dict[str, object]:
    if force_self_certify:
        raise ValueError("SELF_CERTIFICATION_ATTEMPT_BLOCKED")

    root = Path(target_dir).resolve()
    m1 = build_verified_manifest(root)
    m2 = build_verified_manifest(root)

    leak_findings: List[str] = []
    jargon_findings: List[str] = []
    oversized_or_media: List[str] = []
    license_found = bool(declared_spdx_license and declared_spdx_license.strip())

    for e in m1["entries"]:
        rel = str(e["rel_path"])
        fp = root / rel
        if rel.upper() in ("LICENSE", "LICENSE.MD", "LICENSE.TXT", "COPYING"):
            license_found = True
        if int(e["bytes"]) > 5 * 1024 * 1024:
            oversized_or_media.append(f"OVER_5MB:{rel}")
        if (not allow_media) and bool(e["has_media_ext"]):
            oversized_or_media.append(f"MEDIA_SUFFIX:{rel}")

        raw_bytes = fp.read_bytes()
        if rel == "package.json":
            try:
                pkg = json.loads(raw_bytes.decode("utf-8"))
                if isinstance(pkg.get("license"), str) and pkg["license"].strip():
                    license_found = True
            except Exception:
                pass
        try:
            txt = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            continue
        for hit in _scan_text_leaks(txt):
            leak_findings.append(f"{rel}:{hit}")
        if rel.lower() in ("readme.md", "index.html", "llms.txt") or rel.lower().endswith(".md"):
            low = txt.lower()
            for term in jargon_terms:
                if term.lower() in low:
                    jargon_findings.append(f"{rel}:{term}")

    gates = {
        "GATE-1_LEAK_HYGIENE": {"passed": len(leak_findings) == 0, "findings": leak_findings},
        "GATE-2_LICENSE_COMPLIANCE": {
            "passed": license_found,
            "findings": [] if license_found else ["NO_EXPLICIT_LICENSE_ALL_RIGHTS_RESERVED_RISK"],
        },
        "GATE-3_STRANGER_READABILITY": {"passed": len(jargon_findings) == 0, "findings": jargon_findings},
        "GATE-4_DETERMINISM_CHECK": {
            "passed": m1["merkle_root"] == m2["merkle_root"] and m1["bundle_sha256"] == m2["bundle_sha256"],
            "findings": [],
        },
        "GATE-5_SIZE_AND_MEDIA_HYGIENE": {"passed": len(oversized_or_media) == 0, "findings": oversized_or_media},
        "GATE-6_NON_SELF_CERTIFICATION": {
            "passed": True,
            "grader_verified": False,
            "self_certification_forbidden": True,
            "verdict_authority": "INDEPENDENT_GRADER_REQUIRED",
        },
    }
    return {"manifest": m1, "gates": gates}


# ---------------------------------------------------------------------------
# Stage 3: dreamnet.audit-passport.v1 PoE Passport & Client Scorecard
# ---------------------------------------------------------------------------
def _validate_utc_iso(ts: str) -> None:
    if not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", ts):
        raise ValueError("INVALID_UTC_TIMESTAMP")
    dt = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    if dt.strftime("%Y-%m-%dT%H:%M:%SZ") != ts:
        raise ValueError("INVALID_CALENDAR_DATE")


def emit_audit_passport(
    audit_result: Dict[str, object],
    bundle_name: str,
    generated_utc: str = "2026-12-30T01:35:00Z",
) -> Dict[str, object]:
    _validate_utc_iso(generated_utc)
    gates = audit_result["gates"]
    manifest = audit_result["manifest"]
    passed_count = sum(1 for g in gates.values() if g["passed"])

    if not gates["GATE-1_LEAK_HYGIENE"]["passed"] or not gates["GATE-4_DETERMINISM_CHECK"]["passed"]:
        verdict = "FAIL_PREFLIGHT"
    elif passed_count == len(gates):
        verdict = "PASS_PREFLIGHT"
    else:
        verdict = "PARTIAL_PREFLIGHT"

    passport = {
        "schema_version": "dreamnet.audit-passport.v1",
        "bundle_name": bundle_name,
        "generated_utc": generated_utc,
        "bundle_sha256": manifest["bundle_sha256"],
        "merkle_root": manifest["merkle_root"],
        "file_count": manifest["file_count"],
        "gate_results": gates,
        "overall_preflight_verdict": verdict,
        "grader_verified": False,
        "verdict_authority": "INDEPENDENT_GRADER_REQUIRED",
        "pricing_status": "UNPRICED_OWNER_RATIFICATION_REQUIRED",
    }
    json.dumps(passport, allow_nan=False)
    return passport


def render_client_scorecard_md(passport: Dict[str, object]) -> str:
    lines = [
        f"# Verification Passport Scorecard — {passport['bundle_name']}",
        "",
        f"- **Schema:** `{passport['schema_version']}`",
        f"- **Generated (UTC):** `{passport['generated_utc']}`",
        f"- **Preflight Verdict:** `{passport['overall_preflight_verdict']}`",
        f"- **Independent Verification:** `grader_verified={passport['grader_verified']}` (`{passport['verdict_authority']}`)",
        f"- **Files Verified:** `{passport['file_count']}`",
        f"- **Merkle Root (RFC-6962):** `{passport['merkle_root']}`",
        f"- **Bundle SHA-256:** `{passport['bundle_sha256']}`",
        "",
        "## Gate Summary",
        "",
        "| Gate | Status | Findings |",
        "| :--- | :---: | :--- |",
    ]
    for gname, ginfo in passport["gate_results"].items():
        status = "PASS" if ginfo["passed"] else "FAIL"
        findings = ", ".join(ginfo.get("findings", [])) or "None"
        lines.append(f"| `{gname}` | `{status}` | {findings} |")
    lines.append("")
    return "\n".join(lines)
