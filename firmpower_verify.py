#!/usr/bin/env python3
"""
firmpower_verify.py — Zero-dependency offline cryptographic verifier for
Firm Power Suite (firmpower.org · aipowerindex.energy · bess.report)
JSON Evidence Packs, RFC 3161 timestamps, and daily RFC 6962 Merkle roots.

License: MIT (Python 3.8+ stdlib only; optional OpenSSL CLI for RFC 3161 .der verification).
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
GENESIS_HASH = "0" * 64


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.match(value.strip()))


def normalize_utc_microseconds(iso_ts: str) -> str:
    """Format ISO-8601 UTC timestamp to Postgres to_char 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'."""
    s = iso_ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(s)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    utc = parsed.astimezone(dt.timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def compute_row_hash(obs: Dict[str, Any]) -> str:
    """
    Recompute the exact append-only fp_ledger.asset_attestations row_hash:
      SHA256(UTF8(concat_ws('|',
        prev_hash, site_code, asset_key, snapshot_ref, observed_utc_us_z,
        source_type, norm_sha256, coalesce(raw_sha256, ''),
        coalesce(cod_slippage_flag, ''), coalesce(contract_reality, '')
      )))
    """
    parts = [
        str(obs.get("prev_hash") or "").strip(),
        str(obs.get("site_code") or "").strip(),
        str(obs.get("asset_key") or "").strip(),
        str(obs.get("snapshot_ref") or "").strip(),
        normalize_utc_microseconds(str(obs.get("observed_utc") or "")),
        str(obs.get("source_type") or "").strip(),
        str(obs.get("norm_sha256") or "").strip().lower(),
        str(obs.get("raw_sha256") or "").strip().lower(),
        str(obs.get("cod_slippage_flag") or ""),
        str(obs.get("contract_reality") or ""),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def merkle_leaf_hash(row_hash_hex: str) -> bytes:
    """RFC 6962 domain-separated leaf hash: SHA256(0x00 || ASCII(lowercase_row_hash))."""
    return hashlib.sha256(b"\x00" + row_hash_hex.strip().lower().encode("ascii")).digest()


def merkle_node_hash(left: bytes, right: bytes) -> bytes:
    """RFC 6962 domain-separated interior node hash: SHA256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def compute_merkle_root(row_hashes: List[str]) -> str:
    cleaned = sorted({h.strip().lower() for h in row_hashes if is_hex64(h)})
    if not cleaned:
        return hashlib.sha256(b"").hexdigest()
    level = [merkle_leaf_hash(h) for h in cleaned]
    while len(level) > 1:
        nxt: List[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if (i + 1) < len(level) else left
            nxt.append(merkle_node_hash(left, right))
        level = nxt
    return level[0].hex()


def verify_rfc3161_b64(
    token_b64: str,
    expected_digest_hex: str,
    ca_file: Optional[Path] = None,
    untrusted_certs: Optional[Path] = None,
) -> Dict[str, Any]:
    """Decode base64 DER RFC 3161 TimeStampResp and verify digest match via OpenSSL CLI."""
    result: Dict[str, Any] = {
        "der_bytes": 0,
        "openssl_available": False,
        "digest_matched_in_token": False,
        "openssl_verified": False,
        "details": "",
    }
    try:
        der = base64.b64decode(token_b64)
        result["der_bytes"] = len(der)
    except Exception as exc:
        result["details"] = f"Invalid base64 DER token: {exc}"
        return result

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        # Fallback: verify raw 32-byte digest presence inside DER structure
        digest_bytes = bytes.fromhex(expected_digest_hex.strip().lower())
        result["digest_matched_in_token"] = digest_bytes in der
        result["details"] = "OpenSSL CLI not on PATH; confirmed raw 32-byte SHA-256 digest inside DER."
        return result

    result["openssl_available"] = True
    with tempfile.NamedTemporaryFile(suffix=".tsr", delete=False) as tmp:
        tmp.write(der)
        tsr_path = Path(tmp.name)

    try:
        # Always inspect token text to confirm embedded digest
        info = subprocess.run(
            [openssl_bin, "ts", "-reply", "-in", str(tsr_path), "-text"],
            capture_output=True,
            text=True,
            check=False,
        )
        hex_pairs = ":".join(
            expected_digest_hex.lower()[i : i + 2] for i in range(0, 64, 2)
        )
        compact_out = re.sub(r"\s+", "", info.stdout.lower())
        result["digest_matched_in_token"] = (
            expected_digest_hex.lower() in compact_out
            or hex_pairs.replace(":", "") in compact_out.replace(":", "")
            or bytes.fromhex(expected_digest_hex.lower()) in der
        )

        if ca_file:
            cmd = [
                openssl_bin,
                "ts",
                "-verify",
                "-digest",
                expected_digest_hex.lower(),
                "-in",
                str(tsr_path),
                "-CAfile",
                str(ca_file),
            ]
            if untrusted_certs:
                cmd.extend(["-untrusted", str(untrusted_certs)])
            v = subprocess.run(cmd, capture_output=True, text=True, check=False)
            combined = (v.stdout + "\n" + v.stderr).strip()
            result["openssl_verified"] = (v.returncode == 0) and ("Verification: OK" in combined)
            result["details"] = combined
        else:
            result["details"] = "Parsed DER reply via OpenSSL; pass --ca-file (e.g. FreeTSA cacert.pem) for full chain signature verification."
    finally:
        tsr_path.unlink(missing_ok=True)
    return result


def verify_evidence_pack(
    pack: Dict[str, Any],
    ca_file: Optional[Path] = None,
    untrusted_certs: Optional[Path] = None,
) -> Dict[str, Any]:
    obs_list = pack.get("observations") or []
    errors: List[str] = []
    tsa_checks: List[Dict[str, Any]] = []
    is_latest_only = (
        str(pack.get("public_scope") or "") == "latest_attestation_only"
        and len(obs_list) == 1
    )
    prev_expected = GENESIS_HASH

    for idx, obs in enumerate(obs_list):
        stored_prev = str(obs.get("prev_hash") or "").strip().lower()
        stored_row = str(obs.get("row_hash") or "").strip().lower()
        recomputed = compute_row_hash(obs)

        if not is_latest_only and stored_prev != prev_expected:
            errors.append(
                f"obs[{idx}] broken prev_hash link: expected {prev_expected}, got {stored_prev}"
            )
        if stored_row != recomputed:
            errors.append(
                f"obs[{idx}] row_hash mismatch: stored {stored_row}, recomputed {recomputed}"
            )
        prev_expected = stored_row

        tok_b64 = obs.get("tsa_token_b64")
        if tok_b64:
            tsa_res = verify_rfc3161_b64(tok_b64, stored_row, ca_file, untrusted_certs)
            tsa_res["attestation_id"] = obs.get("attestation_id")
            tsa_res["tsa_provider"] = obs.get("tsa_provider")
            tsa_res["tsa_gen_time_utc"] = obs.get("tsa_gen_time_utc")
            tsa_checks.append(tsa_res)
            if not tsa_res["digest_matched_in_token"]:
                errors.append(f"obs[{idx}] RFC 3161 DER token does not match row_hash {stored_row}")
            if ca_file and not tsa_res["openssl_verified"]:
                errors.append(f"obs[{idx}] OpenSSL RFC 3161 chain verification failed")

    return {
        "asset_key": pack.get("asset_key"),
        "asset_name": pack.get("asset_name"),
        "market_iso": pack.get("market_iso"),
        "observation_count": len(obs_list),
        "chain_valid": len(errors) == 0 and len(obs_list) > 0,
        "tsa_checks": tsa_checks,
        "errors": errors,
    }


def load_json(target: str, is_url: bool) -> Dict[str, Any]:
    if is_url:
        req = urllib.request.Request(
            target,
            headers={"User-Agent": "firmpower-verify/1.0 (+https://firmpower.org)"},
        )
        with urllib.request.urlopen(req, timeout=25) as resp:
            return json.loads(resp.read().decode("utf-8"))
    return json.loads(Path(target).read_text(encoding="utf-8"))


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Offline cryptographic verifier for Firm Power Suite JSON Evidence Packs & Merkle roots."
    )
    grp = ap.add_mutually_exclusive_group(required=True)
    grp.add_argument("--file", help="Path to local Evidence Pack JSON file")
    grp.add_argument("--url", help="Public URL to Firm Power JSON Evidence Pack")
    grp.add_argument("--merkle-file", help="Path to daily merkle-roots/YYYY-MM-DD.json file to verify")
    ap.add_argument("--ca-file", type=Path, help="Optional TSA root CA PEM (e.g., FreeTSA cacert.pem)")
    ap.add_argument("--untrusted", type=Path, help="Optional TSA intermediate/signer cert PEM (e.g., tsa.crt)")
    args = ap.parse_args()

    if args.merkle_file:
        doc = load_json(args.merkle_file, is_url=False)
        leaves = doc.get("leaf_hashes") or []
        recomputed = compute_merkle_root(leaves)
        ok = recomputed == str(doc.get("merkle_root_sha256") or "").lower()
        print(json.dumps({
            "date_utc": doc.get("date_utc"),
            "leaf_count": len(leaves),
            "stored_merkle_root": doc.get("merkle_root_sha256"),
            "recomputed_merkle_root": recomputed,
            "merkle_valid": ok,
        }, indent=2))
        return 0 if ok else 1

    pack = load_json(args.url or args.file, is_url=bool(args.url))
    report = verify_evidence_pack(pack, ca_file=args.ca_file, untrusted_certs=args.untrusted)
    print(json.dumps(report, indent=2))
    return 0 if report["chain_valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
