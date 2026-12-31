# firmpower-verify

Zero-dependency offline cryptographic verifier & daily RFC-6962 SHA-256 Merkle transparency log for the **Firm Power Suite**:

- **Hub:** `firmpower.org`
- **AI Data Center Firm Power Ledger:** `aipowerindex.energy`
- **Utility-Scale BESS Attrition & Grid Interconnection Ledger:** `bess.report`

## What This Verifies

1. **Append-only hash chain (`prev_hash → row_hash`)** per utility-scale asset (`>= 100 MW` verified grid queues & institutional power ledgers including UK NESO TEC, US EIA-860M, ERCOT, CAISO, MISO, SPP, PJM).
2. **RFC 3161 Trusted Timestamping (FreeTSA / DigiCert)** embedded as base64 DER tokens inside every public JSON Evidence Pack.
3. **Daily RFC-6962 SHA-256 Merkle Roots** published automatically every morning at `07:15 UTC` in [`merkle-roots/`](./merkle-roots/).

## Quick Start (Python 3.8+, Zero Dependencies)

Verify any live JSON Evidence Pack directly:

```bash
python3 firmpower_verify.py --url "https://fp-proxy.ops-64b.workers.dev/api/v1/evidence.json?key=aipi:418"
```

Verify the latest daily Merkle root offline:

```bash
python3 firmpower_verify.py --merkle-file merkle-roots/latest.json
```

Full OpenSSL RFC 3161 certificate chain verification (optional, using FreeTSA root & TSA cert):

```bash
python3 firmpower_verify.py \
  --url "https://fp-proxy.ops-64b.workers.dev/api/v1/evidence.json?key=aipi:418" \
  --ca-file cacert.pem \
  --untrusted tsa.crt
```

## Row Hash Formula

```text
SHA256(UTF8(concat_ws('|',
  prev_hash,
  site_code,
  asset_key,
  snapshot_ref,
  observed_utc_iso_us_z,
  source_type,
  norm_sha256,
  coalesce(raw_sha256, ''),
  coalesce(cod_slippage_flag, ''),
  coalesce(contract_reality, '')
)))
```

## License

MIT — independent public auditability for institutional due diligence, infrastructure funds, grid analysts, and buyers.
