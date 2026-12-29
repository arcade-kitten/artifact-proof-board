# Artifact Proof Board

A dependency-free, offline Python CLI for checking whether job results have the expected evidence. It reads a versioned JSON manifest, verifies file identity and freshness, and generates a static HTML board plus machine-readable JSON.

A worker can claim a task is complete; this tool does not treat the claim as proof. It does not assess artistic quality, run test logs, authorize a release, sign evidence, or certify the truth of a worker's claim.

## Quick start (Python 3.11+)

From this directory:

```sh
python -B examples/generate.py
python -B proof_board.py examples/generated/manifest.json --root examples/generated/artifacts --out examples/generated/board --as-of 2026-01-02T00:00:00Z
python -B -m unittest discover -s tests -v
```

Open `examples/generated/board/index.html` with your browser; it contains no scripts, network calls, external assets, or artifact hyperlinks. `report.json` contains per-file reasons and measured identity. The synthetic demo yields one verified, one partial, and one unverified job. The generator intentionally refuses to overwrite a previous fixture; use a different fresh checkout for another run.

## Your own data

```json
{
  "version": 1,
  "jobs": [{
    "id": "build-001",
    "title": "Example build",
    "status": "complete",
    "started_at": "2026-01-01T23:00:00Z",
    "artifacts": [{
      "path": "build.log",
      "sha256": "REPLACE_WITH_64_HEX_DIGITS",
      "bytes": 27,
      "evidence_type": "test-log",
      "observed_at": "2026-01-02T00:00:00Z"
    }]
  }]
}
```

Store the expected SHA-256 and byte count after the artifact is created and reviewed, in a trustworthy manifest separate from the artifacts. For example, calculate identity with `Get-FileHash -Algorithm SHA256` and `(Get-Item file).Length` in PowerShell, or `sha256sum` and `wc -c` on Linux. Use actual timezone-aware job and observation timestamps; don't invent them.

Run `python proof_board.py manifest.json --root artifact-directory --out new-report-directory --require-verified`. The output directory must not already exist. Evidence is checked at the current UTC time by default; `--as-of` is for explicitly historical/reproducible checks, not a way to make stale evidence current. `--max-age-hours` defaults to 168 (one week).

**Manifest:** versions other than 1, unknown fields, duplicate object keys, invalid IDs, duplicate job IDs or artifact paths (case-insensitive), missing hashes, invalid evidence types, and empty manifests are rejected. Portable relative paths use forward slashes only. Allowed worker status: pending, running, complete, failed. Evidence types: file, test-log, screenshot, render, review. Titles are optional.

**Status:** verified = worker claims complete and all artifacts pass; partial = at least one artifact passes, but some fail or the worker hasn't claimed complete; unverified = none pass. Evidence checks require file timestamp between job start and evidence observation, observation no later than check time and no older than the allowed age, exact byte count, matching SHA-256, and an ordinary single-link file. A copied or checked-out file whose timestamp has changed may fail freshness; this is deliberate. File times can be manipulated; use a trusted manifest and stable staging folder, not an adversarial multi-writer filesystem.

**Exit codes:** 0 report generated, 1 invalid input or I/O error, 2 report generated but `--require-verified` gate fails. A report is a snapshot. It is not a durable attestation or continuously monitored dashboard.

## Security and limits

- Artifact paths must stay inside the explicit root. Reject path traversal, drive/device names, UNC, ADS, symlinks, hardlinks and Windows reparse points encountered in the relative path. Root is explicitly chosen/trusted. Checks before and after reading detect ordinary concurrent changes, but this is not a hardened TOCTOU sandbox for a malicious writer able to swap directories simultaneously. Use a read-only or quiescent private artifact staging area.
- Manifest is limited to 2 MB, 1,000 jobs, and 1,000 artifacts per job; files hash in 1 MB chunks. Large artifacts may take time. No recursive filesystem traversal or live process inspection.
- Untrusted captions and paths are escaped, reports contain no scripts and a restrictive Content Security Policy. JSON is data; do not embed it directly in an HTML script. A report reveals relative artifact names, hashes, times and sizes. Review before sharing; keep private evidence private.
- This does not validate the contents or provenance of evidence, scores, payload semantics, runtime behavior, authenticity of its timestamp, or actual listening/viewing. The manifest author and artifact root must be trusted. No automated publication or uploads.

## Project status

Local prototype. No external runtime dependencies. MIT licensed.
