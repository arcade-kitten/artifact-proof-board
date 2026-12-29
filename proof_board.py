"""Offline artifact proof board. Verifies file identity, never quality."""
from __future__ import annotations
import argparse
import datetime as dt
import hashlib
import html
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import sys

UTC = dt.timezone.utc
HASH = re.compile(r"[0-9a-fA-F]{64}", re.ASCII)
ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}", re.ASCII)
KINDS = {"file", "test-log", "screenshot", "render", "review"}
CLAIMS = {"pending", "running", "complete", "failed"}
MAX_MANIFEST = 2_000_000
MAX_JOBS = 1000
MAX_ARTIFACTS = 1000

class ManifestError(ValueError):
    pass

def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ManifestError("duplicate object key: " + key)
        result[key] = value
    return result

def timestamp(value):
    if not isinstance(value, str):
        raise ManifestError("timestamp must be an ISO-8601 string with timezone")
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as e:
        raise ManifestError("invalid timestamp") from e
    if parsed.tzinfo is None:
        raise ManifestError("timestamp must include timezone")
    try:
        return parsed.astimezone(UTC)
    except (OverflowError, ValueError) as e:
        raise ManifestError("timestamp out of range") from e

def fields(obj, required, optional=()):
    if not isinstance(obj, dict) or not set(required) <= obj.keys() or obj.keys() - set(required) - set(optional):
        raise ManifestError("unexpected fields or missing required fields")

def safe_parts(path):
    if not isinstance(path, str) or not path or len(path) > 1024:
        raise ManifestError("artifact path must be nonempty and <=1024 characters")
    # Deliberately portable: forward-slash relative paths only; reject NT device
    # names, ADS, trailing dots/spaces, hidden traversal, absolute and UNC paths.
    parts = path.split("/")
    if "\\" in path or any(not p or p in (".", "..") or p.endswith((" ", ".")) or
         any(ord(c) < 32 or c in '<>:"|?*' for c in p) or
         PureWindowsPath(p).is_reserved() for p in parts):
        raise ManifestError("unsafe artifact path")
    return parts

def load_manifest(path):
    with Path(path).open("rb") as f:
        raw = f.read(MAX_MANIFEST + 1)
    if len(raw) > MAX_MANIFEST:
        raise ManifestError("manifest too large")
    try:
        manifest = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=strict_object,
                              parse_constant=lambda _: (_ for _ in ()).throw(ManifestError("non-finite number")))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as e:
        raise ManifestError("invalid JSON manifest") from e
    fields(manifest, ["version", "jobs"])
    if type(manifest["version"]) is not int or manifest["version"] != 1:
        raise ManifestError("version must be 1")
    if not isinstance(manifest["jobs"], list) or not 1 <= len(manifest["jobs"]) <= MAX_JOBS:
        raise ManifestError("jobs must be a nonempty bounded list")
    ids = set()
    for job in manifest["jobs"]:
        fields(job, ["id", "status", "started_at", "artifacts"], ["title"])
        ident = job["id"]
        if not isinstance(ident, str) or not ID.fullmatch(ident) or ident.casefold() in ids:
            raise ManifestError("invalid or duplicate job id")
        ids.add(ident.casefold())
        if not isinstance(job["status"], str) or job["status"] not in CLAIMS:
            raise ManifestError("invalid job status")
        timestamp(job["started_at"])
        if "title" in job and (not isinstance(job["title"], str) or len(job["title"]) > 200):
            raise ManifestError("invalid title")
        if not isinstance(job["artifacts"], list) or not 1 <= len(job["artifacts"]) <= MAX_ARTIFACTS:
            raise ManifestError("artifacts must be a nonempty bounded list")
        paths = set()
        for art in job["artifacts"]:
            fields(art, ["path", "sha256", "bytes", "evidence_type", "observed_at"])
            parts = safe_parts(art["path"])
            key = "/".join(parts).casefold()
            if key in paths:
                raise ManifestError("duplicate artifact path")
            paths.add(key)
            if not isinstance(art["sha256"], str) or not HASH.fullmatch(art["sha256"]):
                raise ManifestError("invalid SHA-256")
            if type(art["bytes"]) is not int or art["bytes"] < 0:
                raise ManifestError("invalid byte count")
            if not isinstance(art["evidence_type"], str) or art["evidence_type"] not in KINDS:
                raise ManifestError("invalid evidence type")
            timestamp(art["observed_at"])
    return manifest

def is_reparse(info):
    return bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 1024))

def confined(root, relative):
    target = root
    for part in safe_parts(relative):
        target = target / part
        info = target.lstat()
        if stat.S_ISLNK(info.st_mode) or is_reparse(info):
            raise ManifestError("links/reparse points forbidden")
    if not target.resolve(strict=True).is_relative_to(root):
        raise ManifestError("path escapes artifact root")
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ManifestError("artifact is not an ordinary single-link file")
    return target, info

def file_signature(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

def verify_artifact(root, artifact, started, as_of, max_age_hours):
    result = dict(artifact, verified=False, reason="")
    observed = timestamp(artifact["observed_at"])
    if started > as_of or observed < started or observed > as_of:
        result["reason"] = "invalid evidence chronology"
        return result
    if as_of - observed > dt.timedelta(hours=max_age_hours):
        result["reason"] = "stale evidence"
        return result
    try:
        path, before = confined(root, artifact["path"])
        mtime = dt.datetime.fromtimestamp(before.st_mtime, UTC)
        if mtime < started or mtime > observed:
            result["reason"] = "file timestamp outside job/evidence window"
            return result
        result["actual_bytes"] = before.st_size
        if before.st_size != artifact["bytes"]:
            result["reason"] = "byte count mismatch"
            return result
        sha = hashlib.sha256()
        with path.open("rb") as f:
            if file_signature(os.fstat(f.fileno())) != file_signature(before):
                raise ManifestError("artifact changed before reading")
            for block in iter(lambda: f.read(1024 * 1024), b""):
                sha.update(block)
            if file_signature(os.fstat(f.fileno())) != file_signature(before):
                raise ManifestError("artifact changed during reading")
        _, after = confined(root, artifact["path"])
        if file_signature(after) != file_signature(before):
            raise ManifestError("artifact changed after reading")
        result["actual_sha256"] = sha.hexdigest()
        if result["actual_sha256"] != artifact["sha256"].lower():
            result["reason"] = "SHA-256 mismatch"
            return result
        result.update(verified=True, reason="identity and evidence window match")
    except FileNotFoundError:
        result["reason"] = "artifact missing"
    except (OSError, ManifestError, OverflowError, ValueError):
        result["reason"] = "unsafe, unreadable or changed artifact"
    return result

def verify(manifest, root, as_of, max_age_hours=168):
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ManifestError("artifact root must be a directory")
    if type(max_age_hours) is not int or not 1 <= max_age_hours <= 87600:
        raise ManifestError("max age must be between 1 and 87600 hours")
    jobs = []
    totals = dict(verified=0, partial=0, unverified=0)
    for job in manifest["jobs"]:
        artifacts = [verify_artifact(root, a, timestamp(job["started_at"]), as_of, max_age_hours)
                     for a in job["artifacts"]]
        count = sum(a["verified"] for a in artifacts)
        state = ("verified" if count == len(artifacts) and job["status"] == "complete" else
                 "partial" if count else "unverified")
        totals[state] += 1
        jobs.append(dict(id=job["id"], title=job.get("title", job["id"]), claim=job["status"],
                         started_at=job["started_at"], state=state, verified_artifacts=count,
                         total_artifacts=len(artifacts), artifacts=artifacts))
    return dict(version=1, checked_at=as_of.isoformat(), max_age_hours=max_age_hours,
                scope="File identity and declared evidence freshness only; not semantic quality.",
                totals=totals, jobs=jobs)

def render_html(report):
    e = lambda s: html.escape(str(s), quote=True)
    cards = []
    for job in report["jobs"]:
        rows = "".join(f'<tr><td><code>{e(a["path"])}</code></td><td>{e(a["evidence_type"])}</td>'
                       f'<td>{e(a["observed_at"])}</td><td>{e(a["bytes"])}</td>'
                       f'<td>{e(a["reason"])}</td></tr>' for a in job["artifacts"])
        cards.append(f'<section><h2>{e(job["title"])}</h2><p><code>{e(job["id"])}</code> · '
                     f'<strong class="{e(job["state"])}">{e(job["state"])}</strong> · '
                     f'Worker claim: {e(job["claim"])} · {job["verified_artifacts"]}/{job["total_artifacts"]} files</p>'
                     f'<div class="scroll"><table><thead><tr><th>Artifact</th><th>Evidence</th><th>Observed UTC/offset</th>'
                     f'<th>Bytes expected</th><th>Check</th></tr></thead><tbody>{rows}</tbody></table></div></section>')
    totals = " · ".join(f"{e(k)}: {v}" for k, v in report["totals"].items())
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
            'content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" '
            'content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
            '<title>Artifact proof board</title><style>body{font:16px/1.5 system-ui,sans-serif;background:#101825;color:#e7eef7;'
            'max-width:1000px;margin:2rem auto;padding:0 1rem}section{background:#1b2739;padding:1rem;border-radius:12px;'
            'margin:1rem 0}h1,h2{line-height:1.2}.scroll{overflow:auto}table{border-collapse:collapse;width:100%;'
            'font-size:.9rem}th,td{text-align:left;padding:.55rem;border-bottom:1px solid #43516a}code{overflow-wrap:anywhere}'
            '.verified{color:#7de8b0}.partial{color:#ffda88}.unverified{color:#ffa3ac}</style></head><body>'
            f'<header><h1>Artifact proof board</h1><p>{e(report["scope"])}</p><p>Checked {e(report["checked_at"])} · '
            f'max age {report["max_age_hours"]}h</p><p>{totals}</p></header>{"".join(cards)}</body></html>\n')

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new output directory (must not exist)")
    parser.add_argument("--as-of", help="ISO-8601 timestamp, for reproducible historical checks")
    parser.add_argument("--max-age-hours", type=int, default=168)
    parser.add_argument("--require-verified", action="store_true")
    args = parser.parse_args(argv)
    try:
        manifest = load_manifest(args.manifest)
        report = verify(manifest, args.root, timestamp(args.as_of) if args.as_of else dt.datetime.now(UTC),
                        args.max_age_hours)
        # Must write a new directory, never override an artifact or existing report.
        args.out.mkdir(parents=False, exist_ok=False)
        (args.out / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=True)+"\n", encoding="utf-8")
        (args.out / "index.html").write_text(render_html(report), encoding="utf-8")
    except (ManifestError, OSError, ValueError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    print(" ".join(f"{k}={v}" for k, v in report["totals"].items()))
    return 2 if args.require_verified and (report["totals"]["partial"] or report["totals"]["unverified"]) else 0

if __name__ == "__main__":
    raise SystemExit(main())
