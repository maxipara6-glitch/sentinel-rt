"""Evidence storage, SHA-256 manifest generation and verification."""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Dict, List, Optional

from .util import sha256_file, utc_now, write_json

MANIFEST_NAME = "manifest.json"
MANIFEST_SCHEMA = "sentinel-rt/manifest/v1"


def _unsafe_artifact_path(relative: str) -> bool:
    """True when a manifest path could point outside the run directory.

    Path() alone is not enough: on Windows a drive-letter path such as
    ``C:/Windows/win.ini`` or a UNC share is absolute even though it does not
    start with ``/`` and has no ``..`` part, so ``run_dir / relative`` would
    resolve to a file elsewhere on the machine and get hashed. Check both the
    POSIX and the Windows rules regardless of the host platform so a manifest
    written on one system is judged the same way everywhere.
    """

    if not relative or "\x00" in relative:
        return True
    if relative.startswith(("/", "\\")):
        return True
    posix = PurePosixPath(relative)
    windows = PureWindowsPath(relative)
    if posix.is_absolute() or windows.is_absolute() or windows.drive or windows.root:
        return True
    if ".." in posix.parts or ".." in windows.parts:
        return True
    return ".." in relative.replace("\\", "/").split("/")


def evidence_filename(finding_id: str) -> str:
    return f"{finding_id}.json"


def build_manifest(
    run_dir: Path,
    run_id: str,
    evidence_entries: Optional[List[Dict[str, Any]]] = None,
    findings_count: Optional[int] = None,
) -> Dict[str, Any]:
    """Hash every artifact in the run directory except manifest.json itself."""
    run_dir = Path(run_dir)
    artifacts: List[Dict[str, Any]] = []
    for path in sorted(run_dir.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(run_dir).as_posix()
        if relative == MANIFEST_NAME:
            continue
        artifacts.append(
            {
                "path": relative,
                "sha256": sha256_file(path),
                "bytes": path.stat().st_size,
            }
        )
    manifest: Dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "run_id": run_id,
        "generated_at": utc_now(),
        "algorithm": "sha256",
        "hash_scope": "all files in the run directory except manifest.json",
        "findings_count": findings_count,
        "evidence": evidence_entries or [],
        "artifacts": artifacts,
    }
    write_json(run_dir / MANIFEST_NAME, manifest)
    return manifest


def verify_run(run_dir: Path) -> Dict[str, Any]:
    """Re-hash the manifest and every artifact; report missing, changed or extra files."""
    run_dir = Path(run_dir)
    manifest_path = run_dir / MANIFEST_NAME
    issues: List[str] = []
    result: Dict[str, Any] = {
        "ok": False,
        "run_dir": str(run_dir),
        "manifest": str(manifest_path),
        "checked": 0,
        "issues": issues,
    }
    if not manifest_path.exists():
        issues.append(f"manifest not found: {manifest_path}")
        return result
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        issues.append(f"manifest is unreadable: {exc}")
        return result
    if not isinstance(manifest, dict) or not isinstance(manifest.get("artifacts"), list):
        issues.append("manifest is malformed: missing artifacts list")
        return result
    if manifest.get("algorithm") != "sha256":
        issues.append(f"unsupported manifest algorithm: {manifest.get('algorithm')!r}")
    result["run_id"] = manifest.get("run_id")

    listed: Dict[str, Dict[str, Any]] = {}
    for artifact in manifest["artifacts"]:
        if not isinstance(artifact, dict) or "path" not in artifact:
            issues.append(f"malformed artifact entry: {artifact!r}")
            continue
        relative = str(artifact["path"])
        if _unsafe_artifact_path(relative):
            issues.append(f"unsafe artifact path in manifest: {relative!r}")
            continue
        if relative == MANIFEST_NAME:
            issues.append("manifest must not list itself")
            continue
        if relative in listed:
            # A second entry for the same path could carry a different digest
            # or silently inflate the checked-artifact count.
            issues.append(f"duplicate artifact entry in manifest: {relative}")
            continue
        listed[relative] = artifact
        path = run_dir / relative
        if not path.is_file():
            issues.append(f"missing artifact: {relative}")
            continue
        actual_sha = sha256_file(path)
        actual_size = path.stat().st_size
        if actual_sha != artifact.get("sha256"):
            issues.append(f"hash mismatch: {relative}")
        if actual_size != artifact.get("bytes"):
            issues.append(f"size mismatch: {relative} (manifest {artifact.get('bytes')}, actual {actual_size})")

    # Evidence section must point at hashed files and agree with them.
    for entry in manifest.get("evidence") or []:
        if not isinstance(entry, dict):
            issues.append(f"malformed evidence entry: {entry!r}")
            continue
        path = str(entry.get("path", ""))
        if path not in listed:
            issues.append(f"evidence file not covered by artifacts: {path!r}")
            continue
        if entry.get("sha256") != listed[path].get("sha256"):
            issues.append(f"evidence digest disagrees with artifact digest: {path}")

    # Any unlisted file under the run directory is treated as unexpected.
    try:
        for path in sorted(run_dir.rglob("*")):
            if not path.is_file():
                continue
            relative = path.relative_to(run_dir).as_posix()
            if relative == MANIFEST_NAME:
                continue
            if relative not in listed:
                issues.append(f"unexpected file not covered by manifest: {relative}")
    except OSError as exc:
        issues.append(f"cannot walk run directory: {exc}")

    result["checked"] = len(listed)
    result["ok"] = not issues
    result["artifacts"] = len(listed)
    return result
