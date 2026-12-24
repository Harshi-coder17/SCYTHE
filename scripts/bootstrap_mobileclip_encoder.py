"""Restore and SHA-256-verify the pinned MobileCLIP-S0 encoder outside SCYTHE.

Downloads only Apple's pinned ml-mobileclip source files and MobileCLIP-S0
checkpoint declared in visual_feature_contract.json, verifying every file
against its pinned SHA-256 checksum before placing it at the target path.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONTRACT = ROOT / "models" / "releases" / "candidate_fusion_v31" / "visual_feature_contract.json"
DEFAULT_TARGET = ROOT.parent / "mobileclip-dataset"


def sha256_file(path: Path) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1048576), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_encoder_dir(target: Path, contract: dict) -> dict:
    """Verify checkpoint and vendor source digests against the visual contract."""
    ref = contract.get("encoder_ref") or {}
    rel_ckpt = ref.get("checkpoint_relative_path")
    expected_ckpt_sha = ref.get("checkpoint_sha256")
    expected_vendor = contract.get("vendor_source_sha256") or {}
    if not isinstance(rel_ckpt, str) or not expected_ckpt_sha or not isinstance(expected_vendor, dict) or not expected_vendor:
        raise ValueError("Invalid visual feature contract metadata")

    ckpt_path = (target / rel_ckpt).resolve()
    if not ckpt_path.is_relative_to(target.resolve()) or not ckpt_path.is_file():
        raise FileNotFoundError(f"Missing encoder checkpoint: {ckpt_path}")
    actual_ckpt_sha = sha256_file(ckpt_path)
    if actual_ckpt_sha != expected_ckpt_sha:
        raise ValueError(f"Checkpoint SHA-256 mismatch: {actual_ckpt_sha} != {expected_ckpt_sha}")

    vendor = (target / "vendor" / "ml-mobileclip").resolve()
    pkg_dir = vendor / "mobileclip"
    if not pkg_dir.is_dir():
        raise FileNotFoundError(f"Missing MobileCLIP vendor directory: {pkg_dir}")

    actual_paths = {
        path.relative_to(vendor).as_posix()
        for path in pkg_dir.rglob("*")
        if path.is_file() and path.suffix in {".py", ".json"}
    }
    if actual_paths != set(expected_vendor):
        missing = sorted(set(expected_vendor) - actual_paths)
        extra = sorted(actual_paths - set(expected_vendor))
        raise ValueError(f"Vendor source file set mismatch (missing={missing}, extra={extra})")

    for rel_name, expected_sha in expected_vendor.items():
        fpath = (vendor / rel_name).resolve()
        if not fpath.is_relative_to(vendor) or not fpath.is_file():
            raise FileNotFoundError(f"Missing vendor file: {rel_name}")
        actual_sha = sha256_file(fpath)
        if actual_sha != expected_sha:
            raise ValueError(f"Vendor file SHA-256 mismatch for {rel_name}: {actual_sha} != {expected_sha}")

    return {
        "status": "verified",
        "target": str(target),
        "checkpoint": str(ckpt_path),
        "checkpoint_sha256": actual_ckpt_sha,
        "vendor_files": len(expected_vendor),
    }


def _download_verified(url: str, dest: Path, expected_sha256: str | None = None, timeout: int = 120) -> Path:
    """Download a file to a sibling temp path and verify its SHA-256 if pinned."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "scythe-encoder-bootstrap"})
    tmp_path = dest.with_name(f".{dest.name}.downloading")
    digest = hashlib.sha256()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp, tmp_path.open("wb") as out:
            if resp.status != 200:
                raise RuntimeError(f"Unexpected HTTP {resp.status} for {url}")
            while True:
                chunk = resp.read(1048576)
                if not chunk:
                    break
                digest.update(chunk)
                out.write(chunk)
        if expected_sha256 and digest.hexdigest() != expected_sha256:
            raise ValueError(f"Downloaded SHA-256 mismatch for {url}: {digest.hexdigest()} != {expected_sha256}")
        os.replace(tmp_path, dest)
        return dest
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _extract_pinned_vendor_tarball(tar_path: Path, vendor_root: Path, expected_vendor: dict[str, str], code_revision: str) -> None:
    """Extract only pinned mobileclip/ files safely and verify every SHA-256."""
    prefix = f"ml-mobileclip-{code_revision}/"
    staging = vendor_root.with_name(".ml-mobileclip.staging")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True, exist_ok=True)

    try:
        with tarfile.open(tar_path, "r:gz") as archive:
            for member in archive.getmembers():
                if not member.isfile() or member.issym() or member.islnk():
                    continue
                if not member.name.startswith(prefix):
                    continue
                rel_posix = member.name[len(prefix):]
                if rel_posix not in expected_vendor:
                    continue
                pure = PurePosixPath(rel_posix)
                if pure.is_absolute() or ".." in pure.parts:
                    raise ValueError(f"Unsafe tar member path: {member.name}")
                stream = archive.extractfile(member)
                if stream is None:
                    raise ValueError(f"Unreadable tar member: {member.name}")
                payload = stream.read()
                expected_sha = expected_vendor[rel_posix]
                if hashlib.sha256(payload).hexdigest() != expected_sha:
                    # Windows git checkouts with core.autocrlf=true normalize text line endings to CRLF.
                    crlf_payload = payload.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
                    if hashlib.sha256(crlf_payload).hexdigest() != expected_sha:
                        raise ValueError(f"Tar member SHA-256 mismatch for {rel_posix}")
                    payload = crlf_payload
                dest = (staging / rel_posix).resolve()
                if not dest.is_relative_to(staging.resolve()):
                    raise ValueError(f"Escaped extraction path: {rel_posix}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(payload)

        for rel_posix in expected_vendor:
            if not (staging / rel_posix).is_file():
                raise ValueError(f"Pinned source file missing from upstream tarball: {rel_posix}")

        vendor_root.parent.mkdir(parents=True, exist_ok=True)
        if vendor_root.exists():
            shutil.rmtree(vendor_root)
        os.replace(staging, vendor_root)
    except Exception:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        raise


def _resolve_urls(contract: dict) -> tuple[str, str, str, str]:
    ref = contract.get("encoder_ref") or {}
    source_repo = str(ref.get("source") or "").rstrip("/")
    source_rev = str(ref.get("source_revision") or "")
    code_repo = str(ref.get("code_repository") or "").rstrip("/")
    code_rev = str(ref.get("code_revision") or "")
    if not (source_repo.startswith("https://") and source_rev and code_repo.startswith("https://") and code_rev):
        raise ValueError("Missing pinned encoder repository or revision in visual contract")
    ckpt_name = Path(str(ref.get("checkpoint_relative_path") or "mobileclip_s0.pt")).name
    ckpt_url = f"{source_repo}/resolve/{source_rev}/{ckpt_name}"
    if "github.com/" in code_repo:
        slug = code_repo.split("github.com/", 1)[1].removesuffix(".git")
        tar_url = f"https://codeload.github.com/{slug}/tar.gz/{code_rev}"
    else:
        tar_url = f"{code_repo}/archive/{code_rev}.tar.gz"
    return ckpt_url, tar_url, code_rev, str(ref["checkpoint_sha256"])


def ensure_encoder(target: Path, contract_path: Path, verify_only: bool = False) -> dict:
    """Ensure the MobileCLIP encoder directory exists and passes SHA-256 verification."""
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    try:
        return verify_encoder_dir(target, contract)
    except (FileNotFoundError, ValueError):
        if verify_only:
            raise

    ckpt_url, tar_url, code_rev, ckpt_sha = _resolve_urls(contract)
    ref = contract["encoder_ref"]
    ckpt_dest = target / ref["checkpoint_relative_path"]
    if not ckpt_dest.is_file() or sha256_file(ckpt_dest) != ckpt_sha:
        _download_verified(ckpt_url, ckpt_dest, expected_sha256=ckpt_sha, timeout=300)

    vendor_root = target / "vendor" / "ml-mobileclip"
    with tempfile.TemporaryDirectory(prefix="scythe-mclip-tar-") as tmpdir:
        tar_path = Path(tmpdir) / f"ml-mobileclip-{code_rev}.tar.gz"
        _download_verified(tar_url, tar_path, expected_sha256=None, timeout=180)
        _extract_pinned_vendor_tarball(tar_path, vendor_root, contract["vendor_source_sha256"], code_rev)

    return verify_encoder_dir(target, contract)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--contract", type=Path, default=DEFAULT_CONTRACT)
    parser.add_argument("--target", type=Path, default=DEFAULT_TARGET)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args(argv)
    result = ensure_encoder(args.target.resolve(), args.contract.resolve(), verify_only=args.verify_only)
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
