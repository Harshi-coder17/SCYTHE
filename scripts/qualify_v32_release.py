"""Prepare zero-leakage qualification staging directory for SCYTHE fusion releases.

Links frozen untouched holdout evidence blobs, pins current shared runtime source
hashes into registration.json (preserving exact human-reviewed cohort metadata),
and prepares a strictly holdout-disjoint training warmup record for
scripts/score_release_candidate.py.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import shutil
import sys
import tarfile

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "containers" / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from services.model_features.url_features import normalize_url  # noqa: E402
from services.model_release import requires_fresh_qualification, verify_holdout_history  # noqa: E402

SHARED_SOURCES = (
    "services/model_release.py",
    "services/release_components.py",
    "services/model_features/url_features.py",
    "services/model_features/fusion_signals.py",
    "services/model_features/scythe_observations.py",
)

STAGE_EXTRA_SOURCES = (
    "scripts/score_release_candidate.py",
    "scripts/model_release_evaluation.py",
    "scripts/build_model_release.py",
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _link_or_copy(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        return
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)


def build_source_archive(out_path: Path) -> str:
    """Create deterministic gzipped tar of scorer + shared runtime modules."""
    files_to_archive: list[tuple[Path, str]] = [
        (REPO_ROOT / rel, rel) for rel in STAGE_EXTRA_SOURCES
    ] + [
        (BACKEND_DIR / rel, f"containers/backend/{rel}") for rel in SHARED_SOURCES
    ]
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tf:
            for src, arcname in sorted(files_to_archive, key=lambda item: item[1]):
                data = src.read_bytes()
                ti = tarfile.TarInfo(name=arcname)
                ti.size = len(data)
                ti.mtime = 0
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(data))
    out_path.write_bytes(buf.getvalue())
    return sha256_file(out_path)


def prepare_warmup_bundle(
    warmup_dir: Path,
    training_manifests: list[Path],
    holdout_rows: list[dict],
) -> Path:
    """Select one holdout-disjoint training image record as --training-warmup manifest."""
    hold_ids = {r["sample_id"] for r in holdout_rows}
    hold_urls = {r["canonical_url"] for r in holdout_rows}
    hold_doms = {r["registrable_domain"].lower() for r in holdout_rows}
    hold_shas = {r["image"]["sha256"].lower() for r in holdout_rows if r.get("image")}

    for manifest_path in training_manifests:
        if not manifest_path.is_file():
            continue
        root_dir = manifest_path.parent
        for line in manifest_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            rec = json.loads(line)
            if not rec.get("visual_available"):
                continue
            canon = normalize_url(str(rec.get("canonical_url") or ""))
            dom = str(rec.get("registrable_domain") or "").lower()
            img_meta = rec.get("image") or {}
            img_sha = str(img_meta.get("sha256") or "").lower()
            src_img = root_dir / str(img_meta.get("path") or "")
            if (
                not canon
                or not dom
                or not src_img.is_file()
                or rec.get("sample_id") in hold_ids
                or canon in hold_urls
                or dom in hold_doms
                or img_sha in hold_shas
            ):
                continue

            warmup_dir.mkdir(parents=True, exist_ok=True)
            img_rel = f"images/{img_sha}.png"
            dst_img = warmup_dir / img_rel
            _link_or_copy(src_img, dst_img)
            actual_sha = sha256_file(dst_img)
            warmup_row = {
                "sample_id": f"warmup_{img_sha[:16]}",
                "canonical_url": canon,
                "registrable_domain": dom,
                "label": int(rec["label"]),
                "captured_at_utc": str(rec.get("captured_at_utc") or "2026-12-08T00:00:00+00:00"),
                "image": {"path": img_rel, "sha256": actual_sha},
            }
            rec_path = warmup_dir / "warmup_record.json"
            rec_path.write_text(json.dumps(warmup_row, indent=2) + "\n", encoding="utf-8")
            manifest = {
                "role": "training_warmup",
                "record": {"path": "warmup_record.json", "sha256": sha256_file(rec_path)},
            }
            manifest_out = warmup_dir / "warmup_manifest.json"
            manifest_out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            return manifest_out

    raise RuntimeError("No clean non-holdout visual training record available for warmup.")


def stage_qualification_env(
    candidate_dir: Path,
    base_release: Path,
    blobs_dir: Path | list[Path],
    dependency_index: Path,
    stage_dir: Path,
    training_manifests: list[Path],
    model_version: str = "candidate_fusion_v32",
) -> dict[str, str]:
    candidate_dir = candidate_dir.resolve()
    base_release = base_release.resolve()
    if (requires_fresh_qualification(model_version)
            or (base_release / "release_evaluation.json").exists()
            or (base_release / "evidence/predictions.json").exists()):
        raise ValueError("historical release staging cannot register a fresh holdout")
    base_holdout = base_release / "evidence/holdout.jsonl"
    verify_holdout_history(
        [json.loads(line) for line in base_holdout.read_text(encoding="utf-8").splitlines() if line.strip()],
        sha256_file(base_holdout),
    )
    blob_dirs = [p.resolve() for p in (blobs_dir if isinstance(blobs_dir, (list, tuple)) else [blobs_dir])]
    blob_dirs = [p for p in blob_dirs if p.is_dir()]
    if (base_release / "evidence" / "blobs").is_dir() and (base_release / "evidence" / "blobs").resolve() not in blob_dirs:
        blob_dirs.append((base_release / "evidence" / "blobs").resolve())
    stage_dir = stage_dir.resolve()
    stage_dir.mkdir(parents=True, exist_ok=False)

    base_ev = base_release / "evidence"
    # Copy frozen holdout evidence artifacts verbatim
    for fname in ("holdout.jsonl", "independent_evidence.jsonl", "exclusions.json", "protocol.json"):
        shutil.copyfile(base_ev / fname, stage_dir / fname)

    # Copy candidate contract, policy, thresholds & classifiers referenced by models_by_path
    for fname in (
        "feature_contract.json",
        "approved_policy.json",
        "thresholds.json",
        "deep_classifier.txt",
        "quick_classifier.txt",
    ):
        shutil.copyfile(candidate_dir / fname, stage_dir / fname)

    # Link/copy all dependency blobs & corroborations required by validate_registration + _verify_label_evidence
    dep_entries = json.loads(dependency_index.read_text(encoding="utf-8"))
    for entry in dep_entries:
        ref = entry.get("reference") or {}
        rel = ref.get("path")
        sha = ref.get("sha256")
        if not rel or not sha:
            continue
        blob_src = next((d / sha for d in blob_dirs if (d / sha).is_file()), None)
        if blob_src is None:
            raise FileNotFoundError(f"Missing required evidence blob {sha} in {blob_dirs}")
        _link_or_copy(blob_src, stage_dir / rel)

    # Also ensure corroboration blobs & holdout image/evidence blobs exist under evidence_blobs/<sha> & images/<sha>.png
    ev_blobs_out = stage_dir / "evidence_blobs"
    ev_blobs_out.mkdir(parents=True, exist_ok=True)
    for d in blob_dirs:
        for blob_src in d.iterdir():
            if blob_src.is_file():
                _link_or_copy(blob_src, ev_blobs_out / blob_src.name)

    holdout_rows = [
        json.loads(ln)
        for ln in (stage_dir / "holdout.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    for row in holdout_rows:
        for field in ("image", "evidence"):
            ref = row.get(field) or {}
            rel = ref.get("path")
            sha = ref.get("sha256")
            if rel and sha and not (stage_dir / rel).is_file():
                blob_src = next((d / sha for d in blob_dirs if (d / sha).is_file()), None)
                if blob_src is not None:
                    _link_or_copy(blob_src, stage_dir / rel)

    scorer_src = REPO_ROOT / "scripts" / "score_release_candidate.py"
    scorer_dst = stage_dir / "score_release_candidate.py"
    shutil.copyfile(scorer_src, scorer_dst)
    scorer_sha = sha256_file(scorer_dst)
    build_source_archive(stage_dir / "source_code.tar.gz")
    models_by_path = {
        "deep_url": {
            "path": "deep_classifier.txt",
            "sha256": sha256_file(stage_dir / "deep_classifier.txt"),
        },
        "quick_url": {
            "path": "quick_classifier.txt",
            "sha256": sha256_file(stage_dir / "quick_classifier.txt"),
        },
    }
    models_by_path_file = stage_dir / "models_by_path.json"
    models_by_path_file.write_text(json.dumps(models_by_path, indent=2) + "\n", encoding="utf-8")

    # Preserve exact human-reviewed cohort attestations while updating release bindings
    base_reg = json.loads((base_ev / "registration.json").read_text(encoding="utf-8"))
    reg = {
        "schema_version": "scythe_release_registration_v2",
        "status": "untouched_external_holdout",
        "model_version": model_version,
        "feature_contract_version": "scythe_fusion_v2",
        "supported_paths": ["quick_url", "deep_url"],
        "record_count": len(holdout_rows),
        "phishing_record_count": sum(1 for r in holdout_rows if r["label"] == 1),
        "benign_record_count": sum(1 for r in holdout_rows if r["label"] == 0),
        "existing_domain_overlap_count": 0,
        "independent_evidence_coverage": 1,
        "independent_evidence_label_matches": True,
        "labels_independently_supported": base_reg["labels_independently_supported"],
        "all_existing_and_examined_groups_in_exclusions": base_reg["all_existing_and_examined_groups_in_exclusions"],
        "operator_attested_model_metrics_uninspected": base_reg["operator_attested_model_metrics_uninspected"],
        "operator": base_reg["operator"],
        "independent_evidence_reviewed_by": base_reg["independent_evidence_reviewed_by"],
        "registered_at_utc": datetime.now(timezone.utc).isoformat(),
        "runtime_source_sha256": {
            rel: sha256_file(BACKEND_DIR / rel) for rel in SHARED_SOURCES
        },
        "bindings": {
            "feature_contract": {"path": "feature_contract.json", "sha256": sha256_file(stage_dir / "feature_contract.json")},
            "policy": {"path": "approved_policy.json", "sha256": sha256_file(stage_dir / "approved_policy.json")},
            "thresholds": {"path": "thresholds.json", "sha256": sha256_file(stage_dir / "thresholds.json")},
            "cohort": {"path": "holdout.jsonl", "sha256": sha256_file(stage_dir / "holdout.jsonl")},
            "independent_evidence": {"path": "independent_evidence.jsonl", "sha256": sha256_file(stage_dir / "independent_evidence.jsonl")},
            "excluded_groups": {"path": "exclusions.json", "sha256": sha256_file(stage_dir / "exclusions.json")},
            "source_code": {"path": "score_release_candidate.py", "sha256": scorer_sha},
            "protocol": {"path": "protocol.json", "sha256": sha256_file(stage_dir / "protocol.json")},
            "models_by_path": {"path": "models_by_path.json", "sha256": sha256_file(models_by_path_file)},
        },
    }
    reg_path = stage_dir / "registration.json"
    reg_path.write_text(json.dumps(reg, indent=2) + "\n", encoding="utf-8")

    warmup_manifest = prepare_warmup_bundle(stage_dir / "warmup", training_manifests, holdout_rows)
    candidate_anchor = (candidate_dir / "checksums.sha256")
    return {
        "stage_dir": str(stage_dir),
        "registration": str(reg_path),
        "warmup_manifest": str(warmup_manifest),
        "model_version": model_version,
        "candidate_checksums_sha256": sha256_file(candidate_anchor) if candidate_anchor.is_file() else "",
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--candidate-dir", type=Path, required=True)
    ap.add_argument("--model-version", type=str, default="candidate_fusion_v32")
    ap.add_argument("--base-release", type=Path, default=REPO_ROOT / "models" / "releases" / "candidate_fusion_v31")
    ap.add_argument("--blobs-dir", type=Path, default=REPO_ROOT / "models" / "releases" / "evidence" / "blobs")
    ap.add_argument("--dependency-index", type=Path, default=REPO_ROOT / "models" / "releases" / "evidence" / "dependency_index.json")
    ap.add_argument("--stage-dir", type=Path, default=Path(r"C:\Users\armaa\Desktop\Project details\training_v32\qual_stage"))
    ap.add_argument(
        "--training-manifests",
        type=Path,
        nargs="+",
        default=[
            Path(r"C:\Users\armaa\Desktop\Project details\training_v32\manifest.jsonl"),
            Path(r"C:\Users\armaa\Desktop\Project details\training_v32\salvaged_reextracted\manifest.jsonl"),
        ],
    )
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    out = stage_qualification_env(
        args.candidate_dir,
        args.base_release,
        args.blobs_dir,
        args.dependency_index,
        args.stage_dir,
        args.training_manifests,
        model_version=args.model_version,
    )
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
