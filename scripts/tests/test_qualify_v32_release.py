"""Unit tests for scripts/qualify_v32_release.py staging and warmup isolation."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "qualify_v32_release.py"
SPEC = importlib.util.spec_from_file_location("qualify_v32_release", SCRIPT_PATH)
qual = importlib.util.module_from_spec(SPEC)
assert SPEC is not None and SPEC.loader is not None
sys.modules["qualify_v32_release"] = qual
SPEC.loader.exec_module(qual)


def test_prepare_warmup_bundle_rejects_holdout_and_picks_disjoint_record(tmp_path):
    hold_sha = hashlib.sha256(b"hold").hexdigest()
    train_sha = hashlib.sha256(b"train").hexdigest()
    hold_rows = [
        {
            "sample_id": "h1",
            "canonical_url": "https://example.com/",
            "registrable_domain": "example.com",
            "label": 0,
            "image": {"path": f"images/{hold_sha}.png", "sha256": hold_sha},
        }
    ]

    train_dir = tmp_path / "train"
    (train_dir / "images").mkdir(parents=True)
    (train_dir / "images" / f"{hold_sha}.png").write_bytes(b"hold")
    (train_dir / "images" / f"{train_sha}.png").write_bytes(b"train")
    manifest = train_dir / "manifest.jsonl"
    manifest.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "sample_id": "bad_overlap",
                        "canonical_url": "https://example.com/sub",
                        "registrable_domain": "example.com",
                        "label": 0,
                        "visual_available": True,
                        "image": {"path": f"images/{hold_sha}.png", "sha256": hold_sha},
                    }
                ),
                json.dumps(
                    {
                        "sample_id": "good_train",
                        "canonical_url": "https://clean-warmup.org/home",
                        "registrable_domain": "clean-warmup.org",
                        "label": 0,
                        "visual_available": True,
                        "captured_at_utc": "2026-12-08T10:00:00+00:00",
                        "image": {"path": f"images/{train_sha}.png", "sha256": train_sha},
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    warmup_manifest = qual.prepare_warmup_bundle(tmp_path / "warmup", [manifest], hold_rows)
    assert warmup_manifest.is_file()
    m_doc = json.loads(warmup_manifest.read_text(encoding="utf-8"))
    assert m_doc["role"] == "training_warmup"
    rec = json.loads((tmp_path / "warmup" / m_doc["record"]["path"]).read_text(encoding="utf-8"))
    assert rec["canonical_url"] == "https://clean-warmup.org/home"
    assert rec["registrable_domain"] == "clean-warmup.org"
    assert rec["image"]["sha256"] == train_sha


def test_build_source_archive_is_reproducible(tmp_path):
    tar_a = tmp_path / "a.tar.gz"
    tar_b = tmp_path / "b.tar.gz"
    sha_a = qual.build_source_archive(tar_a)
    sha_b = qual.build_source_archive(tar_b)
    assert len(sha_a) == 64
    assert sha_a == sha_b



def test_parse_args_model_version_default_and_v33_override():
    default_args = qual.parse_args(["--candidate-dir", "cand"])
    assert default_args.model_version == "candidate_fusion_v32"

    v33_args = qual.parse_args(["--candidate-dir", "cand", "--model-version", "candidate_fusion_v33"])
    assert v33_args.model_version == "candidate_fusion_v33"


def test_stage_qualification_env_parameterizes_model_version_and_preserves_default(tmp_path):
    hold_sha = hashlib.sha256(b"holdout-img").hexdigest()
    ev_sha = hashlib.sha256(b"holdout-ev").hexdigest()
    dep_sha = hashlib.sha256(b"dep-blob").hexdigest()
    train_sha = hashlib.sha256(b"train-warmup-img").hexdigest()

    blobs_dir = tmp_path / "blobs"
    blobs_dir.mkdir()
    (blobs_dir / hold_sha).write_bytes(b"holdout-img")
    (blobs_dir / ev_sha).write_bytes(b"holdout-ev")
    (blobs_dir / dep_sha).write_bytes(b"dep-blob")

    dep_index = tmp_path / "dependency_index.json"
    dep_index.write_text(
        json.dumps([{"reference": {"path": f"deps/{dep_sha}.json", "sha256": dep_sha}}]),
        encoding="utf-8",
    )

    base_release = tmp_path / "base_release"
    base_ev = base_release / "evidence"
    base_ev.mkdir(parents=True)
    holdout_row = {
        "sample_id": "h1",
        "canonical_url": "https://fixture-only-qualifier.test/",
        "registrable_domain": "fixture-only-qualifier.test",
        "label": 0,
        "image": {"path": f"images/{hold_sha}.png", "sha256": hold_sha},
        "evidence": {"path": f"evidence/{ev_sha}.json", "sha256": ev_sha},
    }
    (base_ev / "holdout.jsonl").write_text(json.dumps(holdout_row) + "\n", encoding="utf-8")
    (base_ev / "independent_evidence.jsonl").write_text(json.dumps({"sample_id": "h1"}) + "\n", encoding="utf-8")
    (base_ev / "exclusions.json").write_text(json.dumps({"domains": []}), encoding="utf-8")
    (base_ev / "protocol.json").write_text(json.dumps({"protocol": "v1"}), encoding="utf-8")
    (base_ev / "registration.json").write_text(
        json.dumps(
            {
                "labels_independently_supported": True,
                "all_existing_and_examined_groups_in_exclusions": True,
                "operator_attested_model_metrics_uninspected": True,
                "operator": "tester",
                "independent_evidence_reviewed_by": "reviewer",
            }
        ),
        encoding="utf-8",
    )

    cand_dir = tmp_path / "candidate"
    cand_dir.mkdir()
    for fname in ("feature_contract.json", "approved_policy.json", "thresholds.json"):
        (cand_dir / fname).write_text(json.dumps({"stub": fname}), encoding="utf-8")
    (cand_dir / "deep_classifier.txt").write_text("deep-stub\n", encoding="utf-8")
    (cand_dir / "quick_classifier.txt").write_text("quick-stub\n", encoding="utf-8")
    (cand_dir / "checksums.sha256").write_text("deadbeef  deep_classifier.txt\n", encoding="utf-8")

    train_dir = tmp_path / "train"
    (train_dir / "images").mkdir(parents=True)
    (train_dir / "images" / f"{train_sha}.png").write_bytes(b"train-warmup-img")
    train_manifest = train_dir / "manifest.jsonl"
    train_manifest.write_text(
        json.dumps(
            {
                "sample_id": "t1",
                "canonical_url": "https://clean-warmup-v33.org/",
                "registrable_domain": "clean-warmup-v33.org",
                "label": 1,
                "visual_available": True,
                "image": {"path": f"images/{train_sha}.png", "sha256": train_sha},
            }
        )
        + "\n",
        encoding="utf-8",
    )

    # 1. Default preserves candidate_fusion_v32
    stage_default = tmp_path / "stage_default"
    out_default = qual.stage_qualification_env(
        cand_dir, base_release, blobs_dir, dep_index, stage_default, [train_manifest]
    )
    assert out_default["model_version"] == "candidate_fusion_v32"
    reg_default = json.loads((stage_default / "registration.json").read_text(encoding="utf-8"))
    assert reg_default["model_version"] == "candidate_fusion_v32"

    # A new model must use the fresh holdout registration before staging.
    stage_v33 = tmp_path / "stage_v33"
    with pytest.raises(ValueError, match="cannot register a fresh holdout"):
        qual.stage_qualification_env(
            cand_dir, base_release, blobs_dir, dep_index, stage_v33, [train_manifest],
            model_version="candidate_fusion_v33",
        )
    assert not stage_v33.exists()
    (base_release / "release_evaluation.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="cannot register a fresh holdout"):
        qual.stage_qualification_env(
            cand_dir, base_release, blobs_dir, dep_index, stage_v33, [train_manifest],
        )
    assert not stage_v33.exists()
