"""Unit tests for scripts/azure_train_orchestrator.py."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import signal
import socket
import sys
import tarfile

import numpy as np
from PIL import Image, ImageDraw
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_CONTRACT_PATH = Path(__file__).parent / "fixtures" / "scythe_fusion_v2_feature_contract.json"
SCRIPT_PATH = REPO_ROOT / "scripts" / "azure_train_orchestrator.py"
SPEC = importlib.util.spec_from_file_location("azure_train_orchestrator", SCRIPT_PATH)
orch = importlib.util.module_from_spec(SPEC)
assert SPEC is not None and SPEC.loader is not None
sys.modules["azure_train_orchestrator"] = orch
SPEC.loader.exec_module(orch)


def _make_holdout_fixture(tmp_path: Path) -> tuple[Path, Path, str]:
    img_sha = hashlib.sha256(b"holdout-png-bytes").hexdigest()
    holdout_path = tmp_path / "holdout.jsonl"
    rows = [
        {
            "sample_id": "benign_azure_example_com",
            "canonical_url": "https://example.com/",
            "registrable_domain": "example.com",
            "label": 0,
            "image": {"path": f"images/{img_sha}.png", "sha256": img_sha},
        },
        {
            "sample_id": "phish_test",
            "canonical_url": "http://evil-login.test/verify",
            "registrable_domain": "evil-login.test",
            "label": 1,
            "image": {"path": "images/abc.png", "sha256": "a" * 64},
        },
    ]
    holdout_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    excl_path = tmp_path / "exclusions.json"
    excl_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "registrable_domains": ["prior-train.org"],
                "source_manifests": ["test_manifest.json"],
            }
        ),
        encoding="utf-8",
    )
    return holdout_path, excl_path, img_sha


def _make_textured_png(
    path: Path, size: tuple[int, int] = (1366, 768), fill: tuple[int, int, int] = (30, 80, 160)
) -> str:
    img = Image.new("RGB", size, (245, 245, 245))
    draw = ImageDraw.Draw(img)
    for x in range(0, size[0], 40):
        draw.rectangle([x, 0, x + 20, size[1]], fill=fill)
    path.parent.mkdir(parents=True, exist_ok=True)
    img.save(path, format="PNG")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_try_finally_cleanup_on_exception(tmp_path):
    calls: list[list[str]] = []

    def fake_az(cmd: list[str], timeout: int = 300):
        calls.append(cmd)
        if cmd[:2] == ["vm", "show"]:
            return {"ip": "20.219.130.18", "power": "VM running"}
        if cmd[:2] == ["vm", "create"]:
            return {"publicIpAddress": "52.1.2.3"}
        return {}

    pub_key = tmp_path / "id_rsa.pub"
    pub_key.write_text("ssh-rsa AAAA test", encoding="utf-8")

    with pytest.raises(RuntimeError, match="boom"):
        with orch.AzureResourceManager(az_runner=fake_az) as mgr:
            mgr.start_persistent_vm("scythe-harvester-vm-2")
            mgr.create_temp_worker("eastus", "run1", pub_key)
            raise RuntimeError("boom")

    assert ["vm", "deallocate", "-g", "scythe-harvester-rg", "-n", "scythe-harvester-vm-2", "--no-wait"] in calls
    assert ["group", "delete", "-n", "scythe-tmp-w-eastus-run1", "--yes", "--no-wait"] in calls


def test_sigint_handler_triggers_cleanup_and_protects_existing_rgs(tmp_path):
    calls: list[list[str]] = []

    def fake_az(cmd: list[str], timeout: int = 300):
        calls.append(cmd)
        if cmd[:2] == ["vm", "show"]:
            return {"ip": "20.219.131.69"}
        if cmd[:2] == ["vm", "create"]:
            return {"publicIpAddress": "52.1.2.4"}
        return {}

    pub_key = tmp_path / "id_rsa.pub"
    pub_key.write_text("ssh-rsa AAAA test", encoding="utf-8")

    mgr = orch.AzureResourceManager(az_runner=fake_az)
    with pytest.raises(KeyboardInterrupt):
        with mgr:
            mgr.start_persistent_vm("scythe-harvester-vm")
            mgr.create_temp_worker("southeastasia", "run2", pub_key)
            handler = signal.getsignal(signal.SIGINT)
            assert callable(handler)
            handler(signal.SIGINT, None)

    assert ["vm", "deallocate", "-g", "scythe-harvester-rg", "-n", "scythe-harvester-vm", "--no-wait"] in calls
    assert ["group", "delete", "-n", "scythe-tmp-w-southeastasia-run2", "--yes", "--no-wait"] in calls

    for protected in ("scythe-harvester-rg", "pratirodh-worker_group", "NetworkWatcherRG"):
        with pytest.raises(ValueError, match="Refusing to delete"):
            mgr.delete_temp_rg(protected)


def test_regional_quota_enforcement_and_sku_fallback(tmp_path):
    attempted_sizes: list[str] = []

    def fake_az(cmd: list[str], timeout: int = 300):
        if cmd[:2] == ["vm", "create"]:
            size = cmd[cmd.index("--size") + 1]
            attempted_sizes.append(size)
            if size == "Standard_D4s_v4":
                raise RuntimeError("SkuNotAvailable")
            return {"publicIpAddress": "52.9.9.9"}
        return {}

    pub_key = tmp_path / "id_rsa.pub"
    pub_key.write_text("ssh-rsa AAAA test", encoding="utf-8")

    with orch.AzureResourceManager(az_runner=fake_az) as mgr:
        # centralindia has 4/6 vCPUs occupied -> creating a 4-vCPU VM must fail
        with pytest.raises(orch.QuotaExceededError):
            mgr.create_temp_worker("centralindia", "run3", pub_key)

        # eastus allows 1x 4-vCPU worker and falls back from Standard_D4s_v4 -> Standard_F4s_v2
        worker = mgr.create_temp_worker("eastus", "run3", pub_key)
        assert worker is not None
        assert worker.size == "Standard_F4s_v2"
        assert attempted_sizes == ["Standard_D4s_v4", "Standard_F4s_v2"]

        # Second 4-vCPU worker in eastus would be 8/6 vCPUs -> must be rejected
        with pytest.raises(orch.QuotaExceededError):
            mgr.create_temp_worker("eastus", "run3b", pub_key)


def test_zero_leakage_holdout_exclusion_and_real_holdout_example_com(tmp_path):
    holdout_path, excl_path, img_sha = _make_holdout_fixture(tmp_path)
    flt = orch.HoldoutExclusionFilter.from_files(holdout_path, excl_path)

    # Exact canonical URL, www. variant, subdomain, and image SHA-256 all excluded
    assert flt.is_url_excluded("https://example.com/")[0] is True
    assert flt.is_url_excluded("https://www.example.com/login")[0] is True
    assert flt.is_url_excluded("http://sub.example.com/path")[0] is True
    assert flt.is_url_excluded("https://evil-login.test/other")[0] is True
    assert flt.is_image_excluded(img_sha) is True

    # Disjoint domain and prior-exclusion provenance tracked separately
    assert flt.is_url_excluded("https://prior-train.org/")[0] is False
    assert flt.is_prior_excluded("https://prior-train.org/") is True

    # Also verify real repository holdout.jsonl if present
    if orch.DEFAULT_HOLDOUT_PATH.is_file():
        real_flt = orch.HoldoutExclusionFilter.from_files(
            orch.DEFAULT_HOLDOUT_PATH, orch.DEFAULT_EXCLUSIONS_PATH
        )
        assert real_flt.holdout_row_count == 7082
        assert "example.com" in real_flt.holdout_domains
        assert real_flt.is_url_excluded("https://www.example.com/login")[0] is True


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/admin",
        "http://10.0.0.5/",
        "http://172.16.5.4/",
        "http://192.168.1.1/",
        "http://100.64.0.1/",
        "http://[::1]/",
        "http://[64:ff9b::1]/",
        "http://localhost/login",
        "ftp://example.org/file",
        "https://user:pass@example.org/",
    ],
)
def test_ssrf_rejection_blocks_private_and_non_http_targets(bad_url):
    ok, _reason = orch.check_ssrf_url(bad_url, resolve_dns=False)
    assert ok is False


def test_ssrf_dns_resolution_blocks_private_resolved_ip(monkeypatch):
    def fake_getaddrinfo(host, port, type=None):
        if host == "rebind.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    assert orch.check_ssrf_url("https://rebind.test/", resolve_dns=True)[0] is False
    assert orch.check_ssrf_url("https://public.test/", resolve_dns=True) == (True, "ok")


def test_standardize_image_geometry_and_near_uniform_detection():
    # Valid 1366x768 textured image -> 960x401
    img = Image.new("RGB", (1366, 768), (240, 240, 240))
    draw = ImageDraw.Draw(img)
    draw.rectangle([100, 50, 800, 400], fill=(20, 40, 120))
    std = orch.standardize_image(img)
    assert std.size == (960, 401)

    # Blank/solid image -> near_uniform_image
    blank = Image.new("RGB", (1366, 768), (255, 255, 255))
    with pytest.raises(ValueError, match="near_uniform_image"):
        orch.standardize_image(blank)

    # Tiny viewport -> incompatible_viewport
    tiny = Image.new("RGB", (320, 200), (10, 20, 30))
    with pytest.raises(ValueError, match="incompatible_viewport"):
        orch.standardize_image(tiny)

    worker_src = orch.build_worker_script()
    assert "--use-angle=swiftshader" in worker_src
    assert "--enable-unsafe-swiftshader" in worker_src
    assert "three_crop_mean" not in worker_src or "T.crop(resized" in worker_src
    assert "max_ms: int = 2500" in worker_src


def test_observations_and_consolidate_verify_contracts(tmp_path):
    holdout_path, excl_path, _ = _make_holdout_fixture(tmp_path)
    flt = orch.HoldoutExclusionFilter.from_files(holdout_path, excl_path)

    out_dir = tmp_path / "training_v32"
    shard_stage = tmp_path / "shard_src"
    img_path = shard_stage / "images" / "valid.png"
    img_sha = _make_textured_png(img_path)
    valid_png = shard_stage / "images" / f"{img_sha}.png"
    img_path.rename(valid_png)

    vec = np.ones((512,), dtype=np.float32)
    vec /= np.linalg.norm(vec)
    emb_path = shard_stage / "embeddings" / f"{img_sha}.npy"
    emb_path.parent.mkdir(parents=True, exist_ok=True)
    np.save(emb_path, vec)

    # Second image that redirects to holdout domain example.com -> must be purged
    leak_img = shard_stage / "images" / "leak.png"
    leak_sha = _make_textured_png(leak_img, fill=(180, 40, 40))
    leak_png = shard_stage / "images" / f"{leak_sha}.png"
    leak_img.rename(leak_png)

    browser_features = {
        "dom": {
            "title": "Test Portal",
            "forms": 1,
            "form_actions": ["https://clean-portal.org/submit"],
            "inputs": 2,
            "links": ["https://clean-portal.org/help"],
            "scripts": 3,
            "final_url": "https://clean-portal.org/",
        }
    }
    sandbox_features = {
        "sandbox_available": True,
        "form_metrics": {"password_field_count": 1, "cross_domain_form_count": 0},
    }
    consistency_report = {
        "consistency_score": 0.92,
        "cloaking_suspected": False,
        "reduced_confidence": False,
    }
    scan_signals = orch.extract_scan_signals(
        browser_features, sandbox_features, consistency_report
    )
    now_iso = "2026-12-08T11:30:00+00:00"
    obs = orch.build_scythe_observations(
        "https://paypa1-secure.org/login",
        capture_id="cap_001",
        observed_at=now_iso,
        rdap_days=120.5,
    )
    assert obs["brand_homoglyph_detected"]["value"] == 1.0
    assert obs["url_shortener_used"]["value"] == 0.0
    assert obs["domain_expiration_duration_days"]["status"] == "observed"

    valid_rec = {
        "sample_id": "cap_001",
        "capture_id": "cap_001",
        "seed_url": "https://clean-portal.org/",
        "canonical_url": "https://clean-portal.org/",
        "registrable_domain": "clean-portal.org",
        "label": 0,
        "captured_at_utc": now_iso,
        "visual_available": True,
        "near_uniform_image": False,
        "image": {"path": f"images/{img_sha}.png", "sha256": img_sha},
        "embedding": {"path": f"embeddings/{img_sha}.npy", "dim": 512, "dtype": "float32"},
        "browser_features": browser_features,
        "sandbox_features": sandbox_features,
        "consistency_report": consistency_report,
        "scan_signals": scan_signals,
        "scythe_observations": obs,
    }
    leaked_rec = {
        **valid_rec,
        "sample_id": "cap_leak",
        "capture_id": "cap_leak",
        "seed_url": "https://redirector.org/",
        "canonical_url": "https://www.example.com/",
        "registrable_domain": "example.com",
        "visual_available": False,
        "image": {"path": f"images/{leak_sha}.png", "sha256": leak_sha},
        "embedding": None,
    }

    telem_path = shard_stage / "telemetry.jsonl"
    telem_path.write_text(
        json.dumps(valid_rec) + "\n" + json.dumps(leaked_rec) + "\n",
        encoding="utf-8",
    )
    tar_path = tmp_path / "shard_test.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        tf.add(shard_stage / "images", arcname="images")
        tf.add(shard_stage / "embeddings", arcname="embeddings")
        tf.add(telem_path, arcname="telemetry.jsonl")

    summary = orch.consolidate_and_verify_shards([tar_path], out_dir, flt, contract_path=FIXTURE_CONTRACT_PATH)
    assert summary["total_records"] == 1
    assert summary["benign_records"] == 1
    assert summary["holdout_overlap_count"] == 0
    assert "canonical_url:holdout_www_stripped_host" in summary["rejected_counts"]
    assert not (out_dir / "images" / f"{leak_sha}.png").exists()

    empty_tar = tmp_path / "empty_shard.tar.gz"
    empty_tar.write_bytes(b"")
    summary2 = orch.consolidate_and_verify_shards([empty_tar, tar_path], out_dir, flt, contract_path=FIXTURE_CONTRACT_PATH)
    assert summary2["total_records"] == 1


def test_reextract_salvaged_records_filters_holdout_and_validates_embeddings(tmp_path):
    holdout_path, excl_path, holdout_sha = _make_holdout_fixture(tmp_path)
    flt = orch.HoldoutExclusionFilter.from_files(holdout_path, excl_path)

    salvage_dir = tmp_path / "salvaged"
    imgs_dir = salvage_dir / "files" / "images"
    imgs_dir.mkdir(parents=True, exist_ok=True)

    valid_sha = _make_textured_png(imgs_dir / "valid_tmp.png")
    (imgs_dir / f"{valid_sha}.png").write_bytes((imgs_dir / "valid_tmp.png").read_bytes())
    (imgs_dir / "valid_tmp.png").unlink()

    blank = Image.new("RGB", (1366, 768), (255, 255, 255))
    blank_path = imgs_dir / "blank.png"
    blank.save(blank_path, format="PNG")
    blank_sha = hashlib.sha256(blank_path.read_bytes()).hexdigest()
    blank_path.rename(imgs_dir / f"{blank_sha}.png")

    holdout_img = imgs_dir / f"{holdout_sha}.png"
    _make_textured_png(holdout_img, fill=(10, 10, 10))

    corrupt_bytes = b"not-a-valid-png"
    corrupt_sha = hashlib.sha256(corrupt_bytes).hexdigest()
    (imgs_dir / f"{corrupt_sha}.png").write_bytes(corrupt_bytes)

    records = [
        {
            "url": "https://clean-salvaged.org/home",
            "label": 0,
            "source": "tranco_stream",
            "captured_at": 1792707466.0,
            "http_status": 200,
            "screenshot_filename": f"images/{valid_sha}.png",
            "screenshot_sha256": valid_sha,
            "dom_features": {"title": "Clean", "form_count": 0, "script_count": 2, "password_count": 0},
        },
        {
            "url": "https://www.example.com/",
            "label": 0,
            "source": "tranco_stream",
            "http_status": 200,
            "screenshot_filename": f"images/{valid_sha}.png",
            "screenshot_sha256": valid_sha,
        },
        {
            "url": "https://dead-phish.org/404",
            "label": 1,
            "source": "live_feed",
            "http_status": 404,
            "screenshot_filename": f"images/{valid_sha}.png",
            "screenshot_sha256": valid_sha,
        },
        {
            "url": "https://blank-page.org/",
            "label": 0,
            "source": "tranco_stream",
            "http_status": 200,
            "screenshot_filename": f"images/{blank_sha}.png",
            "screenshot_sha256": blank_sha,
        },
        {
            "url": "https://corrupt-png.org/",
            "label": 0,
            "source": "tranco_stream",
            "http_status": 200,
            "screenshot_filename": f"images/{corrupt_sha}.png",
            "screenshot_sha256": corrupt_sha,
        },
    ]
    (salvage_dir / "files" / "records.jsonl").write_text(
        "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
    )

    def fake_encode(_img_path, _contract, _root):
        vec = np.arange(512, dtype=np.float32) + 1.0
        return (vec / np.linalg.norm(vec)).astype(np.float32)

    out_dir = tmp_path / "salvaged_reextracted"
    vis_contract_path = tmp_path / "visual_feature_contract.json"
    vis_contract_path.write_text(
        json.dumps({"version": "paired_visual_head_v3", "selected_representation": "three_crop_mean"}),
        encoding="utf-8",
    )
    summary = orch.reextract_salvaged_records(
        salvage_dir,
        out_dir,
        flt,
        contract_path=FIXTURE_CONTRACT_PATH,
        visual_contract_path=vis_contract_path,
        encode_fn=fake_encode,
    )
    assert summary["total_records"] == 1
    assert summary["benign_records"] == 1
    assert summary["holdout_overlap_count"] == 0
    assert summary["rejected_counts"]["url:holdout_www_stripped_host"] == 1
    assert summary["rejected_counts"]["http_status_ge_400"] == 1
    assert summary["rejected_counts"]["visual:near_uniform_image"] == 1
    assert any(k.startswith("visual:cannot identify image file") for k in summary["rejected_counts"])
    assert (out_dir / "embeddings" / f"{valid_sha}.npy").is_file()
    assert "DPkg::Lock::Timeout=120" in orch.build_worker_bootstrap_script()


def test_validate_training_record_rejects_domain_and_sha_mismatch(tmp_path):
    holdout_path, excl_path, _ = _make_holdout_fixture(tmp_path)
    flt = orch.HoldoutExclusionFilter.from_files(holdout_path, excl_path)
    contract = json.loads(FIXTURE_CONTRACT_PATH.read_text(encoding="utf-8"))

    img_path = tmp_path / "images" / "test.png"
    sha = _make_textured_png(img_path)
    final_img = tmp_path / "images" / f"{sha}.png"
    img_path.rename(final_img)

    rec = {
        "capture_id": "c1",
        "seed_url": "https://safe-site.org/",
        "canonical_url": "https://safe-site.org/",
        "registrable_domain": "example.com",
        "image": {"path": f"images/{sha}.png", "sha256": sha},
        "visual_available": False,
        "scan_signals": orch.extract_scan_signals(),
        "scythe_observations": orch.build_scythe_observations("https://safe-site.org/", "c1"),
    }
    ok, reason = orch.validate_training_record(rec, flt, tmp_path, contract)
    assert ok is False
    assert reason == "registrable_domain:holdout_registrable_domain"

    rec["registrable_domain"] = "safe-site.org"
    rec["image"]["sha256"] = "0" * 64
    ok2, reason2 = orch.validate_training_record(rec, flt, tmp_path, contract)
    assert ok2 is False
    assert reason2 == "holdout_or_mismatched_image_sha256"

    worker_src = orch.build_worker_script()
    assert "req_hop.redirected_from" in worker_src
    assert "--max-seconds" in worker_src
    assert "asyncio.wait_for(_inner_capture(), timeout=35.0)" in worker_src


def test_run_detached_remote_job_tolerates_transient_ssh_resets(tmp_path):
    from subprocess import CompletedProcess

    vm = orch.WorkerVM(
        name="w-test",
        rg="scythe-tmp-w-eastasia-1",
        region="eastasia",
        vcpus=4,
        size="Standard_D4s_v4",
        public_ip="40.1.2.3",
    )
    ssh_key = tmp_path / "id_rsa"
    ssh_key.write_text("dummy", encoding="utf-8")

    poll_state = {"calls": 0}

    def fake_ssh(_vm, _key, cmd, timeout=30, check=True):
        if "start_new_session=True" in cmd:
            return CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        if "echo DONE" in cmd:
            poll_state["calls"] += 1
            if poll_state["calls"] == 1:
                return CompletedProcess(args=[], returncode=255, stdout="", stderr="Connection reset")
            if poll_state["calls"] == 2:
                return CompletedProcess(args=[], returncode=0, stdout="RUNNING\n12\n", stderr="")
            return CompletedProcess(args=[], returncode=0, stdout="DONE:0\n", stderr="")
        if "tail -n 30" in cmd:
            return CompletedProcess(args=[], returncode=0, stdout='{"records": 12}\n', stderr="")
        return CompletedProcess(args=[], returncode=0, stdout="", stderr="")

    out = orch.run_detached_remote_job(
        vm,
        ssh_key,
        "python worker.py",
        log_path="/tmp/w.log",
        rc_path="/tmp/w.rc",
        max_wait_s=10,
        poll_interval_s=0,
        ssh_runner=fake_ssh,
    )
    assert '{"records": 12}' in out
    assert poll_state["calls"] == 3


def test_fetch_live_phishing_feeds_interleaves_fresh_sources(monkeypatch):
    pt_csv = "phish_id,url\n" + "\n".join(f"{i},http://pt-{i}.example.net/a" for i in range(100))
    ps_json = json.dumps([{"url": f"http://ps-{i}.example.net/b"} for i in range(10)])
    ph_txt = "\n".join(f"http://pu-{i}.example.net/c" for i in range(10))

    def fake_fetch(url: str, timeout: int = 30):
        if "phishtank" in url:
            return pt_csv
        if "phishstats" in url and "_p=1" in url:
            return ps_json
        if "phishunt" in url:
            return ph_txt
        return None

    monkeypatch.setattr(orch, "_fetch_text_url", fake_fetch)
    items = orch.fetch_live_phishing_feeds(max_candidates=50)
    first_nine_sources = {item["source"] for item in items[:9]}
    assert {"phishstats_v2", "phishunt", "phishtank"} <= first_nine_sources

    worker_src = orch.build_worker_script()
    assert "--skip-urls" in worker_src
    assert "--worker-index" in worker_src
    assert "--num-remote-workers" in worker_src


def test_scp_download_resumes_truncated_transfer_and_cleans_part(tmp_path, monkeypatch):
    from subprocess import CompletedProcess

    vm = orch.WorkerVM(
        name="w-dl",
        rg="scythe-tmp-w-eastus-1",
        region="eastus",
        vcpus=4,
        size="Standard_D4s_v4",
        public_ip="40.1.2.4",
    )
    ssh_key = tmp_path / "id_rsa"
    ssh_key.write_text("dummy", encoding="utf-8")
    dest = tmp_path / "shard_w.tar.gz"
    payload = b"0123456789ABCDEF"

    monkeypatch.setattr(
        orch,
        "run_ssh",
        lambda *_a, **_kw: CompletedProcess(args=[], returncode=0, stdout=str(len(payload)), stderr=""),
    )

    def fake_subprocess_run(cmd, **kwargs):
        exe = Path(cmd[0]).name.lower()
        if "scp" in exe:
            part = Path(cmd[-1])
            part.write_bytes(payload[:6])
            return CompletedProcess(args=cmd, returncode=1, stdout="", stderr="Connection reset")
        # SSH tail resume writes remaining bytes to stdout file handle
        out_fh = kwargs["stdout"]
        out_fh.write(payload[6:])
        return CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(orch.subprocess, "run", fake_subprocess_run)
    orch.scp_download(vm, ssh_key, "/tmp/shard_w.tar.gz", dest)
    assert dest.read_bytes() == payload
    assert not dest.with_name(dest.name + ".part").exists()



def test_v33_profile_parse_args_and_v32_default_preservation(tmp_path):
    default_args = orch.parse_args([])
    assert default_args.profile == "v32"
    assert default_args.output_dir == orch.DEFAULT_OUTPUT_DIR

    v33_args = orch.parse_args(["--profile", "v33"])
    assert v33_args.profile == "v33"
    assert v33_args.output_dir == orch.DEFAULT_V33_OUTPUT_DIR

    v33_no_regions = orch.parse_args(
        ["--profile", "v33", "--regions", "--output-dir", str(tmp_path / "custom_v33")]
    )
    assert v33_no_regions.profile == "v33"
    assert v33_no_regions.regions == []
    assert v33_no_regions.output_dir == tmp_path / "custom_v33"


def test_consolidate_and_verify_shards_rejects_outside_allowed_buckets(tmp_path):
    holdout_path, excl_path, _ = _make_holdout_fixture(tmp_path)
    flt = orch.HoldoutExclusionFilter.from_files(holdout_path, excl_path)

    in_bucket_dom = next(
        f"clean-in-{i}.org"
        for i in range(100)
        if orch.domain_partition_bucket(f"clean-in-{i}.org") in orch.TRAINING_PARTITION_BUCKETS
    )
    out_bucket_dom = next(
        f"clean-out-{i}.org"
        for i in range(100)
        if orch.domain_partition_bucket(f"clean-out-{i}.org") in orch.BENCHMARK_PARTITION_BUCKETS
    )

    out_dir = tmp_path / "training_v33"
    shard_stage = tmp_path / "shard_src"

    in_sha = _make_textured_png(shard_stage / "images" / "in.png", fill=(20, 120, 60))
    (shard_stage / "images" / f"{in_sha}.png").write_bytes((shard_stage / "images" / "in.png").read_bytes())
    (shard_stage / "images" / "in.png").unlink()

    out_sha = _make_textured_png(shard_stage / "images" / "out.png", fill=(160, 50, 50))
    (shard_stage / "images" / f"{out_sha}.png").write_bytes((shard_stage / "images" / "out.png").read_bytes())
    (shard_stage / "images" / "out.png").unlink()

    vec = np.ones((512,), dtype=np.float32)
    vec /= np.linalg.norm(vec)
    emb_dir = shard_stage / "embeddings"
    emb_dir.mkdir(parents=True, exist_ok=True)
    np.save(emb_dir / f"{in_sha}.npy", vec)
    np.save(emb_dir / f"{out_sha}.npy", vec)

    now_iso = "2026-12-16T12:00:00+00:00"
    scan_signals = orch.extract_scan_signals()

    rec_in = {
        "sample_id": "cap_in",
        "capture_id": "cap_in",
        "seed_url": f"https://{in_bucket_dom}/",
        "canonical_url": f"https://{in_bucket_dom}/",
        "registrable_domain": in_bucket_dom,
        "label": 0,
        "captured_at_utc": now_iso,
        "visual_available": True,
        "near_uniform_image": False,
        "image": {"path": f"images/{in_sha}.png", "sha256": in_sha},
        "embedding": {"path": f"embeddings/{in_sha}.npy", "dim": 512, "dtype": "float32"},
        "browser_features": {},
        "sandbox_features": {},
        "consistency_report": {},
        "scan_signals": scan_signals,
        "scythe_observations": orch.build_scythe_observations(
            f"https://{in_bucket_dom}/", capture_id="cap_in", observed_at=now_iso
        ),
    }
    rec_out = {
        **rec_in,
        "sample_id": "cap_out",
        "capture_id": "cap_out",
        "seed_url": f"https://{in_bucket_dom}/redirect",
        "canonical_url": f"https://{out_bucket_dom}/landing",
        "registrable_domain": out_bucket_dom,
        "image": {"path": f"images/{out_sha}.png", "sha256": out_sha},
        "embedding": {"path": f"embeddings/{out_sha}.npy", "dim": 512, "dtype": "float32"},
        "scythe_observations": orch.build_scythe_observations(
            f"https://{out_bucket_dom}/landing", capture_id="cap_out", observed_at=now_iso
        ),
    }

    telem_path = shard_stage / "telemetry.jsonl"
    telem_path.write_text(
        json.dumps(rec_in) + "\n" + json.dumps(rec_out) + "\n", encoding="utf-8"
    )
    tar_path = tmp_path / "shard_v33.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        tf.add(shard_stage / "images", arcname="images")
        tf.add(shard_stage / "embeddings", arcname="embeddings")
        tf.add(telem_path, arcname="telemetry.jsonl")

    summary = orch.consolidate_and_verify_shards(
        [tar_path],
        out_dir,
        flt,
        contract_path=FIXTURE_CONTRACT_PATH,
        allowed_buckets=orch.TRAINING_PARTITION_BUCKETS,
    )
    assert summary["total_records"] == 1
    assert summary["outside_bucket_count"] == 0
    assert summary["allowed_buckets"] == [0, 1, 2, 3, 4, 5]
    assert summary["rejected_counts"]["canonical_url:outside_allowed_buckets"] == 1
    assert (out_dir / "images" / f"{in_sha}.png").is_file()
    assert not (out_dir / "images" / f"{out_sha}.png").exists()
    assert not (out_dir / "embeddings" / f"{out_sha}.npy").exists()

    worker_src = orch.build_worker_script()
    assert "--allowed-buckets" in worker_src
    assert "is_bucket_allowed" in worker_src
    assert '("ii", "ll")' in worker_src
    assert '("ll", "u")' in worker_src
    assert '("q", "g")' in worker_src


def test_worker_script_homoglyph_and_partition_parity():
    worker_ns: dict = {"__name__": "worker_parity_test"}
    exec(compile(orch.build_worker_script(), "worker_script", "exec"), worker_ns)

    check_homoglyph = worker_ns["check_homoglyph"]
    worker_reg_domain = worker_ns["reg_domain"]
    worker_bucket = worker_ns["domain_partition_bucket"]
    worker_allowed = worker_ns["is_bucket_allowed"]

    homoglyph_cases = [
        ("netfiix.sbs", True),
        ("netfiix-login.sbs", True),
        ("miicrosoft-auth.com", True),
        ("we11sfargo-login.com", True),
        ("wellsfarg0-login.com", True),
        ("paypa1-support.com", True),
        ("gooqle.com", True),
        ("arnazon.com", True),
        ("clocusign.com", True),
        ("stripe-billing.com", False),
        ("amazon-cloud.com", False),
        ("myamazoncloud.com", False),
        ("paypal-support-portal.com", False),
        ("host.com", False),
        ("port.com", False),
        ("washington-post.com", False),
        ("paypal.com", False),
    ]
    for host, expected_detected in homoglyph_cases:
        assert check_homoglyph(host) is expected_detected, host
        assert check_homoglyph(host) is bool(
            orch.check_confusable_homoglyph(host)["detected"]
        ), host

    partition_cases = [
        "https://www.example.com/login?next=1",
        "http://sub.example.com:8443/path",
        "https://a.b.co.uk/resource",
        "http://198.51.100.5/login",
        "198.51.100.5",
        "https://[2001:db8::1]:8443/verify",
    ]
    for sample in partition_cases:
        assert worker_reg_domain(sample) == orch.extract_registrable_domain(sample)
        assert worker_bucket(sample) == orch.domain_partition_bucket(sample)
        b = orch.domain_partition_bucket(sample)
        assert worker_allowed(sample, set(orch.TRAINING_PARTITION_BUCKETS)) is (
            b in orch.TRAINING_PARTITION_BUCKETS
        )
