"""Release-gated CPU inference. This queue has its own ML worker image."""
from pathlib import Path
import math
import json
import os
import re
import tempfile
import time

from celery.exceptions import SoftTimeLimitExceeded

from celery_worker import celery
from config import settings
from services.model_release import ReleaseUnavailable, score_release, verify_release
from services.model_features.fusion_signals import extract_scan_signals
from services.model_features.scythe_observations import extract_scythe_observations


def _get_bundle_dir():
    configured = Path(settings.MODEL_RELEASE_BUNDLE_DIR)
    if (configured / "checksums.sha256").is_file():
        return str(configured)
    fallback = Path("/opt/scythe/release")
    if (fallback / "checksums.sha256").is_file():
        return str(fallback)
    return settings.MODEL_RELEASE_BUNDLE_DIR


_VALID_DETAIL_RE = re.compile(r"^[a-z0-9_]{1,64}$")


def unavailable(reason, component_detail=None, component_availability=None):
    payload = {
        "risk_score": None, "risk_level": "UNKNOWN", "probability": None,
        "is_placeholder": True, "availability": "unavailable", "automatic_decision": False, "error_reason": reason,
    }
    if isinstance(component_detail, str) and _VALID_DETAIL_RE.fullmatch(component_detail):
        payload["component_detail"] = component_detail
    if isinstance(component_availability, dict):
        payload["component_availability"] = component_availability
    return payload


def infer(features, image_path=None, path="quick_url"):
    started = time.monotonic()
    if not settings.MODEL_RELEASE_ENABLED:
        return unavailable("disabled")
    results = None
    try:
        bundle_dir = _get_bundle_dir()
        root, _, contract, _, hashes = verify_release(bundle_dir,
                                                      settings.MODEL_RELEASE_CHECKSUMS_SHA256)
        requirements = contract.get("components_by_path", {}).get(path, {})
        if not requirements:
            raise ReleaseUnavailable("unsupported_input_path")
        # Release components belong to this bundle, not a separately trained
        # experimental head. All heads and the encoder are bound by its contract.
        from services.release_components import score_components
        raw_url = features.get("url") or features.get("cyberintel", {}).get("target")
        results = score_components(root, hashes, requirements, raw_url,
                                   Path(image_path) if image_path else None,
                                   Path(settings.MODEL_ENCODER_SOURCE_DIR))
        # Only explicitly observed collector values can enter enriched inputs.
        # Existing provider response blobs and feed memberships are not features.
        if path == "quick_url":
            scythe = extract_scythe_observations({}, contract, None)
            scan_signals = extract_scan_signals(None, None, None)
        else:
            scythe = extract_scythe_observations(features.get("scythe_observations", {}), contract,
                                                features.get("capture_id"))
            scan_signals = extract_scan_signals(features.get("browser_features"),
                                                features.get("sandbox_features"),
                                                features.get("consistency_report"))
        components_evidence = {
            **{f"{key}_probability": value.get("phishing_probability") for key, value in results.items()},
            "visual_available": 0 if path == "quick_url" else int(results.get("visual", {}).get("status") == "observed"),
        }
        if path == "quick_url":
            components_evidence["visual_probability"] = None
        evidence = {"component_results": results, "scythe": scythe,
                    "scan_signals": scan_signals,
                    "components": components_evidence}
        result = score_release(bundle_dir,
                               settings.MODEL_RELEASE_CHECKSUMS_SHA256, evidence, path)
        result["component_availability"] = {name: value["status"] for name, value in results.items()}
        result["evidence_completeness"] = {
            namespace: {"observed": sum(value == 1 for name, value in evidence[namespace].items() if name.endswith("_available")),
                        "declared": sum(name.endswith("_available") for name in evidence[namespace])}
            for namespace in ("scythe", "scan_signals")}
        result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 3)
        return result
    except SoftTimeLimitExceeded:
        return unavailable("timeout")
    except ReleaseUnavailable as exc:
        component_detail = None
        component_availability = None
        if isinstance(results, dict):
            component_availability = {
                name: value.get("status")
                for name, value in results.items()
                if isinstance(value, dict)
            }
            failed_details = [
                value.get("component_detail")
                for value in results.values()
                if isinstance(value, dict)
                and value.get("status") != "observed"
                and isinstance(value.get("component_detail"), str)
                and _VALID_DETAIL_RE.fullmatch(value["component_detail"])
            ]
            if "near_uniform_image" in failed_details:
                component_detail = "near_uniform_image"
            elif failed_details:
                component_detail = failed_details[0]
        return unavailable(
            str(exc),
            component_detail=component_detail,
            component_availability=component_availability,
        )
    except Exception:
        return unavailable("inference_failed")


@celery.task(name="tasks.model_inference", queue="models", soft_time_limit=55, time_limit=60,
             max_retries=0, acks_late=True)
def model_inference_task(features):
    """Quick scans send only a validated URL, never a filesystem path."""
    return infer(features, path="quick_url")


# Cold artifact loading on the local shared filesystem exceeded four minutes
# in the saved worker benchmark. Startup has a separate bounded budget; normal
# scan inference keeps its 55/60-second limits and path latency policy.
@celery.task(name="tasks.warm_model_release", queue="models", soft_time_limit=1800, time_limit=1860,
             max_retries=0, acks_late=True, reject_on_worker_lost=False)
def warm_model_release_task():
    """Warm only a qualified configured bundle in this inference child.

    Uses a generated neutral image and reserved .invalid URL as local numeric
    fixtures. No scan, network request, verdict, or incident is created.
    """
    started = time.monotonic()
    if not settings.MODEL_RELEASE_ENABLED:
        return {"status": "unavailable", "error_reason": "disabled"}
    try:
        from PIL import Image
        from services.model_release import _load_native
        from services.release_components import score_components

        bundle_dir = _get_bundle_dir()
        root, release, contract, _, hashes = verify_release(
            bundle_dir, settings.MODEL_RELEASE_CHECKSUMS_SHA256)
        paths = release["supported_paths"]
        if not paths or not set(paths).issubset({"quick_url", "deep_url"}):
            raise ReleaseUnavailable("unsupported_input_path")
        with tempfile.TemporaryDirectory(prefix="scythe-model-warm-") as directory:
            image = Path(directory) / "neutral.png"
            im = Image.new("RGB", (960, 401), (127, 127, 127))
            from PIL import ImageDraw
            draw = ImageDraw.Draw(im)
            draw.rectangle([100, 100, 300, 300], fill=(255, 255, 255))
            draw.rectangle([300, 100, 500, 300], fill=(0, 0, 0))
            im.save(image)
            for path in paths:
                requirements = contract.get("components_by_path", {}).get(path)
                if not requirements:
                    raise ReleaseUnavailable("unsupported_input_path")
                results = score_components(root, hashes, requirements, "https://example.invalid/",
                                           image, Path(settings.MODEL_ENCODER_SOURCE_DIR))
                if set(results) != set(requirements) or any(
                        result.get("status") != "observed" for result in results.values()):
                    raise ReleaseUnavailable("warmup_failed")
                model = _load_native(str(root), settings.MODEL_RELEASE_CHECKSUMS_SHA256, path)
                # Exercise native kernels, discarding all fixture predictions.
                predicted = list(model.predict([[0.0] * len(contract["features"])], num_threads=1))
                if len(predicted) != 1 or not math.isfinite(float(predicted[0])) or not 0 <= predicted[0] <= 1:
                    raise ReleaseUnavailable("warmup_failed")
        verify_release(bundle_dir, settings.MODEL_RELEASE_CHECKSUMS_SHA256)
        return {"status": "warmed", "model_version": release["model_version"],
                "release_manifest_sha256": settings.MODEL_RELEASE_CHECKSUMS_SHA256,
                "warmed_paths": list(paths), "worker_child_pid": os.getpid(),
                "elapsed_ms": round((time.monotonic() - started) * 1000, 3)}
    except SoftTimeLimitExceeded:
        return {"status": "unavailable", "error_reason": "timeout"}
    except ReleaseUnavailable as exc:
        return {"status": "unavailable", "error_reason": str(exc)}
    except Exception:
        return {"status": "unavailable", "error_reason": "warmup_failed"}


def warm_admin_command():
    """Enqueue warm-up in the actual models child, rather than this CLI process."""
    if not settings.MODEL_RELEASE_ENABLED:
        result = {"status": "unavailable", "error_reason": "disabled"}
    else:
        try:
            result = warm_model_release_task.apply_async(queue="models").get(timeout=1820)
        except Exception:
            result = {"status": "unavailable", "error_reason": "warmup_failed"}
    print(json.dumps(result))
    return 0 if isinstance(result, dict) and result.get("status") == "warmed" else 1


if __name__ == "__main__":
    raise SystemExit(warm_admin_command())
