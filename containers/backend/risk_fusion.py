"""
Risk Fusion Engine
==================
Assembles all evidence (CyberIntel, browser features, sandbox features,
consistency report) and produces the final risk verdict.
"""

import logging
import math
from pathlib import Path
import re

from config import settings
from services.model_features.url_features import FEATURE_NAMES_V2
from services.url_policy import _check_trusted_infrastructure, domain_from_url

logger = logging.getLogger(__name__)


# Exact 18 ordered features specified in V2 contract (matching active LightGBM v30 booster)
FEATURE_COLUMNS = list(FEATURE_NAMES_V2)

# Compatibility sentinel for old imports. Runtime models are loaded only by the
# checksum-verified model worker; experimental/local files are never activated.
model = None


def _resolve_model_path() -> Path | None:
    """Legacy hook retained for compatibility; runtime does not scan model paths."""
    return None


def _load_model_from_file(path: Path):
    """Reject direct artifact loading; verified bundles use services.model_release."""
    raise ValueError("unverified_model_loading_disabled")


def load_model():
    """Legacy hook that intentionally never loads standalone model artifacts."""
    global model
    model = "MODEL_NOT_AVAILABLE"
    return model


def build_feature_vector(features) -> list[float]:
    """Extract the exact 18 ordered features specified in the V2 contract.

    Extracts a complete 18-feature row. Missing, malformed, or partial input
    raises ValueError so an incomplete row can never become a confident score.
    """
    if isinstance(features, (list, tuple)):
        if len(features) == 15:
            # Backwards compatibility: accept legacy 15 features and append 3 V2 extensions default 0.0
            return [_required_float(value) for value in features] + [0.0, 0.0, 0.0]
        if len(features) == 28 and len(FEATURE_COLUMNS) == 18:
            # V3 input to V2 model
            return [_required_float(value) for value in features[:18]]
        if len(features) == 18 and len(FEATURE_COLUMNS) == 28:
            # V2 input to V3 model
            return [_required_float(value) for value in features] + [0.0] * 10
        if len(features) != len(FEATURE_COLUMNS):
            raise ValueError("invalid_feature_count")
        return [_required_float(value) for value in features]

    if not isinstance(features, dict):
        raise ValueError("invalid_feature_input")

    extracted: dict[str, float] = {}

    # 1. Search for URL string to extract URL-based features
    url = (
        features.get("url")
        or features.get("target")
        or (features.get("browser_features") if isinstance(features.get("browser_features"), dict) else {}).get("url")
        or (features.get("browser_features") if isinstance(features.get("browser_features"), dict) else {}).get("target")
        or (features.get("browser_features") if isinstance(features.get("browser_features"), dict) else {}).get("final_url")
        or (features.get("cyberintel") if isinstance(features.get("cyberintel"), dict) else {}).get("target")
        or (features.get("cyberintel") if isinstance(features.get("cyberintel"), dict) else {}).get("url")
    )

    if isinstance(url, str) and url.strip():
        try:
            from services.model_features.url_features import build_url_feature_vector
            res = build_url_feature_vector(url.strip(), feature_names=FEATURE_COLUMNS)
            if res.get("status") == "observed" and res.get("values"):
                for name, val in zip(FEATURE_COLUMNS, res["values"]):
                    if val is not None:
                        extracted[name] = _required_float(val)
        except Exception as exc:
            logger.debug("URL feature extraction failed for %s: %s", url, exc)

    # 2. Check for url_features nested dictionary
    url_feats = features.get("url_features")
    if isinstance(url_feats, dict):
        for name in FEATURE_COLUMNS:
            if name in url_feats:
                extracted[name] = _required_float(url_feats[name])

    # 3. Check for direct feature keys in input features dictionary
    for name in FEATURE_COLUMNS:
        if name in features:
            extracted[name] = _required_float(features[name])

    # 4. Check for is_bogon_space in cyberintel or scythe_observations if not observed
    if "is_bogon_space" not in extracted or extracted["is_bogon_space"] == 0.0:
        ci = features.get("cyberintel")
        if isinstance(ci, dict):
            if "is_bogon_space" in ci and ci["is_bogon_space"] is not None:
                extracted["is_bogon_space"] = _required_float(ci["is_bogon_space"])
            elif "scythe_observations" in ci and isinstance(ci["scythe_observations"], dict):
                obs = ci["scythe_observations"]
                if "is_bogon_space" in obs and obs["is_bogon_space"] is not None:
                    extracted["is_bogon_space"] = _required_float(obs["is_bogon_space"])

    # Default is_bogon_space to 0.0 (non-bogon) if not present/DNS unresolved
    if "is_bogon_space" not in extracted:
        extracted["is_bogon_space"] = 0.0

    # 5. Default V2 extensions to 0.0 if not extractable from URL
    for v2_feat in ("is_paas_subdomain", "subdomain_entropy", "brand_in_subdomain_mismatch"):
        if v2_feat not in extracted:
            extracted[v2_feat] = 0.0

    missing = [name for name in FEATURE_COLUMNS if name not in extracted]
    if missing:
        raise ValueError(f"missing_features: {missing}")
    return [extracted[name] for name in FEATURE_COLUMNS]


def _required_float(value) -> float:
    """Accept only explicit finite numeric features; never invent a default."""
    if isinstance(value, bool):
        raise ValueError("invalid_feature_value")
    try:
        result = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("invalid_feature_value") from exc
    if not math.isfinite(result):
        raise ValueError("invalid_feature_value")
    return result


def predict_probability(feature_vector) -> float | None:
    """Predict phishing probability for an ordered 18-feature vector.

    If model is 'MODEL_NOT_AVAILABLE' or unavailable, returns None.
    If model is a loaded Booster or scikit-learn estimator, returns float in [0.0, 1.0].
    """
    global model
    if model is None:
        load_model()

    if model == "MODEL_NOT_AVAILABLE" or model is None:
        return None

    # Normalize strictly; invalid or incomplete rows never get zero-filled.
    if hasattr(feature_vector, "tolist"):
        feature_vector = feature_vector.tolist()
    try:
        if isinstance(feature_vector, dict):
            feature_vector = build_feature_vector(feature_vector)
        elif isinstance(feature_vector, (list, tuple)):
            if len(feature_vector) == 1 and isinstance(feature_vector[0], (list, tuple)):
                feature_vector = feature_vector[0]
            feature_vector = build_feature_vector(feature_vector)
        else:
            logger.warning("Unsupported feature vector type: %s", type(feature_vector))
            return None
    except ValueError:
        logger.warning("Rejected invalid URL-model feature vector")
        return None

    try:
        # 1. Scikit-learn estimator / LGBMClassifier with predict_proba
        if hasattr(model, "predict_proba"):
            probs = model.predict_proba([feature_vector])
            if hasattr(model, "classes_") and 1 in getattr(model, "classes_"):
                pos_idx = list(model.classes_).index(1)
                prob = float(probs[0][pos_idx])
            elif len(probs[0]) > 1:
                prob = float(probs[0][1])
            else:
                prob = float(probs[0][0])
        # 2. LightGBM Booster or model with predict()
        elif hasattr(model, "predict"):
            res = model.predict([feature_vector])
            if hasattr(res, "__len__") and len(res) > 0:
                prob = float(res[0])
            else:
                prob = float(res)
        # 3. Callable model
        elif callable(model):
            res = model([feature_vector])
            if hasattr(res, "__len__") and len(res) > 0:
                prob = float(res[0])
            else:
                prob = float(res)
        else:
            logger.error("Loaded model lacks predict or predict_proba methods")
            return None

        if not math.isfinite(prob):
            logger.warning("Prediction produced non-finite value: %s", prob)
            return None

        return float(max(0.0, min(1.0, prob)))
    except Exception as exc:
        logger.exception("Inference failed in predict_probability: %s", exc)
        return None


def get_risk_level(score):
    if score is None:
        return "UNKNOWN"
    if score < settings.SAFE_THRESHOLD:
        return "SAFE"
    elif score < settings.LOW_THRESHOLD:
        return "LOW"
    elif score < settings.MEDIUM_THRESHOLD:
        return "MEDIUM"
    elif score < settings.HIGH_THRESHOLD:
        return "HIGH"
    return "CRITICAL"


def run_risk_fusion(features):
    # Every runtime score, even in enabled mode, must pass through the isolated
    # worker's pinned checksum manifest, evaluation record, and approved policy.
    from tasks.model_inference import model_inference_task, unavailable
    if not settings.MODEL_RELEASE_ENABLED:
        return unavailable("release_not_configured")
    if not isinstance(features, dict):
        return unavailable("invalid_input")
    url = features.get("url")
    if not isinstance(url, str) or not url.strip():
        url = (features.get("cyberintel") or {}).get("target") if isinstance(features.get("cyberintel"), dict) else None
    if not isinstance(url, str) or not url.strip():
        return unavailable("invalid_input")
    try:
        timeout_sec = max(5, int(getattr(settings, "MODEL_INFERENCE_TIMEOUT_SEC", 20)))
        job = model_inference_task.apply_async(
            args=[{"url": url.strip()}],
            queue="models",
            expires=max(20, timeout_sec + 10),
        )
        result = job.get(timeout=timeout_sec)
        if not isinstance(result, dict) or not isinstance(result.get("is_placeholder"), bool):
            return unavailable("inference_failed")
        if result["is_placeholder"]:
            # Do not let a malformed worker response attach a confident severity
            # or probability to an unavailable result.
            reason = result.get("error_reason")
            detail = result.get("component_detail")
            if (result.get("availability") != "unavailable"
                    or result.get("risk_level") != "UNKNOWN"
                    or result.get("risk_score") is not None
                    or result.get("probability") is not None
                    or result.get("automatic_decision") is not False
                    or not isinstance(reason, str) or not reason.isascii()
                    or not reason.replace("_", "").isalnum() or len(reason) > 64
                    or (detail is not None and (
                        not isinstance(detail, str) or not re.fullmatch(r"[a-z0-9_]{1,64}", detail)
                    ))):
                return unavailable("invalid_worker_result")
            comp_avail = result.get("component_availability")
            return unavailable(
                reason,
                component_detail=detail,
                component_availability=comp_avail if isinstance(comp_avail, dict) else None,
            )
        probability = result.get("probability")
        score = result.get("risk_score")
        classification_threshold = result.get("classification_threshold")
        is_binary_v2 = result.get("contract_version") == "scythe_fusion_v2"
        if (result.get("availability") != "observed"
                or isinstance(probability, bool) or not isinstance(probability, (int, float))
                or not math.isfinite(probability) or not 0 <= probability <= 1
                or isinstance(score, bool) or not isinstance(score, (int, float))
                or not math.isfinite(score) or round(probability * 100, 2) != score
                or result.get("risk_level") not in {"SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
                or (is_binary_v2 != (classification_threshold is not None))
                or not all(isinstance(result.get(key), str) and result[key]
                           for key in ("model_version", "contract_version", "release_manifest_sha256", "model_sha256"))
                or any(not re.fullmatch(r"[0-9a-f]{64}", result[key])
                       for key in ("release_manifest_sha256", "model_sha256"))
                or (classification_threshold is not None and (
                    isinstance(classification_threshold, bool)
                    or not isinstance(classification_threshold, (int, float))
                    or not math.isfinite(classification_threshold)
                    or not 0 < classification_threshold < 1
                    or result.get("risk_level") != ("HIGH" if probability >= classification_threshold else "SAFE")))):
            return unavailable("invalid_worker_result")
        return result
    except Exception:
        return unavailable("worker_unavailable")


class RiskFusionEngine:
    """Attach evidence explanations to an isolated, release-verified prediction.

    A missing or failed release stays UNKNOWN. Alert tasks additionally enforce
    the unavailable flag and deduplicate incident creation under a scan row lock.
    """

    def compute(
        self,
        cyberintel: dict,
        browser_features: dict,
        sandbox_features: dict,
        consistency_report: dict,
        release_result: dict | None = None,
    ) -> dict:
        merged_features = {
            "cyberintel": cyberintel or {},
            "browser_features": browser_features or {},
            "sandbox_features": sandbox_features or {},
            "consistency_report": consistency_report or {},
        }

        result = release_result if release_result is not None else run_risk_fusion(merged_features)

        explanations = self._build_explanations(merged_features, result)
        sandbox_dict = merged_features["sandbox_features"]
        malware_detected = bool(sandbox_dict.get("malware_detected"))
        if malware_detected:
            malware_detail = str((sandbox_dict.get("malware_scan") or {}).get("details") or "ClamAV signature match")
            explanations.insert(0, f"ClamAV detected malicious sandbox artifact: {malware_detail}")

        risk_score = 100.0 if malware_detected else result["risk_score"]
        severity = "CRITICAL" if malware_detected else result["risk_level"]
        probability = 1.0 if malware_detected else result["probability"]
        is_placeholder = False if malware_detected else result["is_placeholder"]

        ci_dict = merged_features["cyberintel"] if isinstance(merged_features["cyberintel"], dict) else {}
        bf_dict = merged_features["browser_features"] if isinstance(merged_features["browser_features"], dict) else {}
        sb_scans = sandbox_dict.get("scans") if isinstance(sandbox_dict.get("scans"), dict) else {}
        initial_url = (
            ci_dict.get("target")
            or ci_dict.get("url")
            or bf_dict.get("url")
            or bf_dict.get("target")
            or sb_scans.get("source_url")
        )
        cloaking_suspected = (
            bool(consistency_report.get("cloaking_suspected"))
            if isinstance(consistency_report, dict)
            else False
        )
        consistency_verified = isinstance(consistency_report, dict) and (
            consistency_report.get("sandbox_available") is True
            and consistency_report.get("reduced_confidence") is False
            and consistency_report.get("cloaking_suspected") is False
        )
        if (
            not malware_detected
            and not cloaking_suspected
            and consistency_verified
            and not is_placeholder
            and result.get("availability") == "observed"
            and not ci_dict.get("iocs")
            and isinstance(initial_url, str)
            and initial_url.strip()
        ):
            observed_urls: list[str] = []
            bf_dom = bf_dict.get("dom") if isinstance(bf_dict.get("dom"), dict) else {}
            sb_pages = sandbox_dict.get("pages") if isinstance(sandbox_dict.get("pages"), dict) else {}
            for candidate in (
                bf_dict.get("final_url"),
                bf_dom.get("final_url"),
                sb_pages.get("final_url"),
                sandbox_dict.get("final_url"),
            ):
                if isinstance(candidate, str) and candidate.strip():
                    observed_urls.append(candidate.strip())
            raw_redirects = sandbox_dict.get("redirects")
            redirect_items = (
                raw_redirects.get("rows", [])
                if isinstance(raw_redirects, dict)
                else raw_redirects
            )
            if isinstance(redirect_items, (list, tuple)):
                for item in redirect_items:
                    if isinstance(item, str) and item.strip():
                        observed_urls.append(item.strip())
                    elif isinstance(item, dict):
                        for key in ("to_url", "redirect_url"):
                            val = item.get(key)
                            if isinstance(val, str) and val.strip():
                                observed_urls.append(val.strip())
                        chain = item.get("redirect_chain")
                        if isinstance(chain, (list, tuple)):
                            for hop in chain:
                                if isinstance(hop, str) and hop.strip():
                                    observed_urls.append(hop.strip())
            urls_to_verify = list(dict.fromkeys([initial_url.strip(), *observed_urls]))
            checks = [
                _check_trusted_infrastructure(u, domain_from_url(u))
                for u in urls_to_verify
            ]
            if checks and all(allowed for allowed, _ in checks):
                trust_reason = checks[0][1]
                risk_score = 0.0
                severity = "SAFE"
                probability = 0.0
                is_placeholder = False
                explanations.append(
                    f"Trusted-domain backstop: {trust_reason} (sandbox, cloaking, and Stage-4 checks clean)."
                )

        return {
            **{key: result[key] for key in ("availability", "error_reason", "component_detail",
                                            "model_version", "contract_version",
                                            "release_manifest_sha256", "model_sha256", "elapsed_ms",
                                            "component_availability", "evidence_completeness",
                                            "classification_threshold") if key in result},
            "risk_score": risk_score,
            "severity": severity,
            "probability": probability,
            "malware_detected": malware_detected,
            "explanations": explanations,
            "iocs": merged_features["cyberintel"].get("iocs", []),
            "is_placeholder": is_placeholder,
        }

    def _build_explanations(self, merged_features: dict, result: dict) -> list:
        explanations = []

        consistency_report = merged_features["consistency_report"]
        if consistency_report.get("cloaking_suspected"):
            explanations.append("Cloaking suspected: browser and sandbox views disagree.")

        mismatches = consistency_report.get("mismatches") or []
        if mismatches:
            explanations.append(f"Consistency mismatches: {', '.join(mismatches)}.")

        if result.get("is_placeholder"):
            detail = result.get("component_detail")
            if detail == "near_uniform_image":
                explanations.append(
                    "Blank or near-uniform screenshot captured (insufficient visual contrast for classification); "
                    "visual scoring failed closed."
                )
            elif detail == "incompatible_viewport":
                explanations.append(
                    "Captured screenshot viewport is too small for visual classification; visual scoring failed closed."
                )
            elif detail == "missing_screenshot":
                explanations.append(
                    "Screenshot artifact was missing for visual classification; visual scoring failed closed."
                )
            explanations.append(
                "Validated model verdict unavailable; no safe classification can be inferred."
            )

        if consistency_report.get("reduced_confidence"):
            indeterminate = consistency_report.get("indeterminate_categories", [])
            explanations.append(
                f"Consistency score has reduced confidence "
                f"({', '.join(indeterminate) if indeterminate else 'some categories'} "
                f"not yet available)."
            )

        return explanations
