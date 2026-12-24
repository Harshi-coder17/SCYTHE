import asyncio
from pathlib import Path
import sys
import time
import types
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
import passive_capture  # noqa: E402


def _load_phishing_sandbox_scan():
    try:
        import phishing_sandbox_scan
        return phishing_sandbox_scan
    except ModuleNotFoundError:
        fake_pw = types.ModuleType("playwright")
        fake_pw_async = types.ModuleType("playwright.async_api")
        fake_pw_async.async_playwright = object()
        fake_stealth = types.ModuleType("playwright_stealth")
        fake_stealth.Stealth = lambda *a, **kw: None
        with patch.dict(
            sys.modules,
            {
                "playwright": fake_pw,
                "playwright.async_api": fake_pw_async,
                "playwright_stealth": fake_stealth,
            },
        ):
            import phishing_sandbox_scan
            return phishing_sandbox_scan


def test_sandbox_chromium_launch_args_enable_swiftshader():
    backend_dir = Path(__file__).resolve().parents[1] / "backend"
    for filename in ("passive_capture.py", "phishing_sandbox_scan.py"):
        src = (backend_dir / filename).read_text(encoding="utf-8")
        assert "--use-gl=angle" in src
        assert "--use-angle=swiftshader" in src
        assert "--enable-unsafe-swiftshader" in src
        assert "await _wait_for_paint_and_hydration(page, max_ms=2500)" in src
    passive_src = (backend_dir / "passive_capture.py").read_text(encoding="utf-8")
    assert "wait_for_timeout(1000)" not in passive_src


def test_wait_for_paint_and_hydration_returns_promptly_for_static_page():
    calls = []
    phishing_sandbox_scan = _load_phishing_sandbox_scan()

    class FakePage:
        async def evaluate(self, script, *args):
            calls.append(script)
            if "hasEmptyRoot" in script:
                return {"ready": True, "hasEmptyRoot": False}
            return None

    for helper in (
        passive_capture._wait_for_paint_and_hydration,
        phishing_sandbox_scan._wait_for_paint_and_hydration,
    ):
        calls.clear()
        asyncio.run(helper(FakePage(), max_ms=2500))
        # Fonts/rAF settle + single hydration check; no extra post-wait rAF needed.
        assert len(calls) == 2


def test_wait_for_paint_and_hydration_polls_until_spa_root_hydrates():
    checks = {"count": 0}
    eval_scripts = []

    class FakePage:
        async def evaluate(self, script, *args):
            eval_scripts.append(script)
            if "hasEmptyRoot" in script:
                checks["count"] += 1
                return {"ready": True, "hasEmptyRoot": checks["count"] < 2}
            return None

    asyncio.run(passive_capture._wait_for_paint_and_hydration(FakePage(), max_ms=2500))
    assert checks["count"] == 2
    # Fonts/2x rAF + 2 hydration checks + final bounded rAF = 4 evaluate calls
    assert len(eval_scripts) == 4


def test_wait_for_paint_and_hydration_is_bounded_on_hung_page():
    phishing_sandbox_scan = _load_phishing_sandbox_scan()

    class HungPage:
        async def evaluate(self, script, *args):
            await asyncio.sleep(5.0)
            return None

    started = time.monotonic()
    asyncio.run(phishing_sandbox_scan._wait_for_paint_and_hydration(HungPage(), max_ms=150))
    elapsed = time.monotonic() - started
    assert elapsed < 1.0
