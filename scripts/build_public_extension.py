"""Build an unpacked Chrome extension for a single public HTTPS origin."""

import argparse
import json
import re
import shutil
from pathlib import Path
from urllib.parse import urlsplit

from check_production_config import public_hostname


SOURCE = Path(__file__).resolve().parents[1] / "chrome-extension"


def build_extension(origin: str, output: Path) -> None:
    parsed = urlsplit(origin)
    host = public_hostname(parsed.hostname)
    if not host or "." not in host or parsed.scheme != "https":
        raise ValueError("Use a public HTTPS origin")
    port = parsed.port
    if port == 0:
        raise ValueError("Invalid HTTPS port")
    authority = host if port in (None, 443) else f"{host}:{port}"
    if origin.rstrip("/") != f"https://{authority}" or parsed.path not in ("", "/"):
        raise ValueError("Use a canonical HTTPS origin without a path or credentials")
    if output.resolve().is_relative_to(SOURCE):
        raise ValueError("Write the build outside the source extension directory")

    manifest = json.loads((SOURCE / "manifest.json").read_text(encoding="utf-8"))
    bridge, = [item for item in manifest["content_scripts"] if "auth-bridge.js" in item["js"]]
    # Chrome match patterns use the hostname. The bridge separately checks the exact origin.
    bridge["matches"] = [f"https://{host}/dashboard/*"]
    config, count = re.subn(
        r'^const SCYTHE_ORIGIN = "[^"]+";$',
        f"const SCYTHE_ORIGIN = {json.dumps('https://' + authority)};",
        (SOURCE / "config.js").read_text(encoding="utf-8"),
        flags=re.MULTILINE,
    )
    if count != 1:
        raise ValueError("Extension origin declaration changed")
    shutil.copytree(SOURCE, output)
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (output / "config.js").write_text(config, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        build_extension(args.origin, args.output)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
