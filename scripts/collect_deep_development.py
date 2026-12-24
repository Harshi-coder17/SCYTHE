"""Collect bounded, passive development evidence through the SCYTHE Docker runner."""

import argparse
import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import io
import json
from pathlib import Path
import subprocess
from urllib.parse import urlsplit

from PIL import Image
from train_fusion_v33 import (DEFAULT_HOLDOUT_PATH, TRAINING_PARTITION_BUCKETS, HoldoutGuard,
                             domain_partition_bucket, extract_registrable_domain, normalize_url)
from services.model_release import _retired_domain_digests
from services.release_components import standardize


CAPTURE = """
import base64, json, pathlib, sys, tempfile
from ai_engine.dom_extractor import MAX_HTML_SIZE, extract_features
from services.capture import capture_url
from services.model_features.fusion_signals import extract_scan_signals
try:
    png, html, metadata = capture_url(sys.argv[1], include_metadata=True)
    dom = None
    if len(html.encode('utf-8')) <= MAX_HTML_SIZE:
        with tempfile.TemporaryDirectory() as work:
            path = pathlib.Path(work) / 'capture.txt'
            path.write_bytes(html.encode('utf-8'))
            dom = extract_features(str(path), final_url=metadata['final_url'])
    print(json.dumps({'metadata': metadata, 'png': base64.b64encode(png).decode(), 'html': html,
                      'dom': dom, 'signals': extract_scan_signals({'dom': dom} if dom else None)}))
except Exception as exc:
    reason = str(exc) if type(exc).__name__ == 'UnsafeURL' else type(exc).__name__
    print(json.dumps({'failure': reason}))
"""


def digest(payload):
    return hashlib.sha256(payload).hexdigest()


def collect(seed):
    try:
        process = subprocess.run(
            ['docker', 'exec', 'scythe_backend', 'python', '-c', CAPTURE, seed['seed_url']],
            capture_output=True, timeout=95, check=True,
        )
        return seed, json.loads(process.stdout.splitlines()[-1])
    except (subprocess.SubprocessError, OSError, ValueError, IndexError) as exc:
        return seed, {'failure': type(exc).__name__}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path, help='New run directory')
    parser.add_argument('seed_manifest', type=Path)
    parser.add_argument('--inventory', type=Path, action='append', required=True)
    parser.add_argument('--exclusions', type=Path, action='append', required=True)
    args = parser.parse_args()
    guard = HoldoutGuard(DEFAULT_HOLDOUT_PATH)
    retired = _retired_domain_digests()
    for path in args.exclusions:
        inventory = json.loads(path.read_text(encoding='utf-8-sig'))
        guard.domains.update(inventory['registrable_domains'])
        guard.urls.update(inventory.get('canonical_urls', []))
    known_images, known_domains = set(), set()
    for path in args.inventory:
        for line in path.read_text(encoding='utf-8-sig').splitlines():
            row = json.loads(line)
            known_domains.add(extract_registrable_domain(row.get('canonical_url', '')))
            known_images.add((row.get('image') or {}).get('sha256'))

    def eligible(url):
        domain = extract_registrable_domain(url)
        return (domain and domain_partition_bucket(domain) in TRAINING_PARTITION_BUCKETS
                and domain not in known_domains and digest(domain.encode()) not in retired
                and not guard.is_url_blocked(url))

    seeds = json.loads(args.seed_manifest.read_text(encoding='utf-8-sig'))
    args.output.mkdir(parents=True, exist_ok=False)
    exclusions = Counter()
    selected_domains = set()
    selected = []
    rejected = []
    for seed in seeds:
        original = seed['seed_url']
        url = normalize_url(original)
        domain = extract_registrable_domain(url or '')
        if not url or not eligible(url) or domain in selected_domains:
            reason = 'duplicate_seed_domain' if domain in selected_domains else 'seed_outside_development_inventory'
            rejected.append({**seed, 'purpose': 'development_only', 'status': 'seed_excluded', 'reason': reason})
            exclusions[f"{seed['label']}:seed_excluded:{reason}"] += 1
            continue
        # Keep the publisher's query and navigation fragment intact in capture.
        if urlsplit(original).scheme not in {'http', 'https'}:
            raise ValueError('seed URL must explicitly use HTTP or HTTPS')
        selected_domains.add(domain)
        selected.append(seed)

    with (args.output / 'attempts.jsonl').open('x', encoding='utf-8') as journal, ThreadPoolExecutor(2) as executor:
        for row in rejected:
            journal.write(json.dumps(row) + '\n')
        journal.flush()
        futures = [executor.submit(collect, seed) for seed in selected]
        for future in as_completed(futures):
            seed, result = future.result()
            record = {**seed, 'purpose': 'development_only', 'status': 'capture_failed'}
            if 'failure' in result:
                record['reason'] = result['failure']
            else:
                metadata = result['metadata']
                final = normalize_url(metadata['final_url'])
                png = base64.b64decode(result['png'], validate=True)
                html = result['html'].encode('utf-8')
                image_sha = digest(png)
                domain = extract_registrable_domain(final or '')
                if not final or not eligible(final) or domain != extract_registrable_domain(seed['seed_url']):
                    record.update(status='excluded', reason='redirect_or_protected_domain')
                elif image_sha in known_images or guard.is_image_blocked(image_sha):
                    record.update(status='excluded', reason='duplicate_or_protected_image')
                elif image_sha != metadata['screenshot_sha256'] or digest(html) != metadata['html_sha256']:
                    record.update(status='excluded', reason='evidence_hash_mismatch')
                else:
                    try:
                        with Image.open(io.BytesIO(png)) as image:
                            standardize(image)
                    except (OSError, ValueError):
                        record.update(status='excluded', reason='image_quality')
                    else:
                        capture_id = metadata['capture_id']
                        folder = args.output / capture_id
                        folder.mkdir()
                        (folder / 'screenshot.png').write_bytes(png)
                        (folder / 'page.html.txt').write_bytes(html)
                        (folder / 'capture.json').write_text(json.dumps(metadata, indent=2), encoding='utf-8')
                        known_images.add(image_sha)
                        known_domains.add(domain)
                        record.update(status='pending_quality_review', capture_id=capture_id,
                                      captured_at_utc=metadata['capture_completed_at'], canonical_url=final,
                                      registrable_domain=domain, image={'path': f'{capture_id}/screenshot.png',
                                      'sha256': image_sha}, html_sha256=digest(html), scan_signals=result['signals'],
                                      metadata_path=f'{capture_id}/capture.json', visual_available=False)
            journal.write(json.dumps(record) + '\n')
            journal.flush()
            exclusions[f"{seed['label']}:{record['status']}"] += 1
    summary = {'counts': dict(exclusions), 'seed_sha256': digest(args.seed_manifest.read_bytes()),
               'inventory_sha256': {str(path): digest(path.read_bytes()) for path in [*args.inventory, *args.exclusions]}}
    (args.output / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(summary['counts']))


if __name__ == '__main__':
    main()
