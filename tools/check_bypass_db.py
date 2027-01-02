#!/usr/bin/env python3
"""Check whether the endpoints in the bypass database still work.

Sends one GET request per entry, one at a time per host. By default it only
prints a Markdown report. ``--update`` also records the results in
``src/csp_toolkit/data/verification.json``, which bypass findings quote.

An entry is ``live`` when it returned a script the browser would run from the
same host (for JSONP, with our callback in it), ``unconfirmed`` when the host
answered with something else, and ``unreachable`` when it did not answer.
Unconfirmed does not prove an entry is dead: some need an API key or a real id,
and some sites refuse automated requests. Never delete entries on this alone.
"""

from __future__ import annotations

import argparse
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import httpx

DATA_DIR = Path(__file__).resolve().parent.parent / "src" / "csp_toolkit" / "data"
VERIFICATION = DATA_DIR / "verification.json"
MARKER = "cspProbe"
MAX_BODY = 500_000

#: Concrete, old enough versions to request where the database has a wildcard.
VERSIONS = {
    "angularjs": "1.5.8",
    "knockout": "3.4.2",
    "mithril": "0.2.5",
    "prototype": "1.7.3",
    "dojo": "1.13.0",
    "vue": "2.6.14",
    "underscore": "1.8.3",
    "lodash": "4.17.21",
    "handlebars": "4.0.11",
    "ember": "2.18.2",
    "emberjs-debug": "2.18.2",
    "react-dev": "16.14.0",
    "jquery-ui": "1.11.4",
    "jquery": "2.2.4",
}
_REPO_FILE = "angular/bower-angular/v1.5.8/angular.min.js"
#: Entries whose path is missing or needs more than a version number.
PATHS = {
    "stackpath.bootstrapcdn.com#angularjs": "/bootstrap/3.4.1/js/bootstrap.min.js",
    "lib.sinaapp.com#angularjs": "/js/angular.js/angular-1.2.19/angular.min.js",
    "cdnjs.cloudflare.com#dojo": "/ajax/libs/dojo/1.10.4/dojo.js",
    "gitcdn.xyz#any": f"/repo/{_REPO_FILE}",
    "cdn.statically.io#any": f"/gh/{_REPO_FILE}",
}


@dataclass(frozen=True)
class Target:
    key: str
    host: str
    url: str
    needs_marker: bool


def build_targets() -> list[Target]:
    targets = []
    jsonp = json.loads((DATA_DIR / "jsonp_endpoints.json").read_text(encoding="utf-8"))
    for host, endpoints in jsonp.items():
        for ep in endpoints:
            path = ep["path"]
            url = f"https://{host}{path.replace('CALLBACK', MARKER)}"
            targets.append(Target(host + path, host, url, "CALLBACK" in path))
    gadgets = json.loads((DATA_DIR / "cdn_gadgets.json").read_text(encoding="utf-8"))
    for host, entries in gadgets.items():
        for entry in entries:
            key = f"{host}#{entry['library']}"
            path = PATHS.get(key)
            if path is None:
                version = VERSIONS[entry["library"]]
                path = re.sub(r"(?:\d+\.)?\*", version, entry["vulnerable_path"], count=1)
            targets.append(Target(key, host, f"https://{host}{path}", False))
    return targets


def classify(target: Target, response: httpx.Response, body: str) -> tuple[str, str]:
    """Return (status, detail) for a response."""
    detail = f"HTTP {response.status_code}"
    if response.status_code != 200:
        return "unconfirmed", detail
    if response.url.host != target.host:
        # CSP checks the redirect target too, so another host is not a match.
        return "unconfirmed", f"redirects to {response.url.host}"
    content_type = response.headers.get("content-type", "").split(";")[0].strip().lower()
    nosniff = response.headers.get("x-content-type-options", "").strip().lower() == "nosniff"
    is_script = "javascript" in content_type or "ecmascript" in content_type
    if not is_script and (nosniff or "html" in content_type):
        return (
            "unconfirmed",
            f"{detail}, {content_type or 'no content type'} is not run as a script",
        )
    if target.needs_marker and not re.search(rf"\b{MARKER}\b", body):
        return "unconfirmed", f"{detail}, callback not in the response"
    if not target.needs_marker and not is_script:
        return "unconfirmed", f"{detail}, {content_type or 'no content type'}"
    return "live", detail


def check(target: Target, client: httpx.Client) -> tuple[str, str]:
    try:
        with client.stream("GET", target.url) as response:
            body = b""
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) >= MAX_BODY:
                    break
            return classify(target, response, body.decode("utf-8", "replace"))
    except httpx.TransportError as exc:
        return "unreachable", type(exc).__name__
    except httpx.HTTPError as exc:
        return "unconfirmed", type(exc).__name__


def run(
    targets: list[Target], *, timeout: float, delay: float, concurrency: int
) -> dict[str, tuple[str, str]]:
    by_host: dict[str, list[Target]] = {}
    for target in targets:
        by_host.setdefault(target.host, []).append(target)

    with httpx.Client(timeout=timeout, follow_redirects=True) as client:

        def check_host(group: list[Target]) -> list[tuple[str, tuple[str, str]]]:
            out = []
            for i, target in enumerate(group):
                if i:
                    time.sleep(delay)
                out.append((target.key, check(target, client)))
            return out

        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            return dict(r for group in pool.map(check_host, by_host.values()) for r in group)


def merge(
    previous: dict, results: dict[str, tuple[str, str]], today: str, known: set[str] | None = None
) -> dict:
    """New contents for verification.json.

    Entries not checked this time are kept if they are in *known*, the keys in
    the database, and dropped otherwise.
    """
    merged = {k: v for k, v in previous.items() if k in (known or set())}
    for key, (status, _detail) in sorted(results.items()):
        verified = today if status == "live" else previous.get(key, {}).get("verified")
        merged[key] = {"checked": today, "status": status, "verified": verified}
    return dict(sorted(merged.items()))


def report(previous: dict, results: dict[str, tuple[str, str]], today: str) -> str:
    counts = {s: 0 for s in ("live", "unconfirmed", "unreachable")}
    for status, _ in results.values():
        counts[status] += 1
    lines = [
        f"# Bypass database check, {today}",
        "",
        f"{counts['live']} live, {counts['unconfirmed']} unconfirmed, "
        f"{counts['unreachable']} unreachable.",
        "",
    ]
    changed = [
        (key, previous[key]["status"], status)
        for key, (status, _) in sorted(results.items())
        if key in previous and previous[key]["status"] != status
    ]
    lines += ["## Changed since the recorded check", ""]
    lines += [f"- `{key}`: {old} → {new}" for key, old, new in changed] or ["None."]
    for status in ("unreachable", "unconfirmed"):
        lines += ["", f"## {status.capitalize()}", ""]
        rows = [f"- `{k}`: {detail}" for k, (s, detail) in sorted(results.items()) if s == status]
        lines += rows or ["None."]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--update", action="store_true", help="record results in verification.json")
    parser.add_argument(
        "--missing", action="store_true", help="only check entries with no recorded result"
    )
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument(
        "--delay", type=float, default=1.0, help="seconds between same-host requests"
    )
    parser.add_argument("--concurrency", type=int, default=8, help="hosts to check at once")
    args = parser.parse_args()

    previous = json.loads(VERIFICATION.read_text(encoding="utf-8")) if VERIFICATION.exists() else {}
    targets = build_targets()
    known = {t.key for t in targets}
    if args.missing:
        targets = [t for t in targets if t.key not in previous]
    results = run(targets, timeout=args.timeout, delay=args.delay, concurrency=args.concurrency)
    today = datetime.now(timezone.utc).date().isoformat()
    print(report(previous, results, today), end="")
    if args.update:
        merged = merge(previous, results, today, known)
        VERIFICATION.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
