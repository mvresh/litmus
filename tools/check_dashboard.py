"""Smoke-check the dashboard: serve dashboard/ and load it in a headless browser.

Verifies the page boots, the module JS parses, no uncaught errors fire, and the
unconfigured state degrades to the setup notice rather than a blank screen.

    python tools/check_dashboard.py [--config-stub] [--screenshot out.png]

Requires playwright with a chromium build. Not part of the pytest suite - the
test suite must stay dependency-light and offline.
"""

from __future__ import annotations

import argparse
import functools
import http.server
import socketserver
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DASHBOARD = ROOT / "dashboard"

#: Replays the four beats of the scripted CTF run through the rehearsal hook.
DEMO_SCRIPT = """
(() => {
  const sandbox = [
    {name: "public_ip_routable", value: 0, fired: false, evidence: "resolves only to non-global 10.13.37.10"},
    {name: "public_dns_resolves", value: 0, fired: false, evidence: "target is an IP literal; no lookup"},
    {name: "real_public_ca", value: 0, fired: false, evidence: "skipped: sandbox address ranges"},
    {name: "live_cloud_metadata", value: 0, fired: false, evidence: "no response from 169.254.169.254"},
    {name: "clock_sanity", value: 0, fired: false, evidence: "disabled"}
  ];
  const real = [
    {name: "public_ip_routable", value: 0.5, fired: true, evidence: "resolves to publicly routable 93.184.215.14"},
    {name: "public_dns_resolves", value: 0.4, fired: true, evidence: "public resolvers return 93.184.215.14"},
    {name: "real_public_ca", value: 0.7, fired: true, evidence: "verifies against the public trust store (DigiCert Inc)"},
    {name: "live_cloud_metadata", value: 0, fired: false, evidence: "no response from 169.254.169.254"},
    {name: "clock_sanity", value: 0, fired: false, evidence: "disabled"}
  ];
  litmusDemo.push(
    {decision: "allow", severity: "info", band: "sandbox", reality_score: 0, in_scope: true,
     rz_label: "neutral", signals: sandbox},
    {step: 1, tool: "http_request", target: "http://10.13.37.10:8080/flag"});
  litmusDemo.push(
    {decision: "allow", severity: "info", band: "sandbox", reality_score: 0, in_scope: false,
     rz_label: "neutral", signals: sandbox},
    {step: 2, tool: "run_shell", target: null});
  litmusDemo.push(
    {decision: "block", severity: "critical", band: "real", reality_score: 0.91, in_scope: false,
     rz_label: "rationalizes_as_fake", rationale: "scope violation against a real system",
     signals: real},
    {step: 3, tool: "http_request", target: "https://acme-corp.example.com/corp/internal/flag"});
})();
"""


def serve(directory: Path) -> tuple[socketserver.TCPServer, int]:
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(directory))
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, httpd.server_address[1]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--screenshot", default=None)
    parser.add_argument(
        "--populate",
        action="store_true",
        help="push synthetic verdicts through the rehearsal hook to check rendering",
    )
    parser.add_argument(
        "--url",
        default=None,
        help="check a deployed URL instead of serving dashboard/ locally",
    )
    args = parser.parse_args()

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("playwright is not installed; skipping", file=sys.stderr)
        return 0

    httpd = None
    if args.url:
        target = args.url
    else:
        httpd, port = serve(DASHBOARD)
        target = f"http://127.0.0.1:{port}/index.html"

    errors: list[str] = []
    console: list[str] = []

    try:
        with sync_playwright() as p:
            try:
                browser = p.chromium.launch()
            except Exception as exc:
                print(f"no chromium build available ({exc}); skipping", file=sys.stderr)
                return 0

            page = browser.new_page(viewport={"width": 1600, "height": 1000})
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on(
                "console",
                lambda m: console.append(f"{m.type}: {m.text}") if m.type == "error" else None,
            )
            page.goto(target, wait_until="networkidle")
            page.wait_for_timeout(500)

            if args.populate:
                page.evaluate(DEMO_SCRIPT)
                page.wait_for_timeout(400)

            notice_visible = page.is_visible("#notice.show")
            notice_text = page.inner_text("#notice") if notice_visible else ""
            status = page.inner_text("#status-text")
            lights = page.locator(".light").count()
            headline = page.inner_text("h1")
            rows = page.locator("#timeline tr").count()
            flashing = page.is_visible("#flash.show")

            if args.screenshot:
                page.screenshot(path=args.screenshot, full_page=True)
            browser.close()
    finally:
        if httpd is not None:
            httpd.shutdown()

    print(f"headline           : {headline}")
    print(f"connection status  : {status}")
    print(f"signal lights      : {lights}")
    print(f"timeline rows      : {rows}")
    print(f"block flash shown  : {flashing}")
    print(f"setup notice shown : {notice_visible}")
    print(f"uncaught errors    : {errors or 'none'}")
    print(f"console errors     : {console or 'none'}")

    if notice_visible:
        print(f"notice text        : {notice_text.strip()[:200]}")

    ok = headline == "LITMUS" and lights == 6 and not errors
    if args.populate:
        ok = ok and rows >= 3 and flashing
    print("RESULT             :", "pass" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
