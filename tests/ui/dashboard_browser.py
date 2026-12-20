"""Browser acceptance test using deterministic status fixtures.

The isolated Linux WireGuard tests exercise the actual dashboard/IPC server.
This test covers rendering, responsiveness, filtering, ping and lease expiry.
"""
import datetime
import json
import pathlib
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

from playwright.sync_api import sync_playwright, expect

ROOT = pathlib.Path(__file__).resolve().parents[2]
WEB = ROOT / "cmd" / "veyrnet" / "web"
OUT = ROOT / "release-evidence"
TOKEN = "fixture-token-not-a-credential"


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def lease(seconds):
    return (now() + datetime.timedelta(seconds=seconds)).isoformat()


peers = [
    {
        "id": str(i) * 32,
        "name": name,
        "ip": f"10.77.0.{i+2}",
        "path": path,
        "received_bytes": 34020283,
        "sent_bytes": 451168,
        "handshake": int(now().timestamp()) - 20,
        "heartbeat": int(now().timestamp()) - 10,
    }
    for i, (name, path) in enumerate(
        (("workstation", "direct"), ("backup", "relay"), ("lab", "offline"))
    )
]
state = {
    "node": "laptop",
    "controller": "connected",
    "authentication": "authenticated",
    "relay": "connected",
    "lease_until": lease(60),
    "ip": "10.77.0.1",
    "peers": peers,
}
pings = []


class Fixture(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=WEB, **kwargs)

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
        super().end_headers()

    def do_POST(self):
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            self.send_error(403)
            return
        if self.path == "/status":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(state).encode())
        elif self.path == "/ping":
            pings.append(self.headers.get("X-Peer"))
            self.send_response(204)
            self.end_headers()
        else:
            self.send_error(404)


def main():
    OUT.mkdir(exist_ok=True)
    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch()
                page = browser.new_page(locale="en-US", viewport={"width": 1440, "height": 900})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.goto(f"http://127.0.0.1:{server.server_port}/#{TOKEN}")
                expect(page.locator("#rows .grid")).to_have_count(3)
                expect(page.locator("#total")).to_have_text("3")
                expect(page.locator("#direct")).to_have_text("1")
                expect(page.locator("#relayed")).to_have_text("1")
                expect(page.locator("#offline")).to_have_text("1")
                assert "#" not in page.url
                page.screenshot(path=OUT / "dashboard-desktop.png", full_page=True)
                for width in (375, 320):
                    page.set_viewport_size({"width": width, "height": 900})
                    assert page.evaluate("document.documentElement.scrollWidth") == width
                    page.screenshot(path=OUT / f"dashboard-{width}.png", full_page=True)
                page.select_option("#language", "tr")
                expect(page.locator("h1")).to_have_text("Ağım")
                page.locator("#help").click()
                expect(page.locator("#guide")).to_be_visible()
                page.keyboard.press("Escape")
                expect(page.locator("#guide")).to_be_hidden()
                page.locator('[data-path="both"]').click()
                expect(page.locator("#rows .grid")).to_have_count(1)
                page.locator("#search").fill("missing")
                page.get_by_role("button", name="Filtreleri temizle").click()
                expect(page.locator("#rows .grid")).to_have_count(3)
                assert page.evaluate("document.documentElement.scrollWidth") == 320
                page.select_option("#language", "en")
                page.select_option("#filter", "relay")
                expect(page.locator("#rows .grid")).to_have_count(1)
                page.get_by_role("button", name="Ping backup").click()
                expect(page.locator("#toast")).to_have_text("Reply from backup")
                assert pings == ["1" * 32]
                page.locator("#search").fill("missing")
                expect(page.locator("#rows")).to_contain_text("No peers match")
                page.locator("#search").fill("BACKUP")
                expect(page.locator("#rows .grid")).to_have_count(1)
                state["lease_until"] = lease(-1)
                page.locator("#refresh").click()
                expect(page.locator("#lease")).to_have_text("Inactive")
                expect(page.locator("#ip")).to_be_disabled()
                expect(page.locator("#rows .grid")).to_have_count(0)
                assert not errors, errors
                browser.close()
        finally:
            server.shutdown()


if __name__ == "__main__":
    main()
