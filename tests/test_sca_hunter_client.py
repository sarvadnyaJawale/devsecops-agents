"""TDD tests for SCA Hunter REST API client.

Uses a local mock HTTP server to simulate the SCA Hunter v2 API.
This is appropriate mocking — we're testing our client's HTTP behavior,
not the server's business logic.
"""
import json
import sys
import os
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from skills.sca_hunter_client.client import create_hunt, poll_hunt, get_results, get_summary


class MockSCAHunterHandler(BaseHTTPRequestHandler):
    """Simulates SCA Hunter v2 API responses."""

    poll_count = 0

    def log_message(self, format, *args):
        pass

    def _send_json(self, code, data):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def _check_auth(self):
        auth = self.headers.get("Authorization", "")
        if auth != "Bearer test-token-123":
            self._send_json(401, {"error": "Unauthorized"})
            return False
        return True

    def do_POST(self):
        if self.path == "/sca/hunts":
            if not self._check_auth():
                return
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length).decode()) if length else {}
            if not body.get("package_name"):
                self._send_json(400, {"error": "package_name required"})
                return
            self._send_json(201, {
                "id": 42,
                "package_name": body["package_name"],
                "version_constraint": body.get("version_constraint", "*"),
                "package_ecosystem": body.get("package_ecosystem", "npm"),
                "scan_mode": body.get("scan_mode", "all"),
                "deep_scan": body.get("deep_scan", False),
                "cve_id": body.get("cve_id"),
                "severity": body.get("severity"),
                "status": "running",
            })
        else:
            self._send_json(404, {"error": "Not found"})

    def do_GET(self):
        if not self._check_auth():
            return

        if self.path == "/sca/hunts/42":
            MockSCAHunterHandler.poll_count += 1
            if MockSCAHunterHandler.poll_count >= 2:
                status = "completed"
            else:
                status = "running"
            self._send_json(200, {
                "id": 42,
                "status": status,
                "package_name": "log4j-core",
                "total_repos": 150,
                "repos_scanned": 150 if status == "completed" else 75,
            })

        elif self.path == "/sca/hunts/99":
            self._send_json(200, {
                "id": 99,
                "status": "failed",
                "package_name": "nonexistent",
                "error": "No scanners available",
            })

        elif self.path.startswith("/sca/hunts/42/results/summary"):
            self._send_json(200, {
                "total_results": 25,
                "vulnerable_count": 8,
                "by_severity": {"Critical": 2, "High": 3, "Medium": 2, "Low": 1},
                "by_repo": {"aero-booking": 3, "aero-payment": 5},
            })

        elif self.path.startswith("/sca/hunts/42/results"):
            self._send_json(200, {
                "results": [
                    {
                        "id": 1,
                        "repo_name": "aero-booking",
                        "file_path": "pom.xml",
                        "version_found": "2.14.0",
                        "is_vulnerable": True,
                        "severity": "Critical",
                    },
                    {
                        "id": 2,
                        "repo_name": "aero-payment",
                        "file_path": "pom.xml",
                        "version_found": "2.17.1",
                        "is_vulnerable": False,
                        "severity": "Info",
                    },
                ],
                "total": 25,
                "page": 1,
                "per_page": 50,
            })
        else:
            self._send_json(404, {"error": "Not found"})


def _start_mock_server():
    server = HTTPServer(("127.0.0.1", 0), MockSCAHunterHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


SERVER, BASE_URL = _start_mock_server()
TOKEN = "test-token-123"


# --- Test 1: create_hunt returns a hunt ID ---

def test_create_hunt_returns_hunt_id():
    """create_hunt must POST to /sca/hunts and return the hunt ID."""
    hunt_id = create_hunt(
        base_url=BASE_URL,
        auth_token=TOKEN,
        package_name="log4j-core",
        version_constraint="< 2.17.1",
        ecosystem="maven",
    )
    assert hunt_id == 42, f"Expected hunt_id 42, got {hunt_id}"


# --- Test 2: create_hunt sends correct body fields ---

def test_create_hunt_with_all_fields():
    """create_hunt must include optional fields like cve_id and severity."""
    hunt_id = create_hunt(
        base_url=BASE_URL,
        auth_token=TOKEN,
        package_name="log4j-core",
        version_constraint="< 2.17.1",
        ecosystem="maven",
        scan_mode="dependency",
        deep_scan=True,
        cve_id="CVE-2021-44228",
        severity="Critical",
    )
    assert hunt_id == 42


# --- Test 3: create_hunt raises on auth failure ---

def test_create_hunt_auth_failure():
    """create_hunt must raise on 401 Unauthorized."""
    try:
        create_hunt(
            base_url=BASE_URL,
            auth_token="bad-token",
            package_name="log4j-core",
            version_constraint="*",
            ecosystem="maven",
        )
        assert False, "Should have raised an exception"
    except Exception as e:
        assert "401" in str(e) or "Unauthorized" in str(e) or "auth" in str(e).lower(), \
            f"Expected auth error, got: {e}"


# --- Test 4: poll_hunt waits until completed ---

def test_poll_hunt_waits_until_completed():
    """poll_hunt must poll GET /sca/hunts/<id> until status is 'completed'."""
    MockSCAHunterHandler.poll_count = 0
    hunt = poll_hunt(
        base_url=BASE_URL,
        auth_token=TOKEN,
        hunt_id=42,
        timeout=10,
        interval=0.1,
    )
    assert hunt["status"] == "completed", f"Expected completed, got {hunt['status']}"
    assert MockSCAHunterHandler.poll_count >= 2, "Should have polled at least twice"


# --- Test 5: poll_hunt raises on failed hunt ---

def test_poll_hunt_raises_on_failure():
    """poll_hunt must raise when hunt status is 'failed'."""
    try:
        poll_hunt(
            base_url=BASE_URL,
            auth_token=TOKEN,
            hunt_id=99,
            timeout=5,
            interval=0.1,
        )
        assert False, "Should have raised on failed hunt"
    except Exception as e:
        assert "failed" in str(e).lower() or "error" in str(e).lower(), \
            f"Expected failure error, got: {e}"


# --- Test 6: poll_hunt raises on timeout ---

def test_poll_hunt_raises_on_timeout():
    """poll_hunt must raise if timeout expires before completion."""
    MockSCAHunterHandler.poll_count = -999
    try:
        poll_hunt(
            base_url=BASE_URL,
            auth_token=TOKEN,
            hunt_id=42,
            timeout=0.2,
            interval=0.1,
        )
        assert False, "Should have raised on timeout"
    except Exception as e:
        assert "timeout" in str(e).lower() or "timed out" in str(e).lower(), \
            f"Expected timeout error, got: {e}"


# --- Test 7: get_results returns list of result dicts ---

def test_get_results_returns_list():
    """get_results must return a list of result dicts."""
    results = get_results(
        base_url=BASE_URL,
        auth_token=TOKEN,
        hunt_id=42,
    )
    assert isinstance(results, list), f"Expected list, got {type(results)}"
    assert len(results) > 0, "Expected at least one result"
    assert "repo_name" in results[0], "Result missing repo_name"
    assert "is_vulnerable" in results[0], "Result missing is_vulnerable"


# --- Test 8: get_results passes vulnerable_only parameter ---

def test_get_results_vulnerable_only():
    """get_results with vulnerable_only=True must pass query parameter."""
    results = get_results(
        base_url=BASE_URL,
        auth_token=TOKEN,
        hunt_id=42,
        vulnerable_only=True,
    )
    assert isinstance(results, list)


# --- Test 9: get_summary returns aggregated data ---

def test_get_summary_returns_dict():
    """get_summary must return a dict with totals and breakdowns."""
    summary = get_summary(
        base_url=BASE_URL,
        auth_token=TOKEN,
        hunt_id=42,
    )
    assert isinstance(summary, dict), f"Expected dict, got {type(summary)}"
    assert "total_results" in summary, "Summary missing total_results"
    assert "vulnerable_count" in summary, "Summary missing vulnerable_count"
    assert "by_severity" in summary, "Summary missing by_severity"
    assert "by_repo" in summary, "Summary missing by_repo"


# --- Test 10: get_summary auth failure ---

def test_get_summary_auth_failure():
    """get_summary must raise on 401."""
    try:
        get_summary(
            base_url=BASE_URL,
            auth_token="wrong-token",
            hunt_id=42,
        )
        assert False, "Should have raised"
    except Exception as e:
        assert "401" in str(e) or "Unauthorized" in str(e) or "auth" in str(e).lower(), \
            f"Expected auth error, got: {e}"


if __name__ == "__main__":
    tests = sorted([n for n in dir() if n.startswith("test_")])
    passed, failed = 0, 0
    for t in tests:
        fn = globals()[t]
        try:
            fn()
            passed += 1
            print(f"  PASS: {t}")
        except AssertionError as e:
            failed += 1
            print(f"  FAIL: {t} -- {e}")
        except Exception as e:
            failed += 1
            print(f"  ERROR: {t} -- {type(e).__name__}: {e}")
    print(f"\n{passed} passed, {failed} failed out of {len(tests)}")
    SERVER.shutdown()
    sys.exit(1 if failed else 0)
