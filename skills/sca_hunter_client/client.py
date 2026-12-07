"""SCA Hunter v2 REST API client.

Wraps the existing SCA Hunter endpoints so the CVE Response Agent
can programmatically trigger scans and retrieve results.
"""
import json
import time
import urllib.request
import urllib.error


class SCAHunterError(Exception):
    pass


def _request(method, url, auth_token, body=None, timeout=15):
    headers = {
        "Authorization": f"Bearer {auth_token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    data = json.dumps(body).encode() if body else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        raise SCAHunterError(f"HTTP {e.code}: {e.reason}") from e
    except urllib.error.URLError as e:
        raise SCAHunterError(f"Connection error: {e.reason}") from e


def create_hunt(base_url, auth_token, package_name, version_constraint,
                ecosystem, scan_mode="all", deep_scan=False,
                cve_id=None, severity=None):
    body = {
        "package_name": package_name,
        "version_constraint": version_constraint,
        "package_ecosystem": ecosystem,
        "scan_mode": scan_mode,
        "deep_scan": deep_scan,
    }
    if cve_id is not None:
        body["cve_id"] = cve_id
    if severity is not None:
        body["severity"] = severity
    url = f"{base_url.rstrip('/')}/sca/hunts"
    result = _request("POST", url, auth_token, body=body)
    return result["id"]


def poll_hunt(base_url, auth_token, hunt_id, timeout=300, interval=5):
    url = f"{base_url.rstrip('/')}/sca/hunts/{hunt_id}"
    deadline = time.monotonic() + timeout
    while True:
        result = _request("GET", url, auth_token)
        status = result.get("status")
        if status == "completed":
            return result
        if status == "failed":
            error_msg = result.get("error", "Hunt failed")
            raise SCAHunterError(f"Hunt {hunt_id} failed: {error_msg}")
        if time.monotonic() >= deadline:
            raise SCAHunterError(f"Hunt {hunt_id} timed out after {timeout}s")
        time.sleep(interval)


def get_results(base_url, auth_token, hunt_id, vulnerable_only=False,
                page=1, per_page=50):
    params = f"page={page}&per_page={per_page}"
    if vulnerable_only:
        params += "&vulnerable_only=true"
    url = f"{base_url.rstrip('/')}/sca/hunts/{hunt_id}/results?{params}"
    result = _request("GET", url, auth_token)
    return result.get("results", [])


def get_summary(base_url, auth_token, hunt_id):
    url = f"{base_url.rstrip('/')}/sca/hunts/{hunt_id}/results/summary"
    return _request("GET", url, auth_token)
