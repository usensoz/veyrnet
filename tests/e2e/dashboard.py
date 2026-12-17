"""Exercise the actual dashboard and its local agent in an isolated namespace."""
import http.client
import json
import subprocess
import sys
from urllib.parse import urlsplit


def verify(binary, state, expected_id, expected_ip):
    with subprocess.Popen(
        [binary, "dashboard", "--state", state], stdout=subprocess.PIPE, text=True
    ) as process:
        try:
            process.stdout.readline()
            url = urlsplit(process.stdout.readline().strip())
            assert url.hostname == "127.0.0.1" and len(url.fragment) == 64
            headers = {
                "Origin": "http://" + url.netloc,
                "Authorization": "Bearer " + url.fragment,
            }

            def request(method, path, fields, expected):
                client = http.client.HTTPConnection(url.hostname, url.port, timeout=8)
                try:
                    client.request(method, path, headers=fields)
                    response = client.getresponse()
                    assert response.status == expected, (path, response.status)
                    assert response.getheader("Cache-Control") == "no-store"
                    return response.read()
                finally:
                    client.close()

            assert b"VeyrNet" in request("GET", "/", {}, 200)
            request("POST", "/status", {}, 403)
            request("POST", "/down", headers, 404)
            status = json.loads(request("POST", "/status", headers, 200))
            assert not status.get("server")
            peer, = status["peers"]
            assert peer["id"] == expected_id and peer["ip"] == expected_ip
            assert not peer.get("public_key") and not peer.get("endpoint")
            request("POST", "/ping", {**headers, "X-Peer": expected_id}, 204)
            status = json.loads(request("POST", "/status", headers, 200))
            assert status["peers"][0]["reachability"] == "reachable"
        finally:
            process.terminate()


if __name__ == "__main__":
    verify(*sys.argv[1:])
