"""Exercise the synthetic draft-01 Playground over a private loopback connection."""
from collections import Counter
from http.client import HTTPConnection
from itertools import product
import json
from pathlib import Path
import subprocess
import sys
from urllib.parse import urlparse


def check(ok, *detail):
    if not ok:
        raise AssertionError(detail)


def request(port, body=None, expected=200):
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        if body is None:
            conn.request("GET", "/api/examples")
        else:
            conn.request("POST", "/api/run", json.dumps(body), {
                "Origin": f"http://127.0.0.1:{port}",
                "Content-Type": "application/json",
            })
        response = conn.getresponse()
        view = json.load(response)
        check(response.status == expected, body, response.status, view)
        if expected != 200:
            check("error" in view, view)
        return view
    finally:
        conn.close()


SAMPLES = {
    "getInstance.status": {"status": "ready"},
    "getInstance.engine": {"engine": "PostgreSQL-16"},
    "getAvailability.available": {"available": True},
}


def run(port, read, mode, case):
    choice = read["choice"]
    view = request(port, dict(op="start", goal=read["description"],
                              model=False, mode=mode, test=case))
    req = view["request"]
    check(req["integration"]["capability"] == choice, req)
    required = req["integration"]["method"]["requires"]
    check(len(required) == 1 and required[0]["constraints"] == {"field": read["field"]}, req)

    def step(action, status=200):
        return request(port, dict(op="step", id=req["id"], action=action), status)

    def blocked():
        check(not view["live"] and view["result"] is None, view)
        step("read", 400)

    sequence = ["pending"]
    if mode != "policy":
        blocked()
        view = step("approve")
    if mode == "policy" and choice != "getInstance.status":
        sequence.append("denied")
        outcome = "denied"
    else:
        sequence.extend(["approved", "provisioning"])
        if mode == "manual":
            blocked()
            view = step("apply")
            if case != "failure":
                blocked()
                # Observe the actual simulated installation before verification.
                expected = dict(required[0])
                if case == "broader":
                    del expected["constraints"]
                check(view["installed"] == [expected], view)
                view = step("verify")
        if case == "exact":
            sequence.extend(["verified", "granted"])
            if mode == "manual":
                blocked()
                view = step("issue")
            outcome = "granted"
        else:
            sequence.append("failed")
            outcome = case

    decisions = view["decisions"]
    check([d["status"] for d in decisions] == sequence, view)
    check(all(("grant" in d) == (d["status"] == "granted") for d in decisions), view)
    if outcome in ("broader", "failure"):
        expected_reason = {
            "broader": "Effective permissions differ from the approved scope.",
            "failure": "The installer has no IAM delegation.",
        }[outcome]
        check(decisions[-1]["reason"] == expected_reason, view)
    check(view["result"] is None, view)
    if outcome == "granted":
        check(view["live"] and decisions[-1]["grant"]["permissions"] == required, view)
        check(step("read")["result"] == SAMPLES[choice], choice)
        view = step("revoke")
        check(view["revoked"] and not view["installed"], view)
        blocked()
    else:
        check(not view["installed"], view)
        blocked()
    return outcome


def matrix(port):
    reads = request(port)["options"]
    check(len(reads) == 3 and {r["choice"] for r in reads} == set(SAMPLES), reads)
    print("mode granted broader failure denied")
    for mode in ("manual", "delegated", "policy"):
        counts = Counter(run(port, r, mode, case) for r, case in
                         product(reads, ("exact", "broader", "failure")))
        print(mode, *(counts[k] for k in ("granted", "broader", "failure", "denied")))


if __name__ == "__main__":
    default = Path(__file__).resolve().parents[1] / "target/debug/oasi-playground"
    binary = Path(sys.argv[1]) if len(sys.argv) > 1 else default
    with subprocess.Popen([str(binary), "--port", "0"], stdout=subprocess.PIPE,
                          text=True) as server:
        try:
            url = urlparse(server.stdout.readline().split()[3])
            check(url.hostname == "127.0.0.1" and url.port, url)
            matrix(url.port)
        finally:
            server.terminate()
