"""Verify the draft-01 broker and project search against the published matrix."""
from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def search(root):
    project = runpy.run_path(str(ROOT / "examples/local/project.py"))
    inspect = project["discovery"]
    files = root / "sources"
    files.mkdir()
    (files / "z.md").write_bytes(b"needle\n" * 51)
    for i in range(4):
        (files / f"{i}.md").write_bytes(b"\xff" * (2 * 1024 * 1024))
    for label in ("budget", "hits"):
        if label == "hits":
            (files / "0.md").unlink()
        reply = inspect(files, "search", {"text": "needle"})
        data = reply if isinstance(reply, dict) else {"result": reply, "limits": []}
        yield label, f"{len(data['result'].splitlines())} hits, " + (", ".join(data["limits"]) or "unmarked")


def measure():
    output = subprocess.check_output(
        ["cargo", "test", "--offline", "--locked", "--quiet", "-p", "oasi-cli", "--example", "broker",
         "--", "--exact", "baseline::matrix", "--nocapture"], cwd=ROOT, text=True)
    rows = dict(line.split(" ", 2)[1:] for line in output.splitlines() if line.startswith("CASE "))
    with TemporaryDirectory() as tmp:
        rows.update(search(Path(tmp)))
    return rows


if __name__ == "__main__":
    recorded = {}
    for line in (HERE / "baseline.md").read_text(encoding="utf-8").splitlines():
        if line.startswith("| ") and not line.startswith(("| Case ", "| ---")):
            case, _, result = map(str.strip, line.strip("|").split("|"))
            recorded[case] = result
    measured = measure()
    if not recorded or measured != recorded:
        raise SystemExit(f"Unexpected baseline observations: {measured}")
    print(f"{len(measured)} baseline checks matched.")
