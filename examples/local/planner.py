"""Run a fresh Codex planner with no attached terminal or project access."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


PROFILE = Path(__file__).with_name("planner.sb")
DISABLED = ("shell_tool unified_exec multi_agent apps plugins browser_use computer_use "
            "in_app_browser image_generation view_image hooks shell_snapshot").split()


def sandbox(work, cli, auth):
    return ["/usr/bin/sandbox-exec", "-D", f"WORK={work}", "-D", f"CLI={cli}",
            "-D", f"AUTH={auth}", "-f", str(PROFILE.resolve()), str(cli)]


def ask(prompt):
    cli = shutil.which("codex")
    auth = Path.home() / ".codex/auth.json"
    if not cli or not auth.is_file():
        raise ValueError("This Mac trial needs a signed-in Codex CLI with file-based login.")
    with tempfile.TemporaryDirectory(prefix="oasi-agent-") as directory:
        root = Path(directory).resolve()
        for sub in ("cli", "work", "temp"):
            (root / sub).mkdir(mode=0o700)
        # Let the CLI read its existing login without copying credentials, user
        # configuration, skills or global project instructions into the trial.
        (root / "cli/auth.json").symlink_to(auth)
        env = dict(HOME=str(root), CODEX_HOME=str(root / "cli"), TMPDIR=str(root / "temp"),
                   LANG="en_US.UTF-8", PATH=os.defpath)
        cmd = sandbox(root, Path(cli).resolve(), auth)
        cmd += ["exec", "--ephemeral", "--ignore-user-config", "--skip-git-repo-check",
                "-s", "read-only", "--json", "-c", 'web_search="disabled"',
                "-c", 'shell_environment_policy.inherit="none"']
        for feature in DISABLED:
            cmd.extend(["--disable", feature])
        result = subprocess.run(cmd + ["-"], cwd=root / "work", env=env, input=prompt.encode(),
                                start_new_session=True, capture_output=True, timeout=150)
        if result.returncode:
            raise ValueError("Isolated Codex failed. Check CLI login and connectivity. No fallback.")
        answer = None
        for line in result.stdout.splitlines():
            event = json.loads(line)
            item = event.get("item", {})
            if item and item.get("type") not in ("agent_message", "reasoning", "error"):
                raise ValueError("Unexpected planner tool activity. No response accepted.")
            if (event["type"] == "item.completed" and item.get("type") == "agent_message"
                    and item.get("phase") != "commentary"):
                answer = item["text"]
        if not answer or len(answer.encode()) > 262144:
            raise ValueError("Missing or oversized Codex reply.")
        return answer
