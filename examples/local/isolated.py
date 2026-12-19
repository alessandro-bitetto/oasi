"""Run one CommonJS computation in a disposable local Docker container."""

import json
import os
from pathlib import Path
import selectors
import shutil
import subprocess
import tempfile
import time
import uuid


IMAGE = "node:24-alpine"
MAX_OUTPUT = 16 * 1024
TIMEOUT = 5


def _endpoint(docker):
    if "DOCKER_HOST" in os.environ and not os.environ["DOCKER_HOST"].startswith("unix:///"):
        raise ValueError("A local Docker socket is required.")
    endpoint = subprocess.check_output(
        [docker, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
        text=True, timeout=5, stderr=subprocess.DEVNULL,
    ).strip()
    if not endpoint.startswith("unix:///") or not Path(endpoint[7:]).is_socket():
        raise ValueError("A local Docker socket is required.")
    return endpoint


def _exchange(process, data):
    # Pump both directions concurrently. A script may write before reading,
    # never read at all or emit unbounded data on either stream.
    deadline = time.monotonic() + TIMEOUT
    data = memoryview(data)
    output = {process.stdout: bytearray(), process.stderr: bytearray()}
    with selectors.DefaultSelector() as selector:
        for pipe in (*output, process.stdin):
            os.set_blocking(pipe.fileno(), False)
            event = selectors.EVENT_WRITE if pipe is process.stdin else selectors.EVENT_READ
            selector.register(pipe, event)
        while selector.get_map():
            events = selector.select(deadline - time.monotonic())
            if not events or time.monotonic() >= deadline:
                raise ValueError("Script timed out.")
            for key, event in events:
                pipe = key.fileobj
                if event == selectors.EVENT_WRITE:
                    try:
                        data = data[os.write(key.fd, data):]
                    except BrokenPipeError:
                        data = b""
                    if not data:
                        selector.unregister(pipe)
                        pipe.close()
                else:
                    chunk = os.read(key.fd, MAX_OUTPUT + 1)
                    if not chunk:
                        selector.unregister(pipe)
                        continue
                    output[pipe].extend(chunk)
                    if len(output[pipe]) > MAX_OUTPUT:
                        raise ValueError("Script exceeded the 16 KiB output limit.")
    if process.wait(timeout=deadline - time.monotonic()):
        raise ValueError("Script failed. Check CommonJS syntax and stdin handling.")
    try:
        return output[process.stdout].decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Script output must be UTF-8.") from None


def _run(cli, image, source, data):
    name = "oasi-" + uuid.uuid4().hex
    command = [
        *cli, "run", "--rm", "--name", name, "--pull=never", "--log-driver=none",
        "--network=none", "--ipc=none", "--read-only", "--no-healthcheck",
        "--user=65534:65534", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--pids-limit=24", "--cpus=0.5", "--memory=128m", "--memory-swap=128m",
        "--ulimit=nofile=64:64", "--ulimit=core=0:0", "--ulimit=fsize=0:0",
        "--ulimit=cpu=2:2", "--entrypoint=/usr/bin/env", "-i", image,
        "-i", "/usr/local/bin/node", "--max-old-space-size=48",
        "--input-type=commonjs", "--eval=" + (source or " "),
    ]
    with subprocess.Popen(command, env={"PATH": os.defpath}, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        try:
            return _exchange(process, data)
        finally:
            if process.poll() is None:
                # Killing the CLI alone would leave the script running.
                process.kill()
                subprocess.run([*cli, "rm", "-f", name], env={"PATH": os.defpath},
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)


def run_script(source: str, inputs: dict) -> str:
    """Supply JSON on stdin and return exactly the script's UTF-8 stdout."""
    if not isinstance(source, str) or "\0" in source or not isinstance(inputs, dict):
        raise ValueError("Expected CommonJS source and an input object.")
    try:
        data = json.dumps(inputs, allow_nan=False, separators=(",", ":")).encode()
        size = len(source.encode())
    except (TypeError, ValueError, RecursionError):
        raise ValueError("Invalid source or JSON inputs.") from None
    if size > 65536 or len(data) > 1048576:
        raise ValueError("Script or input exceeds the size limit.")
    docker = shutil.which("docker")
    if not docker:
        raise ValueError("Local Docker is required.")
    try:
        # Pin the local socket and use an empty CLI config to avoid inheriting
        # credentials, proxy variables or a later context switch.
        endpoint = _endpoint(docker)
        with tempfile.TemporaryDirectory() as config:
            cli = [docker, "--config", config, "--host", endpoint]
            image = subprocess.run(
                [*cli, "image", "inspect", IMAGE, "--format",
                 '{{if not (index .Config "Volumes")}}{{.Id}}{{end}}'],
                env={"PATH": os.defpath}, timeout=5, capture_output=True, text=True,
            )
            if image.returncode or not image.stdout.startswith("sha256:"):
                raise ValueError("A local node:24-alpine image without volumes is required.")
            return _run(cli, image.stdout.strip(), source, data)
    except (OSError, subprocess.SubprocessError):
        raise ValueError("Local Docker failed or timed out.") from None
