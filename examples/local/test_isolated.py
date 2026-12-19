"""Use OASI_TEST_DOCKER=1 to include the live local container tests."""

import os
import subprocess
import unittest
from unittest.mock import patch
import uuid

import isolated


class Boundaries(unittest.TestCase):
    def test_remote_endpoint_rejected_before_image_lookup(self):
        with patch.dict(os.environ, {"DOCKER_HOST": "tcp://example.invalid:2376"}), \
                patch.object(isolated.subprocess, "check_output") as inspect:
            with self.assertRaisesRegex(ValueError, "local Docker socket"):
                isolated._endpoint("docker")
            inspect.assert_not_called()
        with patch.dict(os.environ, {}, clear=True), \
                patch.object(isolated.subprocess, "check_output", return_value="ssh://example.invalid"):
            with self.assertRaisesRegex(ValueError, "local Docker socket"):
                isolated._endpoint("docker")

    def test_bad_arguments_rejected_before_docker(self):
        with patch.object(isolated.shutil, "which", side_effect=AssertionError):
            for source, inputs in (("x\0", {}), ("x" * 65537, {}), ("", []),
                                   ("", {"x": float("nan")}), ("", {"x": "a" * 1048576})):
                with self.assertRaises(ValueError):
                    isolated.run_script(source, inputs)


@unittest.skipUnless(os.environ.get("OASI_TEST_DOCKER") == "1", "local Docker opt-in")
class LocalDocker(unittest.TestCase):
    def test_real_json_stdin_and_exact_output(self):
        source = """
        const {text, values} = JSON.parse(require("node:fs").readFileSync(0, "utf8"))
        process.stdout.write(text + values.reduce((a,b) => a+b, 0) + "\\n ")
        """
        inputs = {"text": "Résumé 🏝️ ", "values": [2, 5], "padding": "p" * 100000}
        self.assertEqual(isolated.run_script(source, inputs), "Résumé 🏝️ 7\n ")
        self.assertEqual(isolated.run_script("void 0", {}), "")

    def test_canary_isolation(self):
        source = r"""
        const fs = require("node:fs"), assert = require("node:assert/strict")
        assert.deepEqual(Object.keys(process.env), [])
        assert.equal(process.getuid(), 65534)
        assert.equal(process.getgid(), 65534)
        assert.deepEqual(Object.keys(require("node:os").networkInterfaces()), ["lo"])
        assert(!fs.existsSync("/var/run/docker.sock"))
        assert.throws(() => fs.writeFileSync("/tmp/canary", "test"), {code:"EROFS"})
        const status = fs.readFileSync("/proc/self/status", "utf8")
        assert.match(status, /^CapEff:\s+0+$/m)
        assert.match(status, /^NoNewPrivs:\s+1$/m)
        console.log("isolated")
        """
        with patch.dict(os.environ, {"OASI_CANARY": "synthetic"}):
            self.assertEqual(isolated.run_script(source, {}), "isolated\n")

    def test_limits_and_sanitized_errors(self):
        self.assertEqual(isolated.run_script("process.stdout.write('x'.repeat(16384))", {}),
                         "x" * 16384)
        for source, expected in (
            ("process.stdout.write('x'.repeat(16385))", "output limit"),
            ("process.stderr.write('x'.repeat(16385))", "output limit"),
            ("throw Error('SECRET-CANARY')", "Script failed"),
            ("process.stdout.write(Buffer.from([255]))", "UTF-8"),
        ):
            with self.assertRaisesRegex(ValueError, expected) as caught:
                isolated.run_script(source, {})
            self.assertNotIn("SECRET-CANARY", str(caught.exception))

    def test_timeout_removes_container(self):
        identifier = uuid.uuid4()
        with patch.object(isolated.uuid, "uuid4", return_value=identifier), \
                patch.object(isolated, "TIMEOUT", 2):
            with self.assertRaisesRegex(ValueError, "timed out"):
                isolated.run_script("setTimeout(() => {}, 8000)", {})
        containers = subprocess.check_output(
            ["docker", "ps", "-aq", "--filter", "name=oasi-" + identifier.hex], timeout=5,
        )
        self.assertFalse(containers.strip())


if __name__ == "__main__":
    unittest.main()
