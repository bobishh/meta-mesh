import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


class TlaToolsTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name)
        self.cache = self.work / "cache"
        self.log = self.work / "requests"
        self.artifact = b"pinned TLC release bytes\n"
        self.pin = hashlib.sha256(self.artifact).hexdigest()
        scripts = Path(__file__).resolve().parent
        self.loader = self.work / "tla-tools.sh"
        if (scripts / self.loader.name).exists():
            self.loader.write_bytes((scripts / self.loader.name).read_bytes())
        (self.work / "tla-tools-pin.env").write_text(
            f"TOOLS_VERSION=1.8.0\nTOOLS_SHA256={self.pin}\n"
            "TOOLS_ASSET_URL=https://api.github.com/repos/tlaplus/tlaplus/releases/assets/123\n"
        )
        (self.work / "payload").write_bytes(self.artifact)
        fake_curl = self.work / "curl"
        fake_curl.write_text("""#!/bin/sh
output=
url=
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) shift; output=$1 ;;
    https://*) url=$1 ;;
  esac
  shift
done
printf '%s\\n' "$url" >> "$TLA_TEST_LOG"
case "$url" in
  https://api.github.com/*) exit 22 ;;
  https://github.com/tlaplus/tlaplus/releases/download/*)
    if [ "${TLA_TEST_CORRUPT:-}" ]; then printf invalid > "$output"; else cat "$TLA_TEST_PAYLOAD" > "$output"; fi ;;
  *) exit 1 ;;
esac
""")
        fake_curl.chmod(0o755)

    def run_loader(self, corrupt=False):
        env = dict(os.environ, XDG_CACHE_HOME=str(self.cache),
                   PATH=str(self.work) + os.pathsep + os.environ["PATH"],
                   TLA_TEST_LOG=str(self.log), TLA_TEST_PAYLOAD=str(self.work / "payload"))
        env.pop("GH_TOKEN", None)
        if corrupt:
            env["TLA_TEST_CORRUPT"] = "1"
        return subprocess.run(["sh", str(self.loader)], env=env, capture_output=True, text=True)

    def test_api_forbidden_falls_back_to_the_pinned_release_and_reuses_it(self):
        first = self.run_loader()
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(Path(first.stdout.strip()).read_bytes(), self.artifact)
        self.assertEqual(self.run_loader().stdout, first.stdout)
        self.assertEqual([url.split("/")[2] for url in self.log.read_text().splitlines()],
                         ["api.github.com", "github.com"])

    def test_checksum_mismatch_is_never_cached(self):
        result = self.run_loader(corrupt=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum mismatch", result.stderr)
        self.assertEqual(list(self.cache.rglob("*.jar")), [])


if __name__ == "__main__":
    unittest.main()
