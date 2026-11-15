"""只验证未渲染模板拒绝，不允许网络命令或主机安装。"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "legacy-v3/installer/scripts/node.sh"


class TemplateTests(unittest.TestCase):
    def invoke(self, *args):
        with tempfile.TemporaryDirectory() as empty_path:
            env = dict(os.environ, PATH=empty_path)
            return subprocess.run(["/bin/bash", str(SCRIPT), *args], env=env,
                                  capture_output=True, text=True, timeout=5)

    def test_missing_ticket_rejected(self):
        self.assertEqual(self.invoke().returncode, 2)

    def test_template_rejected_before_host_commands(self):
        result = self.invoke("--ticket", "fake-not-a-secret")
        self.assertEqual(result.returncode, 2)
        self.assertIn("未生成的模板", result.stderr)

    def test_state_override_rejected(self):
        self.assertEqual(self.invoke("--state-dir", "/tmp/not-used").returncode, 2)

    def test_empty_ticket_rejected(self):
        self.assertEqual(self.invoke("--ticket").returncode, 2)
