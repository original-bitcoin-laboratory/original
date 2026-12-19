#!/usr/bin/env python3
"""Exercise the VM sealing preflight with a stub VBoxManage."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parent / 'vm' / 'create_vms.sh'
VMS = ('b-irc', 'b-node-1', 'b-node-2')


@unittest.skipUnless(os.name == 'posix' and shutil.which('bash'), 'requires Bash on Unix')
class SealTests(unittest.TestCase):
    def run_seal(self, final_state):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / 'calls'
            stub = root / 'VBoxManage'
            stub.write_text(
                """#!/bin/sh
set -eu
printf '%s\\n' "$*" >> "$CALL_LOG"
case "$1" in
  showvminfo)
    state=poweroff
    if [ "$2" = b-node-2 ]; then state=$FINAL_STATE; fi
    case "$state" in
      unreadable) printf 'cannot read VM settings\\n' >&2; exit 1 ;;
      missing) ;;
      *) printf 'VMState="%s"\\r\\n' "$state" ;;
    esac
    printf 'nic2="intnet"\\r\\nintnet2="obl-b"\\r\\n'
    ;;
  modifyvm) ;;
  *) exit 99 ;;
esac
""",
                encoding='utf-8',
            )
            stub.chmod(0o755)
            result = subprocess.run(
                ['bash', str(SCRIPT), 'seal'],
                env={**os.environ, 'VBOXMANAGE': str(stub), 'CALL_LOG': str(log), 'FINAL_STATE': final_state},
                capture_output=True,
                text=True,
                timeout=15,
            )
            return result, log.read_text(encoding='utf-8').splitlines()

    def test_seal_leaves_every_adapter_alone_until_all_guests_are_powered_off(self):
        for state in ('running', 'paused', 'saved', 'missing', 'unreadable'):
            with self.subTest(state=state):
                result, calls = self.run_seal(state)
                self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
                self.assertIn('b-node-2', result.stderr)
                self.assertEqual(calls, ['showvminfo %s --machinereadable' % vm for vm in VMS])

    def test_seal_changes_only_the_nat_adapters_after_preflight(self):
        result, calls = self.run_seal('poweroff')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        queries = ['showvminfo %s --machinereadable' % vm for vm in VMS]
        self.assertEqual(calls, queries + ['modifyvm %s --nic1 none' % vm for vm in VMS] + queries)


if __name__ == '__main__':
    unittest.main()
