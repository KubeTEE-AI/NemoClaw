# SPDX-License-Identifier: Apache-2.0
"""A stand-in for fabric-agent-ctl: `serve` runs the test agent, anything else reports itself."""

import os
import sys
from pathlib import Path

if sys.argv[1:2] == ["serve"]:
    agent = str(Path(os.environ["KT_TEST_AGENT"]))
    os.execv(sys.executable, [sys.executable, "-I", agent, os.environ["KT_TEST_REPORTS"]])
print("operation " + " ".join(sys.argv[1:]))
