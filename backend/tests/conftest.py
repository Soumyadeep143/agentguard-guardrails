"""Test configuration: an authenticated client by default.

The API requires a key, so the suite presents one. Auth-specific tests build their own
client without a key or with a deliberately wrong one.
"""

import hashlib
import os
import sys

TEST_KEY = "ag_live_" + "0" * 40
ADMIN_KEY = "ag_live_" + "1" * 40

os.environ.setdefault("AUTH_MODE", "required")
os.environ.setdefault(
    "AGENTGUARD_API_KEYS",
    ",".join(
        [
            f"test:admin:{hashlib.sha256(TEST_KEY.encode()).hexdigest()}",
            f"admin:admin:{hashlib.sha256(ADMIN_KEY.encode()).hexdigest()}",
        ]
    ),
)
os.environ.setdefault("EVENTS_DB_PATH", "/tmp/agentguard-test-events.db")
os.environ.setdefault("FAIL_MODE", "closed")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
