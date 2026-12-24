"""Test guards: a throwaway data folder, and no traffic off this computer.

The app keeps every file under <root>/data, worked out from each module's own
location. To keep real history, tokens and settings out of reach, the app
folder is copied to a temp folder and imported from there.
"""
from __future__ import annotations

import atexit
import os
import shutil
import socket
import sys
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
_SANDBOX = Path(tempfile.mkdtemp(prefix="tw-tests-")).resolve()
atexit.register(shutil.rmtree, _SANDBOX, ignore_errors=True)
shutil.copytree(
    REPO / "app", _SANDBOX / "app", ignore=shutil.ignore_patterns("__pycache__", "data")
)
APP_DIR = _SANDBOX / "app"
sys.path.insert(0, str(APP_DIR))
for _name in ("ABUSECH_AUTH_KEY", "TRAFFICWATCH_PORT", "IPINFO_TOKEN", "IPINFO_LITE_TOKEN"):
    os.environ.pop(_name, None)

# AI app files go in the user's home folder. Keep the real one out of reach.
os.environ["HOME"] = os.environ["USERPROFILE"] = str(_SANDBOX)

_LOCAL = {"127.0.0.1", "localhost", "::1"}
_real_connect = socket.socket.connect


def _guarded_connect(self, address):
    if isinstance(address, tuple) and address and address[0] not in _LOCAL:
        raise OSError(f"tests must not use the network (tried {address[0]})")
    return _real_connect(self, address)


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    monkeypatch.setattr(socket.socket, "connect", _guarded_connect)


@pytest.fixture(scope="session")
def tw():
    import app as tw_app

    assert Path(tw_app.__file__).resolve().is_relative_to(_SANDBOX)
    return tw_app
