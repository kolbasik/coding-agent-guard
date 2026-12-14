"""For every test module that runs the guard in this process: learned values in memory and the guard's state
folders in a throwaway one, so no test reaches the user's keychain, opens a keychain dialog or writes under ~/.claude.
A module takes it with `setUpModule = isolated_store.isolate` and `tearDownModule = isolated_store.restore`."""
import os
import shutil
import tempfile
from unittest import mock

import guard
import keychain


class FakeKeychain:
    """The learned-value store in memory."""

    def __init__(self):
        self.items = {}

    def read_item(self, service, account, keychain=None):
        return self.items.get((service, account))

    def write_item(self, service, account, value, keychain=None):
        self.items[(service, account)] = value

    def delete_item(self, service, account, keychain=None):
        self.items.pop((service, account), None)


STORE = FakeKeychain()
_ACTIVE = []   # the throwaway folder, then each patch started


def isolate():
    """Patch the store and the state folders for one module; a patch that fails to start undoes the rest."""
    state = tempfile.mkdtemp(prefix="guard-test-")
    _ACTIVE[:] = [state]
    try:
        for patch in (mock.patch.object(guard, "LEARNED", os.path.join(state, "learned")),
                      mock.patch.object(guard, "OUTSIDE_WRITES", os.path.join(state, "outside-writes")),
                      mock.patch.multiple(keychain, read_item=STORE.read_item, write_item=STORE.write_item,
                                          delete_item=STORE.delete_item)):
            patch.start()
            _ACTIVE.append(patch)
    except Exception:
        restore()
        raise


def restore():
    """Undo isolate(): stop its patches and remove its folder."""
    for patch in reversed(_ACTIVE[1:]):
        patch.stop()
    if _ACTIVE:
        shutil.rmtree(_ACTIVE[0], ignore_errors=True)
    _ACTIVE.clear()
