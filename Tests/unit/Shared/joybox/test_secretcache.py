# Imports
from unittest import mock

# Third-party imports
import pytest

# Local imports
from joybox import secretcache
from secret_helpers import load_secretcache


###########################################################
# Secrets kept between runs
#
# A stand-in for the kernel's keyring, so the tests never touch the real one.
###########################################################

REFERENCE = "op://Private/JoyBox/locker_passphrase"


class FakeKeyring:

    # Keys by number, each with the keyring it is in, its type, name, contents and time limit
    def __init__(self):
        self.keys = {}
        self.failing = set()

    def add_key(self, kind, name, data, size, keyring):
        if kind in self.failing:
            return -1
        number = self.keyctl_search(keyring, kind, name, 0)
        number = number if number > 0 else len(self.keys) + 1
        self.keys[number] = {"in": keyring, "kind": kind, "name": name, "data": data, "seconds": None}
        return number

    def keyctl_search(self, keyring, kind, name, dest):
        found = [number for number, key in self.keys.items() if (key["in"], key["kind"], key["name"]) == (keyring, kind, name)]
        return found[0] if found else -1

    def keyctl_read(self, number, buffer, size):
        if "read" in self.failing:
            return -1
        buffer.raw = self.keys[number]["data"]
        return len(self.keys[number]["data"])

    def keyctl_set_timeout(self, number, seconds):
        self.keys[number]["seconds"] = seconds
        return -1 if "timeout" in self.failing else 0

    def keyctl_setperm(self, number, permissions):
        return -1 if "permissions" in self.failing else 0

    def keyctl_clear(self, keyring):
        self.keys = {number: key for number, key in self.keys.items() if key["in"] != keyring}
        return -1 if "clear" in self.failing else 0

    def keyctl_revoke(self, number):
        del self.keys[number]
        return 0


@pytest.fixture
def keyring(monkeypatch):
    fake = FakeKeyring()
    monkeypatch.setattr(secretcache, "get_library", lambda: fake)
    return fake


def held_secrets(keyring):
    return [key for key in keyring.keys.values() if key["kind"] == b"user"]


def test_a_kept_secret_is_read_back_and_has_a_time_limit(keyring):
    assert secretcache.keep_secret(REFERENCE, "pässword", 60) is True

    assert secretcache.read_secret(REFERENCE) == "pässword"
    assert secretcache.read_secret(REFERENCE + "2") is None
    assert [key["seconds"] for key in held_secrets(keyring)] == [60]


def test_a_secret_is_not_named_after_its_reference(keyring):
    secretcache.keep_secret(REFERENCE, "x", 60)

    assert b"passphrase" not in held_secrets(keyring)[0]["name"]


@pytest.mark.parametrize("failing", ["timeout", "permissions"])
def test_a_secret_that_cannot_be_limited_is_dropped(keyring, failing):
    secretcache.keep_secret(REFERENCE + "2", "x", 60)
    keyring.failing.add(failing)

    assert secretcache.keep_secret(REFERENCE, "x", 60) is False
    assert len(held_secrets(keyring)) == 1


@pytest.mark.parametrize("failing", [b"keyring", b"user", "permissions"])
def test_a_full_or_closed_keyring_keeps_nothing(keyring, failing):
    keyring.failing.add(failing)

    assert secretcache.keep_secret(REFERENCE, "x", 60) is False
    assert held_secrets(keyring) == []


@pytest.mark.parametrize("value, seconds", [("x", 0), ("x" * (secretcache.MAX_SECRET_BYTES + 1), 60)])
def test_a_secret_with_no_time_or_too_long_is_not_kept(keyring, value, seconds):
    assert secretcache.keep_secret(REFERENCE, value, seconds) is False
    assert keyring.keys == {}


def test_a_secret_that_cannot_be_read_is_missing(keyring):
    assert secretcache.read_secret(REFERENCE) is None

    secretcache.keep_secret(REFERENCE, "x", 60)
    keyring.failing.add("read")
    assert secretcache.read_secret(REFERENCE) is None


def test_forgetting_drops_every_secret(keyring):
    assert secretcache.forget_secrets() is True

    secretcache.keep_secret(REFERENCE, "x", 60)
    assert secretcache.forget_secrets() is True
    assert secretcache.read_secret(REFERENCE) is None

    keyring.failing.add("clear")
    assert secretcache.forget_secrets() is False


def load_library(monkeypatch, is_linux, load):
    module = load_secretcache()
    monkeypatch.setattr(module.platform_info, "is_linux_platform", lambda: is_linux)
    monkeypatch.setattr(module.ctypes, "CDLL", load)
    return module.get_library()


def test_the_keyring_library_is_loaded_with_its_types(monkeypatch):
    library = load_library(monkeypatch, True, mock.MagicMock())

    assert library is not None
    assert len(library.add_key.argtypes) == 5


@pytest.mark.parametrize("is_linux", [True, False])
def test_a_system_without_the_library_has_no_keyring(monkeypatch, is_linux):
    assert load_library(monkeypatch, is_linux, mock.Mock(side_effect = OSError("missing"))) is None


def test_without_a_keyring_nothing_is_kept(monkeypatch):
    monkeypatch.setattr(secretcache, "get_library", lambda: None)

    assert secretcache.keep_secret(REFERENCE, "x", 60) is False
    assert secretcache.read_secret(REFERENCE) is None
    assert secretcache.forget_secrets() is True
