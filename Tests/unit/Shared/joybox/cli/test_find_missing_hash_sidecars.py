# Third-party imports
import pytest

# Local imports
from cli_helpers import CommandHarness, assert_entry_points
from joybox import cryption
from joybox import lockersync
from joybox import synclisting
from joybox import syncremotes
from joybox import synctransfers
from joybox import config
from joybox.cli import find_missing_hash_sidecars


###########################################################
# Failed listings
#
# A listing that failed is not an empty one: read as empty, a failed remote
# listing would report no gaps, and a failed sidecar read would report every
# file as missing.
###########################################################

class FakeLockerInfo:

    encrypted = False

    def __init__(self, locker_type = None):
        pass

    def get_name(self):
        return "hetzner"

    def get_type(self):
        return config.RemoteType.SFTP.val()

    def get_remote_path(self):
        return "/Locker"

    def is_encrypted(self):
        return self.encrypted

    def get_passphrase(self):
        return "example"


@pytest.fixture
def tool(monkeypatch, isolated_settings):
    harness = CommandHarness(monkeypatch, find_missing_hash_sidecars)
    harness.remote = {"Game.zip": {"hash": "aaaa"}}
    harness.sidecar = {"Game.zip": {"hash": "aaaa"}}
    harness.reported = []
    harness.dropped = []
    harness.can_drop = True
    harness.cleared = []
    tool_module = find_missing_hash_sidecars
    monkeypatch.setattr(tool_module.synctransfers.lockerinfo, "LockerInfo", FakeLockerInfo)
    monkeypatch.setattr(syncremotes, "is_remote_configured", lambda name, remote_type: True)
    monkeypatch.setattr(synclisting, "list_files_with_hashes", lambda **kwargs: harness.remote)
    monkeypatch.setattr(synctransfers, "list_files_with_hashes_from_sidecar", lambda remote, **kwargs: harness.sidecar)
    monkeypatch.setattr(tool_module.synctransfers.reports, "write_list_report", lambda items, **kwargs: harness.reported.extend(items))
    monkeypatch.setattr(synctransfers, "replace_hash_sidecar_entries",
        lambda remote, removed, entries, flags: harness.dropped.extend(removed) or harness.can_drop)
    monkeypatch.setattr(lockersync, "clear_locker_cache", lambda locker_type, **kwargs: harness.cleared.append(locker_type))
    return harness


def test_files_without_a_sidecar_entry_are_reported(tool):
    tool.remote = {"Game.zip": {"hash": "aaaa"}, "New.zip": {"hash": ""}}

    tool.run()

    assert tool.reported == ["New.zip"]


def test_an_encrypted_file_is_matched_by_the_real_name_the_sidecar_has(tool, monkeypatch):
    monkeypatch.setattr(FakeLockerInfo, "encrypted", True)
    known, unknown = cryption.generate_encrypted_path("Roms/Game.zip"), cryption.generate_encrypted_path("Roms/New.zip")
    tool.remote = {known: {}, unknown: {}}
    tool.sidecar = {"Roms/Game.zip": {}}

    tool.run()

    assert tool.reported == [unknown]


def test_a_failed_remote_listing_exits_with_an_error(tool):
    tool.remote = None

    assert tool.exit_code() != 0
    assert tool.errors == ["Could not list files on hetzner"]
    assert tool.reported == []


def test_a_failed_sidecar_read_exits_with_an_error(tool):
    tool.sidecar = None

    assert tool.exit_code() != 0
    assert tool.errors == ["Could not read the hash sidecar on hetzner"]
    assert tool.reported == []


def test_a_remote_without_a_sidecar_reports_every_file(tool):
    tool.sidecar = {}

    tool.run()

    assert tool.reported == ["Game.zip"]


def test_a_subtree_is_listed_but_looked_up_from_the_locker_root(tool, monkeypatch):
    listed = []
    monkeypatch.setattr(synclisting, "list_files_with_hashes",
        lambda **kwargs: listed.append(kwargs["remote"].path) or {"Game.zip": {}, "New.zip": {}})
    tool.sidecar = {"Gaming/Roms/Game.zip": {}}

    tool.run("--path", "Gaming/Roms")

    assert listed == ["/Locker/Gaming/Roms"]
    assert tool.reported == ["New.zip"]


def test_an_unconfigured_remote_stops_before_listing(tool, monkeypatch):
    monkeypatch.setattr(syncremotes, "is_remote_configured", lambda name, remote_type: False)

    assert tool.exit_code() != 0
    assert tool.errors == ["Remote 'hetzner' is not configured"]


def test_a_fully_covered_remote_reports_nothing(tool):
    tool.run()

    assert tool.reported == []
    assert tool.errors == []


###########################################################
# Entries whose files are gone
###########################################################

@pytest.fixture
def stale(tool):
    tool.sidecar = {"Game.zip": {}, "Deleted.zip": {}}
    return tool


def test_an_entry_without_a_file_is_reported_and_kept(stale):
    stale.run()

    assert stale.reported == ["Deleted.zip"]
    assert (stale.dropped, stale.cleared) == ([], [])


def test_entries_without_a_file_are_dropped_when_asked(stale):
    stale.run("--remove_stale")

    assert stale.dropped == ["Deleted.zip"]
    assert stale.cleared == [config.LockerType.HETZNER]


def test_entries_that_cannot_be_dropped_exit_with_an_error(stale):
    stale.can_drop = False

    assert stale.exit_code("--remove_stale") != 0
    assert stale.errors == ["Unable to drop the entries from the hash sidecar"]
    assert stale.cleared == []


def test_an_empty_listing_drops_nothing(stale):
    stale.remote = {}

    stale.run("--remove_stale")

    assert stale.errors == ["Nothing is stored at /Locker; leaving the hash sidecar alone"]
    assert (stale.dropped, stale.cleared) == ([], [])


def test_entry_points_run_main(monkeypatch):
    assert_entry_points(monkeypatch, find_missing_hash_sidecars)
