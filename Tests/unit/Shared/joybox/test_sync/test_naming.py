# Third-party imports
import pytest

# Local imports
from joybox import config, sync
from sync_helpers import LOCATION, REMOTE, REMOTE_PATH, REMOTE_TYPE


###########################################################
# Remote naming
#
# An encrypted remote is the plain one with an "Enc" suffix, and a B2 bucket
# is named after the plain one - so a name stripped wrongly addresses the
# wrong bucket entirely.
###########################################################

def test_an_unencrypted_name_loses_the_suffix():
    assert sync.get_unencrypted_remote_name("HetznerEnc") == "Hetzner"


@pytest.mark.parametrize("name", ["Hetzner", "B2", "WebDAV"])
def test_an_already_unencrypted_name_is_unchanged(name):
    assert sync.get_unencrypted_remote_name(name) == name


def test_stripping_the_suffix_is_idempotent():
    once = sync.get_unencrypted_remote_name("HetznerEnc")

    assert sync.get_unencrypted_remote_name(once) == once == "Hetzner"


def test_a_name_containing_enc_is_not_stripped_mid_name():
    # Only a trailing suffix counts, or "Encrypted" would become "rypted".
    assert sync.get_unencrypted_remote_name("Encrypted") == "Encrypted"


###########################################################
# Connection paths
###########################################################

def test_a_standard_remote_path_is_name_and_path():
    assert sync.get_remote_connection_path(sync.Remote("Hetzner", config.RemoteType.SFTP, "/data")) == \
        "Hetzner:/data"


def test_a_b2_remote_path_inserts_the_bucket():
    # B2 addresses a bucket named after the unencrypted remote.
    built = sync.get_remote_connection_path(sync.Remote("MyRemoteEnc", config.RemoteType.B2, "/data"))

    assert built == "MyRemoteEnc:MyRemote/data"


def test_a_b2_bucket_uses_the_unencrypted_name():
    built = sync.get_remote_connection_path(sync.Remote("MyRemoteEnc", config.RemoteType.B2, "/data"))

    assert "MyRemote/" in built


###########################################################
# Connection paths
###########################################################

def test_a_remote_path_is_name_colon_path():
    built = sync.get_remote_connection_path(sync.Remote(REMOTE, REMOTE_TYPE, "/Gaming"))

    assert built.startswith(REMOTE + ":")


def test_a_b2_path_carries_its_bucket():
    # B2 addresses a bucket named after the unencrypted remote.
    built = sync.get_remote_connection_path(sync.Remote("hetznerEnc", config.RemoteType.B2, "/Gaming"))

    assert built == "hetznerEnc:hetzner/Gaming"


def test_a_non_b2_path_has_no_bucket():
    built = sync.get_remote_connection_path(
        sync.Remote("hetznerEnc", config.RemoteType.WEBDAV, "/Gaming"))

    assert built == "hetznerEnc:/Gaming"


def test_a_remote_raw_type_is_lowercase():
    assert sync.get_remote_raw_type(REMOTE_TYPE) == \
        sync.get_remote_raw_type(REMOTE_TYPE).lower()


###########################################################
# Remote paths
###########################################################

def test_a_remote_can_point_at_another_path():
    other = LOCATION.at("/Backup")

    assert (other.name, other.type, other.path) == (REMOTE, REMOTE_TYPE, "/Backup")
    assert LOCATION.path == REMOTE_PATH


def test_a_joined_remote_path_stays_under_the_first():
    assert LOCATION.join("Nintendo/Game.zip") == LOCATION.at(REMOTE_PATH + "/Nintendo/Game.zip")
