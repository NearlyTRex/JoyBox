# Imports
import os

# Third-party imports
import pytest

# Local imports
from commandoptions_helpers import C_DRIVE_DERIVED, PROFILE_DERIVED, build


@pytest.mark.parametrize("accessor", PROFILE_DERIVED)
def test_a_profile_derived_path_sits_under_the_profile(accessor):
    options = build()
    options.set_prefix_user_profile_dir("/prefix/drive_c/users/deploy")

    assert getattr(options, accessor)().startswith("/prefix/drive_c/users/deploy")


@pytest.mark.parametrize("accessor", C_DRIVE_DERIVED)
def test_a_drive_derived_path_sits_under_the_c_drive(accessor):
    options = build()
    options.set_prefix_c_drive_real("/prefix/drive_c")

    assert getattr(options, accessor)().startswith("/prefix/drive_c")


def test_the_profile_derived_paths_are_distinct():
    options = build()
    options.set_prefix_user_profile_dir("/prefix/users/deploy")

    assert options.get_prefix_user_profile_gamedata_dir() != \
        options.get_prefix_user_profile_registry_dir()


def test_the_dos_drives_are_distinct():
    # C and D are separate mounts inside the dos tree.
    options = build()
    options.set_prefix_c_drive_real("/prefix/drive_c")

    assert options.get_prefix_dos_c_drive() != options.get_prefix_dos_d_drive()


def test_the_dos_drives_share_a_parent():
    options = build()
    options.set_prefix_c_drive_real("/prefix/drive_c")

    assert os.path.dirname(options.get_prefix_dos_c_drive()) == \
        os.path.dirname(options.get_prefix_dos_d_drive())


def test_the_scumm_directory_is_not_inside_the_dos_tree():
    options = build()
    options.set_prefix_c_drive_real("/prefix/drive_c")

    assert not options.get_prefix_scumm_dir().startswith(
        os.path.dirname(options.get_prefix_dos_c_drive()))


@pytest.mark.parametrize("accessor,setter", [
    ("has_valid_prefix_dos_c_drive", "set_prefix_c_drive_real"),
    ("has_valid_prefix_dos_d_drive", "set_prefix_c_drive_real"),
    ("has_valid_prefix_scumm_dir", "set_prefix_c_drive_real"),
])
def test_a_derived_path_is_only_valid_once_its_root_is_set(accessor, setter):
    options = build()
    assert getattr(options, accessor)() is False

    getattr(options, setter)("/prefix/drive_c")
    assert getattr(options, accessor)() is True


def test_the_virtual_c_drive_is_valid_once_set():
    options = build()
    assert options.has_valid_prefix_c_drive_virtual() is False

    options.set_prefix_c_drive_virtual("C:\\")
    assert options.has_valid_prefix_c_drive_virtual() is True


###########################################################
# Prefix working directory
#
# A prefix command starts inside the prefix's C drive, so the host working
# directory follows the prefix one once the drive exists.
###########################################################

def test_the_working_directory_follows_the_prefix_working_directory(tmp_path):
    (tmp_path / "Games" / "Doom").mkdir(parents = True)
    options = build(cwd = "/host/elsewhere")
    options.set_prefix_c_drive_real(str(tmp_path))
    options.set_prefix_cwd(os.path.join("Games", "Doom"))

    options.sync_cwd_to_prefix_cwd()

    assert options.get_cwd() == os.path.realpath(str(tmp_path / "Games" / "Doom"))


def test_the_working_directory_stays_without_a_prefix_working_directory(tmp_path):
    options = build(cwd = "/host/elsewhere")
    options.set_prefix_c_drive_real(str(tmp_path))

    options.sync_cwd_to_prefix_cwd()

    assert options.get_cwd() == "/host/elsewhere"


def test_the_working_directory_stays_until_the_c_drive_exists(tmp_path):
    options = build(cwd = "/host/elsewhere")
    options.set_prefix_c_drive_real(str(tmp_path / "not-created-yet"))
    options.set_prefix_cwd("Games")

    options.sync_cwd_to_prefix_cwd()

    assert options.get_cwd() == "/host/elsewhere"
