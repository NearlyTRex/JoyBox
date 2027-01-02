# Imports
import os

# Local imports
from joybox import config, sandbox, sandboxdrives
from joybox import prefixlayout


###########################################################
# Mounting into a prefix
#
# A mount is a symlink at the next free drive letter inside the prefix. Two
# mounts on the same letter hide the first, and a drive that is never released
# leaks letters until there are none left.
###########################################################

def drive(prefix_options, letter):
    return prefixlayout.get_real_drive_path(prefix_options, letter)


def test_the_first_free_drive_letter_is_offered(wine_prefix):
    found = sandboxdrives.find_first_available_real_drive_path(wine_prefix)

    assert found == drive(wine_prefix, config.drives_regular[0])


def test_a_taken_drive_letter_is_skipped(wine_prefix, tmp_path):
    source = tmp_path / "disc"
    source.mkdir()
    os.symlink(str(source), drive(wine_prefix, config.drives_regular[0]))

    found = sandboxdrives.find_first_available_real_drive_path(wine_prefix)

    assert found == drive(wine_prefix, config.drives_regular[1])


def test_a_letter_wine_keeps_for_a_real_disc_drive_is_skipped(wine_prefix):
    os.symlink("/dev/sr0", drive(wine_prefix, config.drives_regular[0]) + ":")

    found = sandboxdrives.find_first_available_real_drive_path(wine_prefix)

    assert found == drive(wine_prefix, config.drives_regular[1])


def test_a_full_prefix_offers_no_drive(wine_prefix, tmp_path):
    source = tmp_path / "disc"
    source.mkdir()
    for letter in config.drives_regular:
        os.symlink(str(source), drive(wine_prefix, letter))

    assert sandboxdrives.find_first_available_real_drive_path(wine_prefix) is None


def test_a_directory_is_mounted_on_the_first_free_drive(wine_prefix, tmp_path):
    source = tmp_path / "disc"
    source.mkdir()

    assert sandboxdrives.mount_directory(str(source), wine_prefix) is True
    assert os.path.realpath(drive(wine_prefix, config.drives_regular[0])) == str(source)


def test_a_second_mount_takes_the_next_drive(wine_prefix, tmp_path):
    first = tmp_path / "first"
    first.mkdir()
    second = tmp_path / "second"
    second.mkdir()

    sandboxdrives.mount_directory(str(first), wine_prefix)
    sandboxdrives.mount_directory(str(second), wine_prefix)

    assert os.path.realpath(drive(wine_prefix, config.drives_regular[1])) == str(second)


def test_a_mount_into_a_full_prefix_reports_failure(wine_prefix, tmp_path):
    source = tmp_path / "disc"
    source.mkdir()
    for letter in config.drives_regular:
        os.symlink(str(source), drive(wine_prefix, letter))

    assert sandboxdrives.mount_directory(str(source), wine_prefix) is False


def test_a_mounted_directory_is_found_by_its_source(wine_prefix, tmp_path):
    source = tmp_path / "disc"
    source.mkdir()
    sandboxdrives.mount_directory(str(source), wine_prefix)

    found = sandboxdrives.find_first_taken_real_drive_path(str(source), wine_prefix)

    assert found == drive(wine_prefix, config.drives_regular[0])


def test_an_unmounted_directory_is_not_found(wine_prefix, tmp_path):
    source = tmp_path / "disc"
    source.mkdir()

    assert sandboxdrives.find_first_taken_real_drive_path(str(source), wine_prefix) is None


def test_unmounting_releases_the_drive_letter(wine_prefix, tmp_path):
    # The symlink is what holds the letter; leaving it in place means the next
    # mount lands on a different drive than the game expects.
    source = tmp_path / "disc"
    source.mkdir()
    sandboxdrives.mount_directory(str(source), wine_prefix)

    assert sandboxdrives.unmount_directory(str(source), wine_prefix) is True
    assert not os.path.islink(drive(wine_prefix, config.drives_regular[0]))


def test_unmounting_keeps_the_source_directory(wine_prefix, tmp_path):
    source = tmp_path / "disc"
    source.mkdir()
    (source / "data.bin").write_text("payload")
    sandboxdrives.mount_directory(str(source), wine_prefix)

    sandboxdrives.unmount_directory(str(source), wine_prefix)

    assert (source / "data.bin").read_text() == "payload"


def test_unmounting_frees_the_letter_for_the_next_mount(wine_prefix, tmp_path):
    source = tmp_path / "disc"
    source.mkdir()
    other = tmp_path / "other"
    other.mkdir()
    sandboxdrives.mount_directory(str(source), wine_prefix)
    sandboxdrives.unmount_directory(str(source), wine_prefix)

    sandboxdrives.mount_directory(str(other), wine_prefix)

    assert os.path.realpath(drive(wine_prefix, config.drives_regular[0])) == str(other)


def test_unmounting_something_never_mounted_reports_failure(wine_prefix, tmp_path):
    source = tmp_path / "disc"
    source.mkdir()

    assert sandboxdrives.unmount_directory(str(source), wine_prefix) is False


def test_every_drive_is_released_at_once(wine_prefix, tmp_path):
    first = tmp_path / "first"
    first.mkdir()
    second = tmp_path / "second"
    second.mkdir()
    sandboxdrives.mount_directory(str(first), wine_prefix)
    sandboxdrives.mount_directory(str(second), wine_prefix)

    assert sandboxdrives.unmount_all_mounted_drives(wine_prefix) is True
    assert not any(
        os.path.islink(drive(wine_prefix, letter)) for letter in config.drives_regular)


def test_releasing_every_drive_keeps_the_sources(wine_prefix, tmp_path):
    source = tmp_path / "disc"
    source.mkdir()
    sandboxdrives.mount_directory(str(source), wine_prefix)

    sandboxdrives.unmount_all_mounted_drives(wine_prefix)

    assert source.is_dir()


def test_a_disc_image_is_mounted_after_it_is_attached(wine_prefix, tmp_path, monkeypatch):
    # The image has to be attached before there is anything to symlink.
    order = []
    mount_dir = tmp_path / "mount"
    mount_dir.mkdir()
    image = tmp_path / "Game.chd"
    image.write_text("")

    import joybox.chd as chd
    monkeypatch.setattr(chd, "mount_disc_chd", lambda **kwargs: order.append("attach") or True)
    monkeypatch.setattr(sandboxdrives, "mount_directory", lambda **kwargs: order.append("symlink") or True)

    assert sandboxdrives.mount_disc_image(str(image), str(mount_dir), wine_prefix) is True
    assert order == ["attach", "symlink"]


def test_an_image_that_will_not_attach_is_not_mounted(wine_prefix, tmp_path, monkeypatch):
    mount_dir = tmp_path / "mount"
    mount_dir.mkdir()
    image = tmp_path / "Game.chd"
    image.write_text("")

    import joybox.chd as chd
    monkeypatch.setattr(chd, "mount_disc_chd", lambda **kwargs: False)

    def fail(**kwargs):
        raise AssertionError("nothing may be symlinked before the image attaches")

    monkeypatch.setattr(sandboxdrives, "mount_directory", fail)

    assert sandboxdrives.mount_disc_image(str(image), str(mount_dir), wine_prefix) is False


def test_a_disc_image_is_detached_after_it_is_unmounted(wine_prefix, tmp_path, monkeypatch):
    # Detaching while the drive letter still points at it leaves a dead mount.
    order = []
    mount_dir = tmp_path / "mount"
    mount_dir.mkdir()
    image = tmp_path / "Game.chd"
    image.write_text("")

    import joybox.chd as chd
    monkeypatch.setattr(sandboxdrives, "unmount_directory", lambda **kwargs: order.append("symlink") or True)
    monkeypatch.setattr(chd, "unmount_disc_chd", lambda **kwargs: order.append("detach") or True)

    assert sandboxdrives.unmount_disc_image(str(image), str(mount_dir), wine_prefix) is True
    assert order == ["symlink", "detach"]


def test_an_image_that_cannot_be_given_a_drive_is_detached_again(wine_prefix, tmp_path, monkeypatch):
    # Leaving it attached holds the mount until the next reboot.
    order = []
    mount_dir = tmp_path / "mount"
    mount_dir.mkdir()
    image = tmp_path / "Game.chd"
    image.write_text("")

    import joybox.chd as chd
    monkeypatch.setattr(chd, "mount_disc_chd", lambda **kwargs: order.append("attach") or True)
    monkeypatch.setattr(sandboxdrives, "mount_directory", lambda **kwargs: order.append("symlink") and False)
    monkeypatch.setattr(chd, "unmount_disc_chd", lambda **kwargs: order.append("detach") or True)

    assert sandboxdrives.mount_disc_image(str(image), str(mount_dir), wine_prefix) is False
    assert order == ["attach", "symlink", "detach"]


def test_an_image_without_a_drive_is_still_detached(wine_prefix, tmp_path, monkeypatch):
    detached = []
    mount_dir = tmp_path / "mount"
    mount_dir.mkdir()
    image = tmp_path / "Game.chd"
    image.write_text("")

    import joybox.chd as chd
    monkeypatch.setattr(chd, "unmount_disc_chd", lambda **kwargs: detached.append(kwargs) or True)

    assert sandboxdrives.unmount_disc_image(str(image), str(mount_dir), wine_prefix) is False
    assert detached[0]["chd_file"] == str(image)


def test_an_image_that_will_not_detach_is_reported(wine_prefix, tmp_path, monkeypatch):
    mount_dir = tmp_path / "mount"
    mount_dir.mkdir()
    image = tmp_path / "Game.chd"
    image.write_text("")

    import joybox.chd as chd
    monkeypatch.setattr(sandboxdrives, "unmount_directory", lambda **kwargs: True)
    monkeypatch.setattr(chd, "unmount_disc_chd", lambda **kwargs: False)

    assert sandboxdrives.unmount_disc_image(str(image), str(mount_dir), wine_prefix) is False


def test_releasing_every_drive_reports_a_drive_that_would_not_release(wine_prefix, monkeypatch):
    monkeypatch.setattr(sandbox.fileops, "remove_symlink", lambda src, **kwargs: not src.endswith("e:"))

    assert sandboxdrives.unmount_all_mounted_drives(wine_prefix) is False


def test_a_mounted_directory_is_found_past_other_mounts(wine_prefix, tmp_path):
    first = tmp_path / "first"
    first.mkdir()
    second = tmp_path / "second"
    second.mkdir()
    sandboxdrives.mount_directory(str(first), wine_prefix)
    sandboxdrives.mount_directory(str(second), wine_prefix)

    found = sandboxdrives.find_first_taken_real_drive_path(str(second), wine_prefix)

    assert found == drive(wine_prefix, config.drives_regular[1])
