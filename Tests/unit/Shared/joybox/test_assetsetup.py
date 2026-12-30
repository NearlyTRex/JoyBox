# Imports
import os
import pytest

# Local imports
from joybox import config
from joybox import assetsetup
from joybox import runoptions
from joybox import symlinks
from joybox import environment
from joybox import fileops
from joybox import pegasuslogos


###########################################################
# Assets
#
# Each pegasus asset directory is a symlink to the matching locker directory,
# which is created first when missing.
###########################################################

def asset_path(root, *levels):
    return os.path.join(str(root), *[str(level) for level in levels])


@pytest.fixture
def asset_dirs(monkeypatch, tmp_path):
    locker = tmp_path / "locker"
    pegasus = tmp_path / "pegasus"
    monkeypatch.setattr(environment, "get_locker_gaming_asset_dir",
        lambda *levels: asset_path(locker, *levels))
    monkeypatch.setattr(environment, "get_game_pegasus_metadata_asset_dir",
        lambda *levels: asset_path(pegasus, *levels))
    monkeypatch.setattr(pegasuslogos, "setup_logos", lambda **kwargs: True)
    return locker, pegasus


def every_asset_dir():
    for category in config.Category.members():
        for subcategory in config.subcategory_map[category]:
            for asset_type in config.AssetType.members():
                yield category, subcategory, asset_type


def test_assets_link_every_pegasus_dir_to_the_locker(asset_dirs, monkeypatch):
    locker, pegasus = asset_dirs
    links = []

    def create_symlink(src, dest, cwd, **kwargs):
        links.append((src, dest, cwd))
        return True

    monkeypatch.setattr(symlinks, "create_symlink", create_symlink)

    assert assetsetup.setup_assets() is True

    expected = list(every_asset_dir())
    assert len(links) == len(expected)
    category, subcategory, asset_type = expected[0]
    assert links[0] == (
        asset_path(locker, category, subcategory, asset_type),
        asset_path(pegasus, category, subcategory, asset_type),
        asset_path(pegasus, category, subcategory))
    assert os.path.isdir(asset_path(locker, category, subcategory, asset_type))


def test_assets_keep_an_existing_locker_dir(asset_dirs, monkeypatch):
    locker, _ = asset_dirs
    category, subcategory, asset_type = next(every_asset_dir())
    existing = asset_path(locker, category, subcategory, asset_type)
    os.makedirs(existing)
    keep = os.path.join(existing, "keep.png")
    with open(keep, "w", encoding = "utf-8"):
        pass
    made = []

    monkeypatch.setattr(symlinks, "create_symlink", lambda **kwargs: True)
    monkeypatch.setattr(fileops, "make_directory", lambda src, **kwargs: made.append(src))

    assetsetup.setup_assets()

    assert existing not in made
    assert os.path.exists(keep)


@pytest.mark.parametrize("created", [True, False])
def test_missing_logos_are_created_after_the_links(asset_dirs, monkeypatch, created):
    flags = runoptions.CallFlags(verbose = True)
    calls = []
    monkeypatch.setattr(symlinks, "create_symlink", lambda **kwargs: True)
    monkeypatch.setattr(pegasuslogos, "setup_logos", lambda **kwargs: calls.append(kwargs) or created)

    assert assetsetup.setup_assets(flags = flags) is created
    assert calls == [{"flags": flags}]


def test_assets_stop_at_the_first_failed_link(asset_dirs, monkeypatch):
    links = []

    def create_symlink(**kwargs):
        links.append(kwargs)
        return False

    monkeypatch.setattr(symlinks, "create_symlink", create_symlink)

    assert assetsetup.setup_assets(flags = runoptions.CallFlags(verbose = True, pretend_run = True, exit_on_failure = True)) is False
    assert len(links) == 1
    assert (links[0]["flags"].verbose, links[0]["flags"].pretend_run, links[0]["flags"].exit_on_failure) == (True, True, True)


def test_one_subcategory_links_each_asset_type(asset_dirs, monkeypatch):
    links = []

    def create_symlink(src, dest, cwd, **kwargs):
        links.append(dest)
        return True

    monkeypatch.setattr(symlinks, "create_symlink", create_symlink)
    category, subcategory, _ = next(every_asset_dir())

    assert assetsetup.link_subcategory_assets(category, subcategory) is True
    assert len(links) == len(config.AssetType.members())
