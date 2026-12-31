# Imports
import io
import json
import os
import pathlib

# Third-party imports
import pytest

# Local imports
from heroic_helpers import write_json
from joybox import config
from joybox import environment
from joybox import gamenaming
from joybox import runoptions
from joybox import stores
from joybox.collection import heroicgames
from joybox.heroic import app
from joybox.heroic import library


###########################################################
# Games in Heroic
#
# Heroic can only start a game from outside its stores, so each one is listed
# as an installed program: a client that has JoyBox install and launch it.
###########################################################

PUPPET_COMBO = config.Subcategory.COMPUTER_PUPPET_COMBO


@pytest.fixture
def home(tmp_path, heroic_dir, monkeypatch, isolated_settings):
    for field, folder in (("cache_dir", "Cache"), ("game_metadata_dir", "Metadata")):
        isolated_settings.set_value("UserData.Dirs", field, str(tmp_path / folder))
    isolated_settings.set_value("UserData.Share", "locker_local_mount_path", str(tmp_path / "Locker"))
    monkeypatch.setattr(app, "is_open", lambda: False)
    return tmp_path


def read_json(path):
    with open(path, encoding = "utf-8") as input_file:
        return json.load(input_file)


def add_games(subcategory, *names, playable = "Yes", files = ("Game.zip",), cover = True):
    platform = gamenaming.derive_game_platform_from_categories(subcategory)
    entries = []
    for name in names:
        json_file = environment.get_game_json_metadata_file(
            config.Supercategory.ROMS, config.Category.COMPUTER, subcategory, name)
        write_json(pathlib.Path(json_file), {"files": list(files)})
        entries.append("game: %s\nfile: %s.json\nx-playable: %s\n" % (name, name, playable))
        if cover:
            cover_file = environment.get_locker_gaming_asset_file(
                config.Category.COMPUTER, subcategory, name, config.AssetType.BOXFRONT)
            os.makedirs(os.path.dirname(cover_file), exist_ok = True)
            with open(cover_file, "w", encoding = "utf-8") as output_file:
                output_file.write("cover of " + name)
    metadata_file = environment.get_game_metadata_file(config.Category.COMPUTER, subcategory)
    os.makedirs(os.path.dirname(metadata_file), exist_ok = True)
    with open(metadata_file, "a", encoding = "utf-8") as output_file:
        if output_file.tell() == 0:
            output_file.write("collection: %s\nlaunch: x\n\n\n" % platform)
        output_file.write("\n\n".join(entries) + "\n\n")


def list_entries():
    return read_json(library.get_sideload_file())["games"]


def set_up():
    assert heroicgames.setup_heroic_library(no_preview = True) is True


###########################################################
# Games
###########################################################

def test_the_listed_store_platforms_are_those_whose_store_installs_games():
    installing = {
        store_class.SUBCATEGORY for store_class in stores.STORE_CLASSES
        if store_class.can_handle_installing(None)}

    assert set(heroicgames.STORE_INSTALLED_SUBCATEGORIES) == installing


def test_only_playable_games_with_files_are_listed(home):
    add_games(PUPPET_COMBO, "Murder House (USA)")
    add_games(PUPPET_COMBO, "Artbook (USA)", playable = "No")
    add_games(PUPPET_COMBO, "Lost Game (USA)", files = ())

    assert [game.title for game in heroicgames.list_heroic_games(PUPPET_COMBO)] == ["Murder House"]


###########################################################
# Setup
###########################################################

def test_a_game_is_listed_with_its_client_cover_and_category(home):
    add_games(PUPPET_COMBO, "Murder House (USA)")

    set_up()

    entry, = list_entries()
    client_file = entry["install"]["executable"]
    assert (entry["title"], entry["runner"], entry["is_installed"]) == ("Murder House", "sideload", True)
    assert os.path.basename(client_file) == entry["app_name"] + ".py"
    assert os.access(client_file, os.X_OK)
    assert entry["art_square"] == entry["art_cover"] == "file://%s/cover.jpg" % entry["folder_name"]
    with open("%s/cover.jpg" % entry["folder_name"], encoding = "utf-8") as input_file:
        assert input_file.read() == "cover of Murder House (USA)"
    assert read_json(library.get_store_file())["games"]["customCategories"] == {
        "Puppet Combo": [entry["app_name"] + "_sideload"]}


def test_a_game_without_a_cover_is_listed_without_one(home):
    add_games(PUPPET_COMBO, "Murder House (USA)", cover = False)

    set_up()

    entry, = list_entries()
    assert entry["art_square"] == ""
    assert os.listdir(entry["folder_name"]) == [entry["app_name"] + ".py"]


def test_what_the_user_has_in_heroic_is_kept(home):
    add_games(PUPPET_COMBO, "Murder House (USA)")
    write_json(pathlib.Path(library.get_sideload_file()), {"games": [{"app_name": "mine"}]})
    write_json(pathlib.Path(library.get_store_file()), {"theme": "dark", "games": {
        "recent": [1],
        "customCategories": {"Empty": [], "Gone": ["joybox-old_sideload"], "Puppet Combo": ["mine_sideload"]}}})

    set_up()

    entries = list_entries()
    state = read_json(library.get_store_file())
    assert [entry.get("app_name") for entry in entries][0] == "mine"
    assert len(entries) == 2
    assert (state["theme"], state["games"]["recent"]) == ("dark", [1])
    assert state["games"]["customCategories"] == {
        "Empty": [], "Puppet Combo": ["mine_sideload", entries[1]["app_name"] + "_sideload"]}


def test_a_game_no_longer_in_the_collection_is_dropped(home):
    add_games(PUPPET_COMBO, "Murder House (USA)", "Old Game (USA)")
    set_up()
    os.remove(environment.get_game_metadata_file(config.Category.COMPUTER, PUPPET_COMBO))
    add_games(PUPPET_COMBO, "Murder House (USA)")
    (home / "Games/Heroic/JoyBox/notes").mkdir()

    set_up()

    entry, = list_entries()
    assert sorted(os.listdir(library.get_library_dir())) == sorted([entry["app_name"], "notes"])


def test_an_unreadable_heroic_file_stops_it_rather_than_being_replaced(home):
    add_games(PUPPET_COMBO, "Murder House (USA)")
    library_file = library.get_sideload_file()
    write_json(pathlib.Path(library_file), {})
    with open(library_file, "w", encoding = "utf-8") as output_file:
        output_file.write("{broken")

    with pytest.raises(SystemExit):
        heroicgames.setup_heroic_library(no_preview = True)

    with open(library_file, encoding = "utf-8") as input_file:
        assert input_file.read() == "{broken"


def test_a_pretend_run_writes_nothing(home):
    add_games(PUPPET_COMBO, "Murder House (USA)")

    assert heroicgames.setup_heroic_library(no_preview = True, flags = runoptions.CallFlags(pretend_run = True)) is True

    assert not os.path.exists(library.get_library_dir())
    assert not os.path.exists(library.get_sideload_file())


def test_an_open_heroic_stops_it(home, monkeypatch):
    add_games(PUPPET_COMBO, "Murder House (USA)")
    monkeypatch.setattr(app, "is_open", lambda: True)

    assert heroicgames.setup_heroic_library(no_preview = True) is False


def test_a_heroic_that_was_never_opened_stops_it(home):
    os.rmdir(app.get_config_dir())

    assert heroicgames.setup_heroic_library(no_preview = True) is False


def test_no_games_at_all_does_not_empty_the_library(home):
    write_json(pathlib.Path(library.get_sideload_file()), {"games": [{"app_name": "joybox-a"}]})

    assert heroicgames.setup_heroic_library(no_preview = True) is False
    assert list_entries() == [{"app_name": "joybox-a"}]


@pytest.mark.parametrize("function", ["make_directory", "copy_file_or_directory", "mark_as_executable"])
def test_a_folder_that_cannot_be_written_leaves_the_library_alone(home, monkeypatch, function):
    add_games(PUPPET_COMBO, "Murder House (USA)")
    monkeypatch.setattr(library.fileops, function, lambda *args, **kwargs: False)

    assert heroicgames.setup_heroic_library(no_preview = True) is False
    assert not os.path.exists(library.get_sideload_file())


###########################################################
# Games uninstalled in Heroic
###########################################################

def install_locally(name):
    cache_dir = environment.get_cache_gaming_rom_dir(config.Category.COMPUTER, PUPPET_COMBO, name)
    os.makedirs(cache_dir)
    with open(os.path.join(cache_dir, "game.install"), "w", encoding = "utf-8") as output_file:
        output_file.write("x")
    return cache_dir


def uninstall_in_heroic(title):
    write_json(pathlib.Path(library.get_sideload_file()), {
        "games": [entry for entry in list_entries() if entry["title"] != title]})


def test_a_game_uninstalled_in_heroic_loses_its_files_and_is_listed_again(home, monkeypatch):
    previews = []
    monkeypatch.setattr(heroicgames.prompts, "confirm_preview",
        lambda no_preview, operation, details: previews.append(details) or True)
    add_games(PUPPET_COMBO, "Murder House (USA)", "Power Drill Massacre (USA)", "Never Installed (USA)")
    set_up()
    removed, kept = install_locally("Murder House (USA)"), install_locally("Power Drill Massacre (USA)")
    uninstall_in_heroic("Murder House")
    uninstall_in_heroic("Never Installed")

    set_up()

    assert previews[-1] == ["Remove the install of Murder House (USA)", "Add or update 3 Puppet Combo games"]
    assert (os.path.exists(removed), os.path.exists(kept)) == (False, True)
    assert len(list_entries()) == 3


def test_a_reset_heroic_uninstalls_nothing(home):
    add_games(PUPPET_COMBO, "Murder House (USA)")
    set_up()
    cache_dir = install_locally("Murder House (USA)")
    os.remove(library.get_sideload_file())

    set_up()

    assert os.path.exists(cache_dir)


@pytest.mark.parametrize("confirmed", [True, False])
def test_a_declined_or_failed_removal_changes_nothing(home, monkeypatch, confirmed):
    add_games(PUPPET_COMBO, "Murder House (USA)", "Power Drill Massacre (USA)")
    set_up()
    install_locally("Murder House (USA)")
    uninstall_in_heroic("Murder House")
    monkeypatch.setattr(heroicgames.prompts, "confirm_preview", lambda *args: confirmed)
    monkeypatch.setattr(heroicgames, "uninstall_local_game", lambda *args, **kwargs: False)

    assert heroicgames.setup_heroic_library() is False
    assert len(list_entries()) == 1


###########################################################
# Launching
###########################################################

@pytest.fixture
def launches(home, monkeypatch):
    launched = []
    monkeypatch.setattr(heroicgames, "launch_game_from_json",
        lambda json_file, **kwargs: launched.append((json_file, kwargs["locker_type"])))
    monkeypatch.setattr(library, "exit_when_closed", lambda request_stream: None)
    write_json(pathlib.Path(library.get_manifest_file()), {"joybox-a": "/games/A.json"})
    return launched


def test_the_requested_game_is_launched(launches):
    assert heroicgames.launch_heroic_requested_game(io.BytesIO(b"joybox-a\n"), config.LockerType.LOCAL) is True

    assert launches == [("/games/A.json", config.LockerType.LOCAL)]


@pytest.mark.parametrize("request_line", [b"joybox-b\n", b"/etc/passwd\n", b"\xff\n", b""])
def test_anything_but_a_listed_game_is_refused(launches, request_line):
    assert heroicgames.launch_heroic_requested_game(io.BytesIO(request_line)) is False

    assert launches == []
