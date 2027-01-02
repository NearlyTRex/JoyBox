# Imports
import io
import os
import pathlib
import shutil

# Third-party imports
import pytest

# Local imports
from file_helpers import write_files
from heroic_helpers import add_games, read_json, write_json
from joybox import config
from joybox import environment
from joybox import gameinfo
from joybox import runoptions
from joybox import stores
from joybox.collection import heroic
from joybox.heroic import app
from joybox.heroic import library


###########################################################
# Games in Heroic
#
# Heroic can only start a game from outside its stores, so each one is listed
# as an installed program: a client that has JoyBox install and launch it.
###########################################################

PUPPET_COMBO = config.Subcategory.COMPUTER_PUPPET_COMBO
BACKUP_DETAIL = "Back up the saves of games from Heroic's own stores when they are played"


def list_entries():
    return read_json(library.get_sideload_file())["games"]


def set_up():
    assert heroic.games.setup_heroic_library(no_preview = True) is True


###########################################################
# Games
###########################################################

def test_the_listed_store_platforms_are_those_whose_store_installs_games():
    installing = {
        store_class.SUBCATEGORY for store_class in stores.STORE_CLASSES
        if store_class.can_handle_installing(None)}

    assert set(heroic.games.STORE_INSTALLED_SUBCATEGORIES) == installing


def test_only_playable_games_with_files_are_listed(home):
    add_games(PUPPET_COMBO, "Murder House (USA)")
    add_games(PUPPET_COMBO, "Artbook (USA)", playable = "No")
    add_games(PUPPET_COMBO, "Lost Game (USA)", files = ())

    assert [game.title for game in heroic.games.list_heroic_games(PUPPET_COMBO)] == ["Murder House"]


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


def add_store_games(heroic_dir):
    for cache_file, key, names in (
        ("legendary_library.json", "library", ["e1"]), ("gog_library.json", "games", ["g2", "g1"]), ("nile_library.json", "library", [])):
        write_json(heroic_dir / "store_cache" / cache_file, {key: [
            {"app_name": name, "install": {"is_dlc": False}} for name in names] + [
            {"app_name": "dlc", "install": {"is_dlc": True}}]})


def test_each_stores_category_holds_its_own_games(home, heroic_dir):
    # Amazon lists nothing, as when signed out, so its category is left alone
    add_games(PUPPET_COMBO, "Murder House (USA)")
    add_store_games(heroic_dir)
    write_json(pathlib.Path(library.get_store_file()), {"games": {
        "customCategories": {
            "GOG": ["mine_sideload", "e1_legendary", "sold_gog", "g1_gog"], "Favourites": ["g1_gog", "sold_gog"],
            "Amazon Games": ["a1_nile"]}}})

    set_up()
    set_up()

    categories = read_json(library.get_store_file())["games"]["customCategories"]
    assert categories.pop("Puppet Combo")
    assert categories == {
        "GOG": ["mine_sideload", "g1_gog", "g2_gog"], "Favourites": ["g1_gog", "sold_gog"],
        "Epic Games": ["e1_legendary"], "Amazon Games": ["a1_nile"]}


def test_the_preview_counts_each_stores_games(home, heroic_dir, monkeypatch):
    previews = []
    monkeypatch.setattr(heroic.games.prompts, "confirm_preview",
        lambda no_preview, operation, details: previews.append(details))
    add_games(PUPPET_COMBO, "Murder House (USA)")
    add_store_games(heroic_dir)

    assert heroic.games.setup_heroic_library() is False
    assert previews == [[
        "Add or update 1 Puppet Combo games", "Put 1 games in the Epic Games category",
        "Put 2 games in the GOG category", BACKUP_DETAIL]]


def test_a_game_no_longer_in_the_collection_is_dropped(home):
    add_games(PUPPET_COMBO, "Murder House (USA)", "Old Game (USA)")
    set_up()
    os.remove(environment.get_game_metadata_file(config.Category.COMPUTER, PUPPET_COMBO))
    add_games(PUPPET_COMBO, "Murder House (USA)")
    (home / "Games/Heroic/JoyBox/notes").mkdir()

    set_up()

    entry, = list_entries()
    assert sorted(os.listdir(library.get_library_dir())) == sorted([entry["app_name"], "notes", "stores"])


def test_an_unreadable_heroic_file_stops_it_rather_than_being_replaced(home):
    add_games(PUPPET_COMBO, "Murder House (USA)")
    library_file = library.get_sideload_file()
    write_json(pathlib.Path(library_file), {})
    with open(library_file, "w", encoding = "utf-8") as output_file:
        output_file.write("{broken")

    with pytest.raises(SystemExit):
        heroic.games.setup_heroic_library(no_preview = True)

    with open(library_file, encoding = "utf-8") as input_file:
        assert input_file.read() == "{broken"


def test_a_pretend_run_writes_nothing(home):
    add_games(PUPPET_COMBO, "Murder House (USA)")

    assert heroic.games.setup_heroic_library(no_preview = True, flags = runoptions.CallFlags(pretend_run = True)) is True

    assert not os.path.exists(library.get_library_dir())
    assert not os.path.exists(library.get_sideload_file())


def test_an_open_heroic_stops_it(home, monkeypatch):
    add_games(PUPPET_COMBO, "Murder House (USA)")
    monkeypatch.setattr(app, "is_open", lambda: True)

    assert heroic.games.setup_heroic_library(no_preview = True) is False


def test_a_heroic_that_was_never_opened_stops_it(home):
    shutil.rmtree(app.get_config_dir())

    assert heroic.games.setup_heroic_library(no_preview = True) is False


def test_no_games_at_all_does_not_empty_the_library(home):
    write_json(pathlib.Path(library.get_sideload_file()), {"games": [{"app_name": "joybox-a"}]})

    assert heroic.games.setup_heroic_library(no_preview = True) is False
    assert list_entries() == [{"app_name": "joybox-a"}]


@pytest.mark.parametrize("function", ["make_directory", "copy_file_or_directory", "mark_as_executable"])
def test_a_folder_that_cannot_be_written_leaves_the_library_alone(home, monkeypatch, function):
    add_games(PUPPET_COMBO, "Murder House (USA)")
    monkeypatch.setattr(library.fileops, function, lambda *args, **kwargs: False)

    assert heroic.games.setup_heroic_library(no_preview = True) is False
    assert not os.path.exists(library.get_sideload_file())


###########################################################
# Games uninstalled in Heroic
###########################################################

# Record the game as installed in Heroic, with a file; its folder
def install_in_heroic(name):
    managed_game = library.read_manifest()[library.create_game_id(PUPPET_COMBO, name)]
    write_files(pathlib.Path(managed_game.get_install_dir()), "Game.exe")
    library.set_game_installed(managed_game, True)
    return managed_game.get_install_dir()


def uninstall_in_heroic(title):
    write_json(pathlib.Path(library.get_sideload_file()), {
        "games": [entry for entry in list_entries() if entry["title"] != title]})


def test_a_game_uninstalled_in_heroic_loses_its_files_and_is_listed_again(home, monkeypatch):
    previews = []
    monkeypatch.setattr(heroic.games.prompts, "confirm_preview",
        lambda no_preview, operation, details: previews.append(details) or True)
    add_games(PUPPET_COMBO, "Murder House (USA)", "Power Drill Massacre (USA)", "Never Installed (USA)")
    set_up()
    removed, kept = install_in_heroic("Murder House (USA)"), install_in_heroic("Power Drill Massacre (USA)")
    uninstall_in_heroic("Murder House")
    uninstall_in_heroic("Never Installed")

    set_up()

    assert previews[-1] == ["Remove the install of Murder House (USA)", "Add or update 3 Puppet Combo games", BACKUP_DETAIL]
    assert (os.path.exists(removed), os.path.exists(kept)) == (False, True)
    assert len(list_entries()) == 3


def test_a_reset_heroic_uninstalls_nothing(home):
    add_games(PUPPET_COMBO, "Murder House (USA)")
    set_up()
    install_dir = install_in_heroic("Murder House (USA)")
    os.remove(library.get_sideload_file())

    set_up()

    assert os.path.exists(install_dir)


@pytest.mark.parametrize("confirmed", [True, False])
def test_a_declined_or_failed_removal_changes_nothing(home, monkeypatch, confirmed):
    add_games(PUPPET_COMBO, "Murder House (USA)", "Power Drill Massacre (USA)")
    set_up()
    install_in_heroic("Murder House (USA)")
    uninstall_in_heroic("Murder House")
    monkeypatch.setattr(heroic.games.prompts, "confirm_preview", lambda *args: confirmed)
    monkeypatch.setattr(heroic.games, "uninstall_game", lambda *args, **kwargs: False)

    assert heroic.games.setup_heroic_library() is False
    assert len(list_entries()) == 1


###########################################################
# Launching
###########################################################

@pytest.mark.parametrize("request_line", [b"joybox-b before\n", b"/etc/passwd\n", b"\xff\n", b""])
def test_anything_but_a_listed_game_is_refused(home, monkeypatch, request_line):
    monkeypatch.setattr(library, "exit_when_closed", lambda request_stream: None)
    monkeypatch.setattr(heroic.games, "install_heroic_game", lambda *args, **kwargs: pytest.fail("installed"))
    library.write_manifest([library.ManagedGame("joybox-a", "/games/A.json", "A")])

    assert heroic.games.launch_heroic_requested_game(io.BytesIO(request_line)) is False


LAUNCH_ONE = {"disc": {"launch": [{"cwd": config.TOKEN_HDD_MAIN_ROOT + "/Game", "exe": "play.exe"}]}}


# Send what the client sends for the game at a stage
def request(game_info, stage, **kwargs):
    game_id = library.find_managed_game(game_info).game_id
    return heroic.games.launch_heroic_requested_game(
        io.BytesIO(("%s %s\n" % (game_id, stage)).encode()), config.LockerType.LOCAL, **kwargs)


# A disc game in Heroic whose installer makes C:\\Game with its program in it
@pytest.fixture
def disc_game(add_heroic_game, fake_proton, monkeypatch):
    monkeypatch.setattr(library, "exit_when_closed", lambda request_stream: None)
    fake_proton.on_run = lambda drive_dir, args: write_files(drive_dir / "Game", "play.exe") or 0
    return add_heroic_game(LAUNCH_ONE)


def test_a_game_is_installed_before_heroic_runs_its_program(disc_game):
    assert request(disc_game, "before") is True

    entry, = list_entries()
    managed_game = library.find_managed_game(disc_game)
    assert entry["install"]["platform"] == "windows"
    assert entry["install"]["executable"].endswith("/Prefixes/A Game/pfx/drive_c/Game/play.exe")
    assert os.path.isfile(entry["install"]["executable"])
    assert os.path.isfile(managed_game.get_install_dir() + "/Game/play.exe")


def test_setting_up_again_keeps_an_installed_games_program(disc_game):
    request(disc_game, "before")
    before = list_entries()

    set_up()

    assert list_entries() == before


def test_a_save_made_in_heroic_comes_back_after_a_reinstall(disc_game, fake_proton):
    request(disc_game, "before")
    managed_game = library.find_managed_game(disc_game)
    save_file = pathlib.Path(managed_game.get_prefix_dir()) / "pfx/drive_c/users/steamuser/Documents/save.txt"
    write_files(save_file.parent, save_file.name)

    assert request(disc_game, "after") is True
    assert heroic.games.uninstall_game(disc_game) is True
    assert not save_file.exists()
    assert list_entries()[0]["install"]["platform"] == "linux"
    assert request(disc_game, "before") is True

    assert save_file.read_text() == "save.txt"


def test_a_pretend_request_leaves_heroic_running_the_client(disc_game):
    assert request(disc_game, "before", flags = runoptions.CallFlags(pretend_run = True)) is True

    assert list_entries()[0]["install"]["platform"] == "linux"


def test_a_game_that_is_not_ready_is_not_run(disc_game):
    assert request(disc_game, "play") is False


def test_a_program_that_is_not_there_says_so(disc_game, fake_proton, popups):
    fake_proton.on_run = lambda drive_dir, args: write_files(drive_dir / "Game", "other.exe") or 0

    with pytest.raises(SystemExit):
        request(disc_game, "before")

    assert popups == ["Program not found"]
    assert list_entries()[0]["install"]["platform"] == "linux"


@pytest.mark.parametrize("module, function, result", [
    (library, "set_game_program", False), (heroic.games, "install_heroic_game", False),
    (heroic.games, "restore_heroic_game_save", False), (gameinfo.GameInfo, "select_store_launch_program", None)])
def test_a_step_that_fails_stops_the_game_getting_ready(disc_game, monkeypatch, module, function, result):
    monkeypatch.setattr(module, function, lambda *args, **kwargs: result)

    assert request(disc_game, "before") is False
    assert list_entries()[0]["install"]["platform"] == "linux"


###########################################################
# Settings in Heroic
###########################################################

def test_a_games_settings_carry_its_scripts_prefix_and_launch_needs(add_heroic_game):
    game_info = add_heroic_game({"disc": {"launch": [
        {"exe": "a.exe", "args": ["-w", "two words"], "overrides": ["ddraw=n,b", "dinput=n"]}]}})

    managed_game = library.find_managed_game(game_info)
    settings = read_json(app.get_game_settings_file(managed_game.game_id))[managed_game.game_id]
    assert settings == {
        "winePrefix": managed_game.get_prefix_dir(),
        "beforeLaunchScriptPath": managed_game.get_client_file(),
        "afterLaunchScriptPath": managed_game.get_client_file(),
        "enviromentOptions": [{"key": "WINEDLLOVERRIDES", "value": "ddraw=n,b;dinput=n"}],
        "launcherArgs": "-w 'two words'"}


def test_settings_the_user_changed_in_heroic_are_kept(add_heroic_game):
    game_info = add_heroic_game()
    managed_game = library.find_managed_game(game_info)
    settings_file = pathlib.Path(app.get_game_settings_file(managed_game.game_id))
    contents = read_json(settings_file)
    contents[managed_game.game_id].update(winePrefix = "/mine", showFps = True)
    write_json(settings_file, contents)

    set_up()

    assert read_json(settings_file) == contents


def test_an_override_given_as_text_is_used_as_is():
    program = heroic.games.computer.Program({config.PROGRAM_KEY_OVERRIDES: "ddraw=n"})

    assert heroic.games.build_heroic_settings([program]) == {
        "enviromentOptions": [{"key": "WINEDLLOVERRIDES", "value": "ddraw=n"}]}


@pytest.mark.parametrize("key, arguments", [
    (config.PROGRAM_KEY_IS_DOS, r"-fastlaunch -conf '..\dosbox.conf' -conf '..\dosbox_game.conf'"),
    (config.PROGRAM_KEY_IS_SCUMM,
        r"'--config=..\scummvm.ini' '--path=..\Scumm' '--savepath=..\Saves' --fullscreen --auto-detect")])
def test_a_game_in_an_emulator_has_heroic_start_the_emulator(add_heroic_game, key, arguments):
    game_info = add_heroic_game({"disc": {"launch": [{"exe": "a.exe", "args": ["/x"], key: True}]}})

    game_id = library.find_managed_game(game_info).game_id
    assert read_json(app.get_game_settings_file(game_id))[game_id]["launcherArgs"] == arguments


def test_settings_that_cannot_be_written_leave_the_library_alone(home, monkeypatch):
    add_games(PUPPET_COMBO, "Murder House (USA)")
    monkeypatch.setattr(library, "write_game_settings", lambda *args, **kwargs: False)

    assert heroic.games.setup_heroic_library(no_preview = True) is False
    assert not os.path.exists(library.get_sideload_file())
