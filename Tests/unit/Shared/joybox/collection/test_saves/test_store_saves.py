# Imports
import os
import shutil

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import runoptions
from joybox import storebase
from joybox.collection import savepaths
from joybox.collection import saves
from joybox import filebulk
from file_helpers import tree
from file_helpers import write_files


###########################################################
# Store game saves
#
# A store game records its save locations as tokenized paths. Exporting
# resolves them on this machine, gathers what exists and packs it; importing
# save paths reads the packed archives back into tokenized paths.
###########################################################

PROFILE = config.TOKEN_USER_PROFILE_DIR
INSTALL = config.TOKEN_STORE_INSTALL_DIR


class FakeStore:

    def __init__(self, profile_dirs, install_dirs):
        self.translation_map = {
            config.TOKEN_USER_REGISTRY_DIR: [],
            config.TOKEN_USER_PUBLIC_DIR: ["C:\\Users\\Public"],
            PROFILE: profile_dirs,
            INSTALL: install_dirs}
        self.asked = []
        self.installed_game_dirs = {}
        self.install_dir = install_dirs[0]
        self.handles_launching = False
        self.restore_dirs = {}

    def get_install_identifier_key(self):
        return "appid"

    def get_installed_game_dir(self, identifier):
        return self.installed_game_dirs.get(identifier)

    def can_handle_launching(self):
        return self.handles_launching

    def get_save_restore_dirs(self, identifier, cloud_saves = None):
        self.asked.append(cloud_saves)
        return self.restore_dirs if identifier == "1145360" else {}

    def get_install_dir(self):
        return self.install_dir

    def get_type(self):
        return "Steam"

    def add_path_variants(self, paths = None):
        new_paths = list(paths) if paths else []
        for path in list(new_paths):
            if "/AppData/Roaming/" in path:
                new_paths.append(path.replace("/AppData/Roaming/", "/Application Data/"))
        return new_paths

    def build_path_translation_map(self, appid = None, appname = None):
        self.asked.append((appid, appname))
        return self.translation_map


@pytest.fixture
def store_game(tmp_path, game):
    game.platform = "Steam"
    game.category = config.Category.COMPUTER
    game.store_paths = [PROFILE + "/AppData/Roaming/Hades", INSTALL + "/userdata/save"]
    return game


@pytest.fixture
def store(tmp_path, monkeypatch):
    profile = tmp_path / "profile"
    install = tmp_path / "steam"
    fake = FakeStore([str(profile)], [str(install)])
    monkeypatch.setattr(
        saves.stores, "get_store_by_platform",
        lambda platform, **kwargs: fake if platform == "Steam" else None)
    return fake


def relative(path):
    return storebase.convert_from_tokenized_path(path, store_type = "Steam")


###########################################################
# Resolving save paths
###########################################################

def test_a_game_outside_any_store_has_no_store_paths(game, store):
    assert saves.get_store_path_entries(game) == []


def test_each_token_resolves_to_its_location_on_this_machine(tmp_path, store_game, store):
    entries = saves.get_store_path_entries(store_game)

    assert {"full": str(tmp_path / "profile") + "/AppData/Roaming/Hades",
            "relative": relative(PROFILE + "/AppData/Roaming/Hades")} in entries
    assert {"full": str(tmp_path / "steam") + "/userdata/save",
            "relative": relative(INSTALL + "/userdata/save")} in entries
    assert store.asked == [("1145360", "hades")]


def test_path_variants_are_resolved_too(tmp_path, store_game, store):
    fulls = [entry["full"] for entry in saves.get_store_path_entries(store_game)]

    assert str(tmp_path / "profile") + "/Application Data/Hades" in fulls


def test_no_entry_keeps_an_unresolved_token(store_game, store):
    # A token the path does not contain must not yield a copy of the raw path.
    entries = saves.get_store_path_entries(store_game)
    unresolved = [entry["full"] for entry in entries if PROFILE in entry["full"] or INSTALL in entry["full"]]

    assert entries
    assert not unresolved, unresolved


def test_a_token_with_no_location_on_this_machine_yields_nothing(tmp_path, store_game, store):
    store.translation_map[PROFILE] = []

    entries = saves.get_store_path_entries(store_game)

    assert relative(INSTALL + "/userdata/save") in [entry["relative"] for entry in entries]
    assert str(tmp_path / "profile") not in str(entries)


def test_each_location_appears_once(store_game, store):
    store_game.store_paths = store_game.store_paths * 2

    entries = saves.get_store_path_entries(store_game)

    assert len(entries) == len({entry["full"] for entry in entries})


def test_only_a_computer_game_saves_in_the_general_folder(store_game, store):
    store_game.store_paths = [PROFILE + "/Hades"]
    general_save = store_game.get_general_save_dir() + "/Hades"

    assert general_save in [entry["full"] for entry in saves.get_store_path_entries(store_game)]

    store.translation_map[PROFILE].remove(store_game.get_general_save_dir())
    store_game.category = config.Category.NINTENDO
    assert general_save not in [entry["full"] for entry in saves.get_store_path_entries(store_game)]


def test_a_game_without_recorded_paths_has_no_entries(store_game, store):
    store_game.store_paths = None

    assert saves.get_store_path_entries(store_game) == []


###########################################################
# Importing save paths from archives
###########################################################

@pytest.fixture
def archived(tmp_path, store_game, fake_archive):
    packed = tmp_path / "packed"
    packed.mkdir()
    (packed / "Hades_1700000000.zip").write_bytes(b"zip")
    (packed / "Hades_1700000100.zip").write_bytes(b"zip")
    fake_archive.listings = {
        "Hades_1700000000.zip": ["General/AppData/Roaming/Hades/Profile1.sav"],
        "Hades_1700000100.zip": ["General/Documents/Hades/Profile2.sav"]}
    store_game.store_paths = [PROFILE + "/AppData/Roaming/Hades"]
    return store_game


def test_archived_files_become_tokenized_save_paths(archived, fake_archive):
    assert saves.import_store_game_save_paths(archived) is True

    assert archived.store_paths == [
        PROFILE + "/AppData/Roaming/Hades",
        PROFILE + "/Documents/Hades/Profile2.sav"]
    assert len(archived.updates) == 1


def test_an_archived_path_in_another_spelling_adds_nothing(archived, fake_archive):
    fake_archive.listings = {name: ["General/AppData/Roaming/hades/Profile1.sav"] for name in fake_archive.listings}

    assert saves.import_store_game_save_paths(archived) is True

    assert archived.store_paths == [PROFILE + "/AppData/Roaming/Hades"]


def test_save_paths_are_read_from_the_archives_not_the_live_saves(archived, fake_archive):
    saves.import_store_game_save_paths(archived)

    assert sorted(os.path.dirname(path) for path in fake_archive.listed) == \
        [archived.get_local_save_dir()] * 2


def test_a_game_without_recorded_paths_gains_the_archived_ones(archived):
    archived.store_paths = None

    assert saves.import_store_game_save_paths(archived) is True
    assert archived.store_paths == [
        PROFILE + "/AppData/Roaming/Hades/Profile1.sav",
        PROFILE + "/Documents/Hades/Profile2.sav"]


def test_a_failed_write_back_fails_the_import(archived):
    archived.update_result = False

    assert saves.import_store_game_save_paths(archived) is False


def test_flags_reach_the_lister_and_the_json_write(archived, fake_archive, monkeypatch):
    seen = []
    listings = fake_archive.listings

    def list_archive(archive_file, **kwargs):
        seen.append(kwargs)
        return listings[os.path.basename(archive_file)]
    fake_archive.list_archive = list_archive

    saves.import_store_game_save_paths(archived, flags = runoptions.CallFlags(verbose = True, pretend_run = True, exit_on_failure = True))

    expected = {"flags": runoptions.CallFlags(verbose = True, pretend_run = True, exit_on_failure = True)}
    assert seen == [expected, expected]
    assert archived.updates == [expected]


def test_importing_a_store_save_is_a_no_op(store_game, monkeypatch):
    # The store restores its own saves.
    monkeypatch.setattr(saves.stores, "is_store_platform", lambda platform: platform == "Steam")

    assert saves.import_game_save(store_game) is True


###########################################################
# Exporting
###########################################################

@pytest.fixture
def copying(monkeypatch):
    copies = []

    def smart_copy(src, dest, **kwargs):
        copies.append((src, dest, kwargs))
        shutil.copytree(src, dest)
        return True
    monkeypatch.setattr(filebulk, "smart_copy", smart_copy)
    return copies


@pytest.fixture
def packing(monkeypatch):
    packs = []

    def pack_save_dir(game_info, input_save_dir, **kwargs):
        files = sorted(
            os.path.relpath(os.path.join(base, name), input_save_dir)
            for base, _, names in os.walk(input_save_dir) for name in names)
        packs.append({"save_dir": input_save_dir, "files": files, **kwargs})
        return packs_result[0]
    packs_result = [True]
    monkeypatch.setattr(saves, "pack_save_dir", pack_save_dir)
    return packs, packs_result


@pytest.fixture
def installed(tmp_path):
    saves_dir = tmp_path / "profile" / "AppData" / "Roaming" / "Hades"
    saves_dir.mkdir(parents = True)
    (saves_dir / "Profile1.sav").write_bytes(b"progress")
    return saves_dir


def test_existing_store_saves_are_gathered_and_packed(store_game, store, installed, copying, packing, temp_dirs):
    packs, _ = packing

    assert saves.export_store_game_save(store_game, locker_type = config.LockerType.ALL) is True

    assert len(copying) == 1
    assert packs[0]["save_dir"] == temp_dirs[0]
    assert packs[0]["files"] == [os.path.join(relative(PROFILE + "/AppData/Roaming/Hades"), "Profile1.sav")]
    assert packs[0]["locker_type"] == config.LockerType.ALL
    assert packs[0]["output_save_dir"] == store_game.get_local_save_dir()
    assert not os.path.exists(temp_dirs[0])


@pytest.mark.parametrize("verbose", [False, True])
def test_nothing_installed_exports_nothing(store_game, store, copying, packing, temp_dirs, verbose):
    packs, _ = packing

    assert saves.export_store_game_save(store_game, flags = runoptions.CallFlags(verbose = verbose)) is True
    assert packs == []
    assert not os.path.exists(temp_dirs[0])


def test_a_save_path_holding_the_game_is_left_out(tmp_path, store_game, store, installed, copying, packing):
    packs, _ = packing
    game_dir = tmp_path / "steam" / "userdata" / "save"
    game_dir.mkdir(parents = True)
    (game_dir / "Hades.exe").write_bytes(b"MZ")

    assert saves.export_store_game_save(store_game) is True

    assert [src for src, _, _ in copying] == [str(installed)]
    assert packs[0]["files"] == [os.path.join(relative(PROFILE + "/AppData/Roaming/Hades"), "Profile1.sav")]


def test_only_a_game_install_exports_nothing(store_game, store, installed, copying, packing):
    (installed / "Hades.exe").write_bytes(b"MZ")

    assert saves.export_store_game_save(store_game) is True
    assert copying == []
    assert packing[0] == []


def test_a_failed_copy_fails_the_export(store_game, store, installed, packing, temp_dirs, monkeypatch):
    # Packing a partial save would record it as the newest one.
    packs, _ = packing
    monkeypatch.setattr(filebulk, "smart_copy", lambda **kwargs: False)

    assert saves.export_store_game_save(store_game) is False
    assert packs == []
    assert not os.path.exists(temp_dirs[0])


def test_a_failed_pack_fails_the_export(store_game, store, installed, copying, packing, temp_dirs):
    _, packs_result = packing
    packs_result[0] = False

    assert saves.export_store_game_save(store_game) is False
    assert not os.path.exists(temp_dirs[0])


def test_no_temporary_directory_fails_the_export(store_game, store, monkeypatch):
    monkeypatch.setattr(
        saves.fileops, "create_temporary_directory", lambda **kwargs: (False, "no space"))

    assert saves.export_store_game_save(store_game) is False


def test_a_pretend_run_creates_no_temporary_directory(store_game, store, installed, packing, temp_dirs, monkeypatch):
    copies = []
    monkeypatch.setattr(
        filebulk, "smart_copy", lambda **kwargs: copies.append(kwargs) or True)

    saves.export_store_game_save(store_game, flags = runoptions.CallFlags(pretend_run = True))

    assert temp_dirs == [os.path.join(os.path.dirname(temp_dirs[0]), "pretend")]
    assert not os.path.exists(temp_dirs[0])
    assert copies[0]["flags"].pretend_run is True
    assert packing[0][0]["flags"].pretend_run is True


def test_an_exported_store_save_is_archived_and_backed_up(store_game, store, installed, copying, fake_archive, fake_locker, temp_dirs):
    assert saves.export_store_game_save(store_game) is True

    assert fake_archive.created[0]["source_dir"] == temp_dirs[0]
    assert len(fake_locker.backups) == 1
    assert all(not os.path.exists(path) for path in temp_dirs)


def test_a_pretend_export_with_saves_to_copy_reports_success(store_game, store, installed, fake_archive, fake_locker, temp_dirs):
    # The pretend copy never fills the temporary tree, yet every step would run.
    assert saves.export_store_game_save(store_game, flags = runoptions.CallFlags(pretend_run = True)) is True

    assert fake_archive.created[0]["flags"].pretend_run is True
    assert fake_locker.backups[0]["flags"].pretend_run is True


def test_a_pretend_export_with_nothing_installed_packs_nothing(store_game, store, fake_archive, temp_dirs):
    assert saves.export_store_game_save(store_game, flags = runoptions.CallFlags(pretend_run = True)) is True
    assert fake_archive.created == []


###########################################################
# Saves inside the game's install folder
###########################################################

GAME = config.TOKEN_GAME_INSTALL_DIR


@pytest.fixture
def dos_game(tmp_path, store_game):
    # Laid out as Gateway II installs, with a save the game wrote in lowercase.
    folder = tmp_path / "cache" / "MS-DOS" / "C" / "GW2"
    folder.mkdir(parents = True)
    for name in ["HOME_001.SAV", "home_002.sav", "GW2.EXE", "GW2.DAT"]:
        (folder / name).write_bytes(b"data")
    store_game.local_cache_dir = str(tmp_path / "cache")
    store_game.installdir = "DOS_MAIN_ROOT/C/GW2"
    store_game.store_paths = [GAME + "/*.SAV"]
    return store_game


def test_wildcard_saves_in_the_install_folder_are_packed_as_game_data(dos_game, store, packing):
    assert saves.export_store_game_save(dos_game) is True

    assert packing[0][0]["files"] == ["General/GameData/HOME_001.SAV", "General/GameData/home_002.sav"]


def test_a_program_a_wildcard_matches_is_left_out(dos_game, store, packing):
    dos_game.store_paths = [GAME + "/GW2.*"]

    assert saves.export_store_game_save(dos_game) is True

    assert packing[0][0]["files"] == ["General/GameData/GW2.DAT"]


def test_the_whole_install_is_never_packed(dos_game, store, packing):
    dos_game.store_paths = [GAME]

    assert saves.export_store_game_save(dos_game) is True
    assert packing[0] == []


def test_the_stores_own_install_folder_comes_first(tmp_path, dos_game, store, packing):
    folder = tmp_path / "gog" / "Nox"
    (folder / "Save").mkdir(parents = True)
    (folder / "Save" / "slot").write_bytes(b"save")
    store.installed_game_dirs = {"1145360": str(folder)}
    dos_game.store_paths = [GAME + "/SAVE"]

    assert saves.export_store_game_save(dos_game) is True

    assert packing[0][0]["files"] == ["General/GameData/SAVE/slot"]


@pytest.mark.parametrize("installdir", [None, "DOS_MAIN_ROOT/C/MISSING", "gw2", "dos_main_root/c/gw2", "DOS_MAIN_ROOT/C/GW2/GW2.EXE"])
def test_a_missing_or_wrong_installdir_is_found_by_searching_the_cache(tmp_path, dos_game, installdir):
    dos_game.installdir = installdir
    write_files(tmp_path / "cache", "Program Files/Tool/tool.exe")

    assert savepaths.find_cached_install_dir(dos_game) == str(tmp_path / "cache/MS-DOS/C/GW2")


def test_the_outermost_of_nested_program_folders_is_the_install(tmp_path, dos_game):
    dos_game.installdir = None
    write_files(tmp_path / "cache", "MS-DOS/C/GW2/TOOLS/EDIT.EXE", "MS-DOS/C/GW2/TOOLS/OLD.SAV")

    assert savepaths.find_cached_install_dir(dos_game) == str(tmp_path / "cache/MS-DOS/C/GW2")


def test_an_install_folder_that_cannot_be_told_is_reported(tmp_path, dos_game, store, monkeypatch):
    warnings = []
    monkeypatch.setattr(savepaths.logger, "log_warning", warnings.append)
    dos_game.installdir = None
    write_files(tmp_path / "cache", "Other/GAME.EXE", "Other/A.SAV")

    assert saves.get_store_path_entries(dos_game) == []
    assert len(warnings) == 1


def test_a_game_that_is_not_installed_is_not_reported(tmp_path, dos_game, store, monkeypatch):
    monkeypatch.setattr(savepaths.logger, "log_warning", pytest.fail)
    dos_game.local_cache_dir = str(tmp_path / "absent")

    assert saves.get_store_path_entries(dos_game) == []


def test_a_store_installdir_is_read_from_the_store_folder(tmp_path, dos_game, store, packing):
    dos_game.local_cache_dir = str(tmp_path / "absent")
    dos_game.installdir = INSTALL + "/Fallout"
    write_files(tmp_path / "steam" / "Fallout", "one.sav")

    assert saves.export_store_game_save(dos_game) is True
    assert packing[0][0]["files"] == ["General/GameData/one.sav"]


@pytest.mark.parametrize("folder", ["1145360", "hades", "Hades", "chrono trigger"])
def test_a_folder_named_after_the_game_is_its_install(tmp_path, dos_game, store, packing, folder):
    dos_game.local_cache_dir = str(tmp_path / "absent")
    dos_game.installdir = None
    write_files(tmp_path / "steam" / folder, "one.sav")
    write_files(tmp_path / "steam" / "Other", "two.sav")

    assert saves.export_store_game_save(dos_game) is True
    assert packing[0][0]["files"] == ["General/GameData/one.sav"]


###########################################################
# Computer games JoyBox runs itself
#
# The prefix's user profile is the General folder, and saves the game keeps
# beside its programs travel through General/GameData.
###########################################################

@pytest.fixture
def local_game(tmp_path, dos_game):
    root = tmp_path / "saves"
    dos_game.save_dir = str(root / "Wine")
    dos_game.general_save_dir = str(root / "General")
    write_files(root / "Wine", "drive_c/windows/notepad.exe")
    write_files(tmp_path / "packed", "Hades_1700000000.zip")
    return dos_game


def test_profile_saves_are_exported_from_the_general_folder(tmp_path, local_game, store, packing):
    store.translation_map[PROFILE] = []
    local_game.store_paths = [PROFILE + "/Documents/Hades"]
    write_files(tmp_path / "saves/General", "Documents/Hades/one.sav")

    assert saves.export_store_game_save(local_game) is True
    assert packing[0][0]["files"] == ["General/Documents/Hades/one.sav"]


def test_public_saves_are_exported_from_the_prefix(tmp_path, local_game, store, packing):
    local_game.store_paths = [config.TOKEN_USER_PUBLIC_DIR + "/Documents/Hades"]
    write_files(tmp_path / "saves/Wine/drive_c/users/Public", "Documents/Hades/one.sav")

    assert saves.export_store_game_save(local_game) is True
    assert packing[0][0]["files"] == ["General/Public/Documents/Hades/one.sav"]


def test_packing_collects_in_install_saves_and_starts_at_the_general_folder(tmp_path, local_game, fake_archive):
    write_files(tmp_path / "saves/General", "GameData/HOME_001.SAV")

    assert saves.can_save_be_packed(local_game) is True
    assert saves.pack_save(local_game) is True

    assert fake_archive.created[0]["source_dir"] == str(tmp_path / "saves")
    game_data = tmp_path / "saves/General/GameData"
    assert sorted(os.listdir(game_data)) == ["HOME_001.SAV", "home_002.sav"]
    assert (game_data / "HOME_001.SAV").read_bytes() == b"data"


def test_a_failed_collection_fails_the_pack(local_game, fake_archive, monkeypatch):
    monkeypatch.setattr(filebulk, "smart_copy", lambda **kwargs: False)

    assert saves.pack_save(local_game) is False
    assert fake_archive.created == []


def test_a_prefix_without_saves_has_nothing_to_pack(tmp_path, local_game):
    local_game.local_cache_dir = str(tmp_path / "absent")

    assert saves.can_save_be_packed(local_game) is False


def test_unpacking_puts_in_install_saves_back_without_overwriting(tmp_path, local_game, fake_archive):
    def extract_archive(archive_file, extract_dir, **kwargs):
        write_files(tmp_path / "saves/General/GameData", "home_001.sav", "HOME_003.SAV")
        return extract_dir == str(tmp_path / "saves")
    fake_archive.extract_archive = extract_archive

    assert saves.can_save_be_unpacked(local_game) is True
    assert saves.unpack_save(local_game) is True

    folder = tmp_path / "cache/MS-DOS/C/GW2"
    assert sorted(os.listdir(folder)) == ["GW2.DAT", "GW2.EXE", "HOME_001.SAV", "HOME_003.SAV", "home_002.sav"]
    assert (folder / "HOME_001.SAV").read_bytes() == b"data"


def test_unpacking_a_save_without_in_install_files_leaves_the_install_alone(tmp_path, local_game, fake_archive):
    (tmp_path / "saves" / "General").mkdir()

    assert saves.unpack_save(local_game) is True

    assert tree(tmp_path / "cache/MS-DOS/C/GW2") == ["GW2.DAT", "GW2.EXE", "HOME_001.SAV", "home_002.sav"]


def test_an_unpack_that_cannot_refill_the_install_fails(tmp_path, local_game, fake_archive, monkeypatch):
    def extract_archive(archive_file, extract_dir, **kwargs):
        write_files(tmp_path / "saves/General/GameData", "HOME_003.SAV")
        return True
    fake_archive.extract_archive = extract_archive
    monkeypatch.setattr(filebulk, "smart_copy", lambda **kwargs: False)

    assert saves.unpack_save(local_game) is False


def test_a_general_folder_with_files_is_never_unpacked_over(tmp_path, local_game):
    write_files(tmp_path / "saves/General", "Documents/one.sav")

    assert saves.can_save_be_unpacked(local_game) is False


def test_importing_refills_a_reinstalled_game_from_the_general_folder(tmp_path, local_game, fake_archive):
    write_files(tmp_path / "saves/General", "GameData/HOME_009.SAV")

    assert saves.import_local_game_save(local_game) is True

    assert fake_archive.extracted == []
    assert (tmp_path / "cache/MS-DOS/C/GW2/HOME_009.SAV").exists()


def test_a_failed_restore_fails_the_import(tmp_path, local_game, monkeypatch):
    write_files(tmp_path / "saves/General", "GameData/HOME_009.SAV")
    monkeypatch.setattr(filebulk, "smart_copy", lambda **kwargs: False)

    assert saves.import_local_game_save(local_game) is False


@pytest.mark.parametrize("handles_launching, expected", [(True, b"played"), (False, b"data")])
def test_the_copy_the_game_runs_from_wins_an_export(tmp_path, dos_game, store, monkeypatch, handles_launching, expected):
    folder = tmp_path / "heroic" / "GW2"
    folder.mkdir(parents = True)
    (folder / "HOME_001.SAV").write_bytes(b"played")
    store.installed_game_dirs = {"1145360": str(folder)}
    store.handles_launching = handles_launching

    success, copied = savepaths.copy_store_save_files(
        dos_game, saves.get_store_path_entries(dos_game), str(tmp_path / "out"))

    assert (success, copied) == (True, True)
    assert (tmp_path / "out/General/GameData/HOME_001.SAV").read_bytes() == expected


###########################################################
# Restoring before a store launch
###########################################################

@pytest.fixture
def restorable(tmp_path, store_game, store, monkeypatch):
    # The newest of two archives, holding a file under every root
    for name in ["Game_1.zip", "Game_2.zip"]:
        write_files(tmp_path / "locker", name)
    store_game.local_save_dir = str(tmp_path / "locker")
    store.restore_dirs = {
        GAME: str(tmp_path / "game"),
        PROFILE: str(tmp_path / "user"),
        config.TOKEN_USER_PUBLIC_DIR: str(tmp_path / "public")}
    extracted = []

    def extract_archive(archive_file, extract_dir, **kwargs):
        extracted.append(os.path.basename(archive_file))
        for name in ["GameData/Save/ONE.SAV", "Public/two", "Documents/General/three", "Store/Steam/four", "Registry/five"]:
            write_files(tmp_path / "source", "General/" + name)
        shutil.copytree(tmp_path / "source", extract_dir, dirs_exist_ok = True)
        return True
    monkeypatch.setattr(saves.archive, "extract_archive", extract_archive)
    monkeypatch.setattr(saves.stores, "get_store_for_game", lambda game_info: (store, "1145360"))
    return extracted


def test_missing_saves_go_back_where_the_game_reads_them(tmp_path, store_game, restorable):
    assert saves.restore_store_game_save(store_game) is True

    assert restorable == ["Game_2.zip"]
    assert tree(tmp_path / "game") == ["Save/ONE.SAV"]
    assert tree(tmp_path / "public") == ["two"]
    assert tree(tmp_path / "user") == ["Documents/General/three"]


def test_a_save_already_there_is_never_replaced(tmp_path, store_game, restorable):
    (tmp_path / "game" / "SAVE").mkdir(parents = True)
    (tmp_path / "game" / "SAVE" / "one.sav").write_bytes(b"newer")

    assert saves.restore_store_game_save(store_game) is True

    assert tree(tmp_path / "game") == ["SAVE/one.sav"]
    assert (tmp_path / "game" / "SAVE" / "one.sav").read_bytes() == b"newer"


def test_a_store_that_restores_its_own_saves_is_left_to_it(store_game, store, restorable):
    store.restore_dirs = {}

    assert saves.restore_store_game_save(store_game) is True
    assert restorable == []


def test_a_game_without_an_archive_restores_nothing(tmp_path, store_game, restorable):
    store_game.local_save_dir = str(tmp_path / "absent")

    assert saves.restore_store_game_save(store_game) is True
    assert restorable == []


def test_a_failed_restore_is_reported(store_game, restorable, monkeypatch):
    monkeypatch.setattr(filebulk, "smart_copy", lambda **kwargs: False)

    assert saves.restore_store_game_save(store_game) is False


def test_an_archive_that_cannot_be_extracted_is_reported(tmp_path, store_game, restorable, monkeypatch):
    monkeypatch.setattr(saves.archive, "extract_archive", lambda **kwargs: False)

    assert saves.restore_store_game_save(store_game) is False
    assert not (tmp_path / "game").exists()


def test_no_temporary_directory_fails_the_restore(store_game, restorable, monkeypatch):
    monkeypatch.setattr(saves.fileops, "create_temporary_directory", lambda **kwargs: (False, None))

    assert saves.restore_store_game_save(store_game) is False
    assert restorable == []


def test_archived_files_outside_the_general_folder_are_left_out(tmp_path, store_game, restorable):
    write_files(tmp_path / "source", "Wine/drive_c/six")

    assert saves.restore_store_game_save(store_game) is True

    restored = [name for folder in ("game", "public", "user") for name in tree(tmp_path / folder)]
    assert restored == ["Save/ONE.SAV", "two", "Documents/General/three"]


def test_in_install_saves_archived_under_the_stores_folder_go_back_to_the_install(tmp_path, store_game, restorable):
    store_game.installdir = config.TOKEN_STORE_INSTALL_DIR + "/steamapps/common/Hades"
    write_files(tmp_path / "source", "General/Store/Steam/steamapps/common/Hades/save.dat")

    assert saves.restore_store_game_save(store_game) is True

    assert tree(tmp_path / "game") == ["Save/ONE.SAV", "save.dat"]


def test_the_store_is_told_what_its_cloud_keeps(store_game, store, restorable):
    store_game.cloud_saves = "none"

    saves.restore_store_game_save(store_game)

    assert store.asked == ["none"]
