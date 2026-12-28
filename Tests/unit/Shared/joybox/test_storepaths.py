# Imports
import os

# Third-party imports
import pytest

# Local imports
from joybox import config, storepaths


###########################################################
# Path tokenization
#
# Maps the tokens a Ludusavi manifest uses onto JoyBox's own, and the result
# decides which directory gets backed up - a wrong token silently backs up the
# wrong place.
###########################################################

def tokenize(path, base_path = None):
    return storepaths.create_tokenized_path(path, base_path)


@pytest.mark.parametrize("token", ["{UserDir}", "{UserProfile}", "%USERPROFILE%", "%userprofile%", "<home>"])
def test_every_home_token_maps_to_the_profile_directory(token):
    assert tokenize(f"{token}/Docs") == \
        os.path.join(config.TOKEN_USER_PROFILE_DIR, "Docs")


@pytest.mark.parametrize("token", ["{EpicID}", "{EpicId}", "{64BitSteamID}", "{64bitSteamID}", "{Steam3AccountID}", "<storeUserId>"])
def test_every_store_user_token_maps_to_the_store_user(token):
    assert tokenize(f"{token}/save") == \
        os.path.join(config.TOKEN_STORE_USER_ID, "save")


def test_appdata_maps_to_local():
    assert tokenize("{AppData}/Game") == \
        os.path.join(config.TOKEN_USER_PROFILE_DIR, "AppData", "Local", "Game")


def test_appdata_roaming_maps_to_roaming():
    # The "/../Roaming" suffix has to be matched before the bare {AppData}, or
    # it resolves to Local and the wrong directory is backed up.
    assert tokenize("{AppData}/../Roaming/Game") == \
        os.path.join(config.TOKEN_USER_PROFILE_DIR, "AppData", "Roaming", "Game")


def test_appdata_locallow_maps_to_locallow():
    assert tokenize("{AppData}/../LocalLow/Game") == \
        os.path.join(config.TOKEN_USER_PROFILE_DIR, "AppData", "LocalLow", "Game")


@pytest.mark.parametrize("variant", [
    "{AppData}/../Roaming/Game",
    "{appdata}/../roaming/Game",
])
def test_appdata_roaming_is_matched_in_either_case(variant):
    assert "Roaming" in tokenize(variant)


@pytest.mark.parametrize("path", ["{AppData}/../Roaming/Game", "{AppData}/../LocalLow/Game"])
def test_no_traversal_survives_tokenization(path):
    # A ".." left in the result would escape the backup root.
    assert ".." not in tokenize(path)


@pytest.mark.parametrize("token,expected", [
    ("<winDocuments>", "Documents"),
    ("<winAppData>", os.path.join("AppData", "Roaming")),
    ("<winLocalAppData>", os.path.join("AppData", "Local")),
    ("<winAppDataLocalLow>", os.path.join("AppData", "LocalLow")),
])
def test_windows_directory_tokens_expand(token, expected):
    assert tokenize(f"{token}/Game") == \
        os.path.join(config.TOKEN_USER_PROFILE_DIR, expected, "Game")


def test_saved_games_expands():
    assert tokenize("{UserSavedGames}/Game") == \
        os.path.join(config.TOKEN_USER_PROFILE_DIR, "Saved Games", "Game")


def test_the_public_directory_token_expands():
    assert tokenize("<winPublic>/Game") == \
        os.path.join(config.TOKEN_USER_PUBLIC_DIR, "Game")


def test_the_store_root_token_expands():
    assert tokenize("<root>/Game") == \
        os.path.join(config.TOKEN_STORE_INSTALL_DIR, "Game")


###########################################################
# Install directory
###########################################################

@pytest.mark.parametrize("token", ["{InstallDir}", "<base>"])
def test_the_install_token_defaults_to_the_game_install_dir(token):
    assert tokenize(f"{token}/save") == \
        os.path.join(config.TOKEN_GAME_INSTALL_DIR, "save")


@pytest.mark.parametrize("token", ["{InstallDir}", "<base>"])
def test_an_explicit_base_path_replaces_the_install_token(token):
    assert tokenize(f"{token}/save", "/games/mygame") == \
        os.path.join("/games/mygame", "save")


def test_an_invalid_base_path_falls_back_to_the_token():
    assert tokenize("<base>/save", "") == \
        os.path.join(config.TOKEN_GAME_INSTALL_DIR, "save")


###########################################################
# General shape
###########################################################

def test_a_path_with_no_tokens_is_only_normalized():
    assert tokenize("plain/path/file.sav") == os.path.join("plain", "path", "file.sav")


def test_the_result_is_normalized():
    assert "//" not in tokenize("{AppData}//Game")


@pytest.mark.parametrize("path", [
    "{AppData}/x", "{UserDir}/x", "{EpicID}/x", "{InstallDir}/x", "{UserSavedGames}/x", "%USERPROFILE%/x"])
def test_no_source_token_survives(path):
    # An unreplaced token would be treated as a literal directory name.
    result = tokenize(path)

    assert "{" not in result and "}" not in result, result
    assert "%" not in result, result


@pytest.mark.parametrize("path", [
    "<home>/x", "<root>/x", "<base>/x", "<winDocuments>/x", "<winPublic>/x", "<storeUserId>/x"])
def test_no_angle_token_survives(path):
    result = tokenize(path)

    assert "<" not in result and ">" not in result, result


###########################################################
# Repeated roots and catch-alls
###########################################################

def test_a_full_path_after_a_folder_placeholder_starts_at_its_own_root():
    # Epic lists AK-xolotl's folder as a whole profile path pasted after {AppData}/../LocalLow.
    path = "{AppData}/../LocalLow/%userprofile%/AppData\\LocalLow\\Studio\\Game\\Saves/"

    assert tokenize(path) == \
        os.path.join(config.TOKEN_USER_PROFILE_DIR, "AppData", "LocalLow", "Studio", "Game", "Saves")


def test_a_path_with_one_root_is_unchanged():
    path = os.path.join(config.TOKEN_GAME_INSTALL_DIR, "Saves", "Saves")

    assert storepaths.drop_repeated_root(path) == path


@pytest.mark.parametrize("token", storepaths.ROOT_TOKENS)
def test_a_path_under_a_root_token_is_rooted(token):
    assert storepaths.is_rooted_path(token)
    assert storepaths.is_rooted_path(os.path.join(token, "Saves"))


# Each is listed as a Windows save path somewhere in the Ludusavi manifest
@pytest.mark.parametrize("path", [
    "Windows",
    "C:/hegames.ini",
    "HKEY_CURRENT_USER/Software/PigeonDevGames/AwesomePea",
    "No save function available",
    "AppData/Local/Gaijin Games/BIT.TRIP FLUX",
])
def test_a_manifest_path_without_a_placeholder_is_not_rooted(path):
    assert not storepaths.is_rooted_path(storepaths.create_tokenized_path(path))


@pytest.mark.parametrize("parts", [
    [config.TOKEN_GAME_INSTALL_DIR, "*"],
    [config.TOKEN_GAME_INSTALL_DIR, "********"],
    [config.TOKEN_USER_PROFILE_DIR, "*", "**"],
    [config.TOKEN_GAME_INSTALL_DIR, "*.*"],
    [config.TOKEN_GAME_INSTALL_DIR],
    [config.TOKEN_USER_PROFILE_DIR],
    [config.TOKEN_USER_PROFILE_DIR, "Pictures"],
    [config.TOKEN_USER_PROFILE_DIR, "AppData", "Roaming", "*"],
    [config.TOKEN_USER_PUBLIC_DIR, "Documents"],
])
def test_a_whole_root_is_a_catch_all(parts):
    assert storepaths.is_catch_all_path(os.path.join(*parts))


@pytest.mark.parametrize("parts", [
    [config.TOKEN_GAME_INSTALL_DIR, "*.SAV"],
    [config.TOKEN_GAME_INSTALL_DIR, "*", "SAVE*.dns"],
    [config.TOKEN_GAME_INSTALL_DIR, "SAVE"],
    [config.TOKEN_GAME_INSTALL_DIR, "Documents"],
    [config.TOKEN_USER_PROFILE_DIR, "Documents", "*.sav"],
    [config.TOKEN_USER_PROFILE_DIR, "Zomboid"],
    ["Saves", "*"],
])
def test_a_narrower_path_is_not_a_catch_all(parts):
    assert not storepaths.is_catch_all_path(os.path.join(*parts))


@pytest.mark.parametrize("path,expected", [
    ("<base>/********", "*"),
    ("<base>/SAVE***.dat", "SAVE*.dat"),
    ("<base>/Saves/**/*.sav", os.path.join("Saves", "**", "*.sav")),
])
def test_wildcard_runs_condense_but_a_folder_spanning_pair_stays(path, expected):
    assert tokenize(path) == os.path.join(config.TOKEN_GAME_INSTALL_DIR, expected)


###########################################################
# Finding save paths on disk
###########################################################

@pytest.mark.parametrize("pattern,expected", [
    ("Saves", ["Saves"]),
    ("saves", ["saves"]),
    ("*.SAV", ["a[1].sav"]),
    ("a[1].sav", ["a[1].sav"]),
    ("Saves/**/*.dat", ["Saves/deep/two.dat", "Saves/one.dat"]),
    ("*/one.dat", ["Saves/one.dat"]),
    ("missing/*", []),
])
def test_save_paths_match_what_is_on_disk_in_any_case(tmp_path, pattern, expected):
    (tmp_path / "Saves" / "deep").mkdir(parents = True)
    for name in ["Saves/one.dat", "Saves/deep/two.dat", "a[1].sav"]:
        (tmp_path / name).write_text("save")

    matches = storepaths.find_save_path_matches(str(tmp_path / pattern), "General/GameData/" + pattern)

    assert sorted(relative for _, relative in matches) == ["General/GameData/" + name for name in expected]
    assert all(os.path.exists(path) for path, _ in matches)


def test_a_path_that_is_not_absolute_matches_nothing():
    assert storepaths.find_save_path_matches("*", "General/GameData/*") == []


###########################################################
# Repeated install paths
###########################################################

@pytest.mark.parametrize("known, path, kept", [
    ("Save.ini", "save.ini", False),
    ("Data", "Data/1.sav", False),
    ("Version/Slot1.fxa", "Version", False),
    ("Saves/Slot1", "Saves", True),
    ("Save.ini", "Other.ini", True),
])
def test_an_install_path_the_stores_own_path_covers_is_dropped(known, path, kept):
    installdir = config.TOKEN_STORE_INSTALL_DIR + "/steamapps/common/Game"
    save_paths = [installdir + "/" + known, config.TOKEN_GAME_INSTALL_DIR + "/" + path]

    assert storepaths.drop_repeated_install_paths(save_paths, installdir) == (save_paths if kept else save_paths[:1])
    assert storepaths.drop_repeated_install_paths(save_paths, None) == save_paths


###########################################################
# Spellings
###########################################################

@pytest.mark.parametrize("path, expected", [
    ("<winDocuments>/my games/borderlands", "USER_PROFILE_DIR/Documents/My Games/borderlands"),
    ("<home>/appdata/Locallow/Studio", "USER_PROFILE_DIR/AppData/LocalLow/Studio"),
    ("<winPublic>/documents/my games", "USER_PUBLIC_DIR/Documents/My Games"),
    ("<home>/zomboid", "USER_PROFILE_DIR/zomboid"),
    ("<base>/documents", "GAME_INSTALL_DIR/documents"),
])
def test_shared_folders_are_spelled_as_windows_does(path, expected):
    assert storepaths.create_tokenized_path(path) == expected


@pytest.mark.parametrize("save_paths, expected", [
    (["USER_PROFILE_DIR/Documents/my games/borderlands", "USER_PROFILE_DIR/Documents/My Games/Borderlands"],
     ["USER_PROFILE_DIR/Documents/My Games/Borderlands"]),
    (["USER_PROFILE_DIR/Documents/4a games/Metro LL", "USER_PROFILE_DIR/Documents/4A Games/Metro LL"],
     ["USER_PROFILE_DIR/Documents/4A Games/Metro LL"]),
    (["GAME_INSTALL_DIR/SAVE/1.sav", "GAME_INSTALL_DIR/save"], ["GAME_INSTALL_DIR/save"]),
    (["GAME_INSTALL_DIR/Save", "GAME_INSTALL_DIR/Saves"], ["GAME_INSTALL_DIR/Save", "GAME_INSTALL_DIR/Saves"]),
])
def test_a_path_in_two_spellings_is_kept_once(save_paths, expected):
    assert storepaths.merge_path_spellings(save_paths) == expected
    assert storepaths.merge_path_spellings(save_paths[::-1]) == expected
