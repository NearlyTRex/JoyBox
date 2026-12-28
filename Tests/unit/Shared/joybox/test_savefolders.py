# Third-party imports
import pytest

# Local imports
from joybox import savefolders

LOCAL = "USER_PROFILE_DIR/AppData/Local/"
INSTALL = "GAME_INSTALL_DIR/"


###########################################################
# Shared folders
###########################################################

def test_a_folder_games_use_differently_is_shared_with_all_above_it():
    shared_folders = savefolders.find_shared_folders([
        [LOCAL + "Koei/Game/One", INSTALL + "Saves"],
        [LOCAL + "Koei/Game/Two", INSTALL + "Data"],
        [LOCAL + "Solo/Saves"],
    ])

    assert (LOCAL + "Koei/Game").lower() in shared_folders
    assert (LOCAL + "Koei").lower() in shared_folders
    assert "user_profile_dir" in shared_folders
    assert not any("solo" in folder or "install" in folder for folder in shared_folders)


def test_editions_using_the_same_files_do_not_share():
    editions = [[LOCAL + "Achilles/Saved/a.sav", LOCAL + "Achilles/log"], [LOCAL + "achilles/saved/a.sav"]]

    assert (LOCAL + "Achilles").lower() not in savefolders.find_shared_folders(editions)


###########################################################
# Raising
###########################################################

@pytest.mark.parametrize("save_paths, expected", [
    # Single files and slots give way to the folder they are in.
    (["Codename/config.ini", "Codename/save1", "Codename/save2"], ["Codename"]),
    (["Codename/*.sav"], ["Codename"]),
    (["Codename/STORE_USER_ID/x.sav"], ["Codename"]),
    (["Codename/Saved/SaveGames/a.sav", "Codename/Saved/Config"], ["Codename/Saved"]),
    # A folder named after the game is its own, however deep.
    (["Studio/A Game/Saves/1"], ["Studio/A Game"]),
    (["Studio/AGame_Data/1", "Studio/A Game"], ["Studio/AGame_Data", "Studio/A Game"]),
    # A lone folder in another may be one of a publisher's.
    (["Studio/Codename"], ["Studio/Codename"]),
    (["Studio/Codename/Saves"], ["Studio/Codename"]),
    # Other games keep things in Shared, but not in what this one uses of it.
    (["Shared/Codename/1.sav", "Shared/Other"], ["Shared/Codename", "Shared/Other"]),
    (["Shared/1.sav"], ["Shared/1.sav"]),
    # Nothing is raised into a folder every program uses.
    (["game.sav"], ["game.sav"]),
    (["*/game.sav"], ["*/game.sav"]),
])
def test_profile_paths_are_raised_to_the_games_own_folder(save_paths, expected):
    raised_paths = savefolders.raise_save_paths(
        [LOCAL + path for path in save_paths], ["A Game", None], {(LOCAL + "Shared").lower()})

    assert raised_paths == [LOCAL + path for path in expected]


def test_a_publishers_folder_is_passed_over_for_the_games_in_it():
    save_paths = [LOCAL + "Studio/Settings/a.cfg", LOCAL + "Studio/A Game/1.sav"]

    assert savefolders.raise_save_paths(save_paths, ["A Game"], set()) == [
        LOCAL + "Studio/Settings", LOCAL + "Studio/A Game"]


@pytest.mark.parametrize("path, expected", [
    ("Saves/1.sav", "Saves"),
    ("Atlas/Saved/Config/*.ini", "Atlas/Saved"),
    ("Data/levels/1.sav", "Data/levels/1.sav"),
    ("save*/1.sav", "save*/1.sav"),
    ("SAVE.*", "SAVE.*"),
])
def test_install_paths_are_raised_only_to_a_save_folder(path, expected):
    assert savefolders.raise_save_paths([INSTALL + path], ["A Game"], set()) == [INSTALL + expected]


def test_paths_at_other_roots_stay():
    assert savefolders.raise_save_paths(["STORE_INSTALL_DIR/a/save/1"], [], set()) == ["STORE_INSTALL_DIR/a/save/1"]
