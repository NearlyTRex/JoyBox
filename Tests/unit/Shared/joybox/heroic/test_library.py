# Imports
import os
import signal
import threading

# Local imports
from joybox import config
from joybox.heroic import library


###########################################################
# Heroic's library
#
# Each game's id names its folder and client, and a request for it ends the
# process serving it when the client goes away.
###########################################################

def test_ids_are_plain_and_unique_to_the_platform_and_name():
    ids = {
        library.create_game_id(subcategory, name)
        for subcategory in (config.Subcategory.COMPUTER_PUPPET_COMBO, config.Subcategory.COMPUTER_DISC) for name in ("Café! (USA)", "Café! (Japan)")}

    assert len(ids) == 4
    assert all(game_id.startswith("joybox-") and game_id.isascii() and " " not in game_id for game_id in ids)


def test_the_process_exits_once_the_client_is_gone(monkeypatch):
    exits = []
    monkeypatch.setattr(library.signal, "raise_signal", exits.append)
    read_end, write_end = os.pipe()
    with open(read_end, "rb", buffering = 0) as request_stream:
        thread = threading.Thread(target = library.exit_when_closed, args = (request_stream,))
        thread.start()
        os.write(write_end, b"ignored")
        assert exits == []
        os.close(write_end)
        thread.join(timeout = 10)

    assert exits == [signal.SIGTERM]


###########################################################
# Folders
###########################################################

def make_game(subcategory, title, name):
    return library.LibraryGame(library.create_game_id(subcategory, name), title, subcategory, "/games/%s.json" % name, "")


def test_each_game_gets_a_folder_of_its_own_and_keeps_it(heroic_dir, tmp_path, isolated_settings):
    isolated_settings.set_value("UserData.Dirs", "cache_dir", str(tmp_path / "Cache"))
    (tmp_path / "Games/Heroic/Prefixes/Taken").mkdir(parents = True)
    disc, puppet = config.Subcategory.COMPUTER_DISC, config.Subcategory.COMPUTER_PUPPET_COMBO
    games = [
        make_game(disc, "Same", "Same (USA)"), make_game(puppet, "same", "Same (USA)"),
        make_game(puppet, "Same", "Same (Japan)"), make_game(disc, "Taken", "Taken (USA)")]

    managed_games = library.assign_folders(games)

    assert [managed_game.folder for managed_game in managed_games] == [
        "Same", "same (Puppet Combo)", games[2].game_id, "Taken (Disc)"]
    assert library.write_manifest(managed_games) is True
    assert library.assign_folders(games[::-1]) == managed_games[::-1]
