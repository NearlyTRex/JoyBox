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
