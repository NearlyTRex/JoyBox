#!/usr/bin/python3
# Asks JoyBox to get a game ready or back up its saves, from inside Heroic's sandbox. A copy named
# after the game's id is in the game's folder in Heroic's library, and one is for all the games of
# Heroic's stores, so this uses nothing but the standard library.

# Imports
import os
import socket
import sys

# The socket JoyBox listens on, in the folder holding the platforms' folders
SOCKET_NAME = "launch.sock"

# The name of the copy for the games of Heroic's stores, and what Heroic calls those stores
STORES_CLIENT_NAME = "stores"
STORE_RUNNERS = ("legendary", "gog", "nile")

# When Heroic runs this: "before" or "after" the game as its script, else "play" as the game itself
def get_stage():
    return os.environ.get("HEROIC_GAME_SCRIPT_STAGE", "play")

# The id of the game a copy is run for: its own name, or what Heroic says it is running; empty for a
# game that is from none of the stores
def get_game_id(client_file):
    name = os.path.splitext(os.path.basename(client_file))[0]
    if name != STORES_CLIENT_NAME:
        return name
    runner = os.environ.get("HEROIC_GAME_RUNNER")
    return "%s_%s" % (os.environ.get("HEROIC_GAME_APP_NAME"), runner) if runner in STORE_RUNNERS else ""

# Whether Heroic reads what this prints, as a script's output it does not read would block it
def is_output_read():
    return get_stage() == "play" or '"verboseLogs":true' in os.environ.get("HEROIC_GAME_SETTINGS", "")

# Print what JoyBox sends until it closes the connection
def print_log(connection, output):
    while data := connection.recv(65536):
        if is_output_read():
            output.write(data.decode(errors = "replace"))
            output.flush()

# The socket in the nearest folder above the client that has one, as the clients of games are in their
# platform's folder; where it would be for the stores' client when there is none
def find_socket_file(client_file):
    library_dir = os.path.dirname(os.path.dirname(client_file))
    folder = library_dir
    while folder != os.path.dirname(folder):
        socket_file = os.path.join(folder, SOCKET_NAME)
        if os.path.exists(socket_file):
            return socket_file
        folder = os.path.dirname(folder)
    return os.path.join(library_dir, SOCKET_NAME)

# Send the id of the game this copy is run for and the stage, and print what JoyBox logs until it is
# done, which closes the connection. Heroic stops the game by stopping this, closing it from here
def main(client_file = __file__, output = sys.stdout):
    client_file = os.path.abspath(client_file)
    game_id = get_game_id(client_file)
    if not game_id:
        return
    socket_file = find_socket_file(client_file)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        try:
            connection.connect(socket_file)
            connection.sendall(("%s %s\n" % (game_id, get_stage())).encode())
            print_log(connection, output)
        except OSError as error:
            output.write("Lost JoyBox on %s: %s\n" % (socket_file, error))

# Start
if __name__ == "__main__":
    main()
