#!/usr/bin/python3
# Asks JoyBox to get a game ready, run it or back up its saves, from inside Heroic's sandbox. A copy
# named after the game's id is in the game's folder in Heroic's library, so this uses nothing but
# the standard library.

# Imports
import os
import socket
import sys

# The socket JoyBox listens on, in the folder holding the games' folders
SOCKET_NAME = "launch.sock"

# When Heroic runs this: "before" or "after" the game as its script, else "play" as the game itself
def get_stage():
    return os.environ.get("HEROIC_GAME_SCRIPT_STAGE", "play")

# Whether Heroic reads what this prints, as a script's output it does not read would block it
def is_output_read():
    return get_stage() == "play" or '"verboseLogs":true' in os.environ.get("HEROIC_GAME_SETTINGS", "")

# Print what JoyBox sends until it closes the connection
def print_log(connection, output):
    while data := connection.recv(65536):
        if is_output_read():
            output.write(data.decode(errors = "replace"))
            output.flush()

# Send the id of the game this copy is for and the stage, and print what JoyBox logs until it is
# done, which closes the connection. Heroic stops the game by stopping this, closing it from here
def main(client_file = __file__, output = sys.stdout):
    client_file = os.path.abspath(client_file)
    game_id = os.path.splitext(os.path.basename(client_file))[0]
    socket_file = os.path.join(os.path.dirname(os.path.dirname(client_file)), SOCKET_NAME)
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
