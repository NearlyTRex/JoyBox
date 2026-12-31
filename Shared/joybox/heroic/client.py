#!/usr/bin/python3
# Asks JoyBox to run a game, from inside Heroic's sandbox. A copy named after the game's id is
# in the game's folder in Heroic's library, so this uses nothing but the standard library.

# Imports
import os
import socket
import sys

# The socket JoyBox listens on, in the folder holding the games' folders
SOCKET_NAME = "launch.sock"

# Send the id of the game this copy is for and print what JoyBox logs until the game ends, which
# closes the connection. Heroic stops the game by stopping this, which closes it from this side
def main(client_file = __file__, output = sys.stdout):
    client_file = os.path.abspath(client_file)
    game_id = os.path.splitext(os.path.basename(client_file))[0]
    socket_file = os.path.join(os.path.dirname(os.path.dirname(client_file)), SOCKET_NAME)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        try:
            connection.connect(socket_file)
            connection.sendall(("%s\n" % game_id).encode())
            while data := connection.recv(65536):
                output.write(data.decode(errors = "replace"))
                output.flush()
        except OSError as error:
            output.write("Lost JoyBox on %s: %s\n" % (socket_file, error))

# Start
if __name__ == "__main__":
    main()
