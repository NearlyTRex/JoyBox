# AIM client that sends every instant message back to whoever sent it, so sending and
# receiving can be tried without a second person.
#
# The oscar component copies this file into a container of its own, so it needs nothing
# but Python.

# Imports
import logging
import os
import select
import socket
import struct
import time

# Where to sign in and as whom
HOST_VARIABLE = "AIM_ECHO_HOST"
PORT_VARIABLE = "AIM_ECHO_PORT"
USER_VARIABLE = "AIM_ECHO_USER"
PASSWORD_VARIABLE = "AIM_ECHO_PASS"

# Seconds a read may stall, between keepalives, and before signing in again
READ_TIMEOUT_SECONDS = 30
KEEPALIVE_SECONDS = 60
RETRY_SECONDS = 15

# FLAP frame types
FRAME_SIGNON = 1
FRAME_DATA = 2
FRAME_SIGNOFF = 4
FRAME_KEEPALIVE = 5
FLAP_VERSION = struct.pack(">I", 1)

# SNAC messages, as (family, subtype)
CLIENT_ONLINE = (0x01, 0x02)
HOST_ONLINE = (0x01, 0x03)
MESSAGE_SEND = (0x04, 0x06)
MESSAGE_RECEIVED = (0x04, 0x07)
BUDDY_LIST_IN_USE = (0x13, 0x07)

# TLV tags of the login and of a message
TLV_SCREEN_NAME = 0x01
TLV_COOKIE = 0x06
TLV_ERROR = 0x08
TLV_PASSWORD = 0x1339
TLV_MESSAGE = 0x02
TLV_AUTO_RESPONSE = 0x04

# Channel of plain instant messages; the others carry invitations and file transfers
CHANNEL_MESSAGE = 1

# The server refused the sign-in or ended the session
class AimError(Exception):
    pass

# One tag, length, value field
def pack_tlv(tag, value):
    return struct.pack(">HH", tag, len(value)) + value

# The tag to value fields in data, and the data after them; count stops after that many
def read_tlvs(data, count = None):
    fields = {}
    while len(data) >= 4 and (count is None or count > 0):
        tag, length = struct.unpack(">HH", data[:4])
        fields[tag] = data[4:4 + length]
        data = data[4 + length:]
        count = None if count is None else count - 1
    return fields, data

# The message that answers a received one with its own content, unread; None for an automatic
# reply, which could go back and forth forever, and for anything but a plain message
def build_reply(received):
    channel, name_length = struct.unpack(">HB", received[8:11])
    sender = received[11:11 + name_length]
    rest = received[11 + name_length:]
    field_count, = struct.unpack(">H", rest[2:4])
    fields, _ = read_tlvs(read_tlvs(rest[4:], field_count)[1])
    if channel != CHANNEL_MESSAGE or TLV_AUTO_RESPONSE in fields or TLV_MESSAGE not in fields:
        return None
    return (os.urandom(8) + struct.pack(">HB", CHANNEL_MESSAGE, len(sender)) + sender
        + pack_tlv(TLV_MESSAGE, fields[TLV_MESSAGE]))

# A connection to the AIM server, speaking its FLAP frames and SNAC messages
class AimConnection:

    # Connect, and answer the server's hello with the given login fields
    def __init__(self, address, signon_fields = b""):
        self.sequence = 0
        self.socket = socket.create_connection(address, timeout = READ_TIMEOUT_SECONDS)
        self.read_frame()
        self.send_frame(FRAME_SIGNON, FLAP_VERSION + signon_fields)

    # Close with the block it was opened for
    def __enter__(self):
        return self

    # Close the socket
    def __exit__(self, *_):
        self.socket.close()

    # Exactly this many bytes; AimError when the server hangs up first
    def read_bytes(self, count):
        data = b""
        while len(data) < count:
            chunk = self.socket.recv(count - len(data))
            if not chunk:
                raise AimError("The server closed the connection")
            data += chunk
        return data

    # The next frame, as its type and payload
    def read_frame(self):
        _, frame_type, _, length = struct.unpack(">cBHH", self.read_bytes(6))
        return frame_type, self.read_bytes(length)

    # Send one frame
    def send_frame(self, frame_type, payload = b""):
        self.sequence = (self.sequence + 1) & 0xFFFF
        self.socket.sendall(struct.pack(">cBHH", b"*", frame_type, self.sequence, len(payload)) + payload)

    # Send one message
    def send_message(self, kind, body = b""):
        self.send_frame(FRAME_DATA, struct.pack(">HHHI", *kind, 0, 0) + body)

    # The next message, as its kind and body, keeping the session alive while there is none;
    # AimError when the server signs us off
    def read_message(self):
        while True:
            if not select.select([self.socket], [], [], KEEPALIVE_SECONDS)[0]:
                self.send_frame(FRAME_KEEPALIVE)
                continue
            frame_type, payload = self.read_frame()
            if frame_type == FRAME_SIGNOFF:
                raise AimError("The server ended the session")
            if frame_type == FRAME_DATA:
                return struct.unpack(">HH", payload[:4]), payload[10:]

    # The body of the next message of the given kind, passing over any others
    def wait_for(self, wanted):
        while True:
            kind, body = self.read_message()
            if kind == wanted:
                return body

# Sign in, for the cookie that opens a session. The password goes as it is, which the server
# allows: it only crosses the private network between their two containers.
def sign_in(address, user, password):
    login = pack_tlv(TLV_SCREEN_NAME, user.encode()) + pack_tlv(TLV_PASSWORD, password.encode())
    with AimConnection(address, login) as connection:
        _, answer = connection.read_frame()
    fields, _ = read_tlvs(answer)
    if TLV_COOKIE not in fields:
        raise AimError("The server refused the sign-in (error %s)" % fields.get(TLV_ERROR, b"").hex())
    return fields[TLV_COOKIE]

# Sign in and answer messages until the session ends, which raises AimError or OSError. The
# server names the address clients on the tailnet go on to; from here it is the same one.
def run_session(address, user, password):
    cookie = sign_in(address, user, password)
    with AimConnection(address, pack_tlv(TLV_COOKIE, cookie)) as connection:
        connection.wait_for(HOST_ONLINE)
        connection.send_message(BUDDY_LIST_IN_USE)
        connection.send_message(CLIENT_ONLINE)
        logging.info("Signed in as %s", user)
        while True:
            body = connection.wait_for(MESSAGE_RECEIVED)
            try:
                reply = build_reply(body)
            except struct.error:
                logging.warning("Ignoring a malformed message")
                continue
            if reply:
                connection.send_message(MESSAGE_SEND, reply)

# Stay signed in as the user the environment names, signing in again whenever the session ends
def main():
    logging.basicConfig(level = logging.INFO, format = "%(asctime)s %(message)s")
    address = (os.environ[HOST_VARIABLE], int(os.environ[PORT_VARIABLE]))
    while True:
        try:
            run_session(address, os.environ[USER_VARIABLE], os.environ[PASSWORD_VARIABLE])
        except (AimError, OSError) as e:
            logging.warning("Signed off: %s", e)
        time.sleep(RETRY_SECONDS)

# Start
if __name__ == "__main__":
    main()
