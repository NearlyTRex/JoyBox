# Imports
import hashlib
import runpy
import socket
import struct
import threading

# Third-party imports
import pytest

# Local imports
from joybox import aimecho


###########################################################
# Echo user
#
# Every plain message goes back to its sender with its content untouched. An
# automatic reply is not answered, or two of them could go on forever.
###########################################################

KEY = b"123456"
COOKIE = b"session-cookie"
ADDRESS = ("oscar", 5190)
FRAGMENTS = b"\x05\x01\x00\x01\x01\x01\x01\x00\x09\x00\x02\x00\x00\x26\x03\x00\x21"


def received(sender = b"pam", channel = 1, fields = aimecho.pack_tlv(aimecho.TLV_MESSAGE, FRAGMENTS)):
    user_info = struct.pack(">HH", 0, 2) + aimecho.pack_tlv(1, b"\0\x10") + aimecho.pack_tlv(3, b"\0\0\0\0")
    return b"cookie12" + struct.pack(">HB", channel, len(sender)) + sender + user_info + fields


def test_a_message_goes_back_to_its_sender_unchanged():
    reply = aimecho.build_reply(received())

    assert reply[8:] == b"\x00\x01\x03pam" + aimecho.pack_tlv(aimecho.TLV_MESSAGE, FRAGMENTS)


@pytest.mark.parametrize("message", [
    received(channel = 2),
    received(fields = b""),
    received(fields = aimecho.pack_tlv(aimecho.TLV_MESSAGE, FRAGMENTS) + aimecho.pack_tlv(aimecho.TLV_AUTO_RESPONSE, b"")),
], ids = ["invitation", "no content", "automatic reply"])
def test_anything_but_a_plain_message_gets_no_answer(message):
    assert aimecho.build_reply(message) is None


###########################################################
# Sessions
#
# Against a stand-in server that plays its side of the conversation in a thread.
###########################################################

class Server:
    def __init__(self):
        self.pairs = [socket.socketpair() for _ in range(2)]
        self.connections = iter([client for client, _ in self.pairs])
        self.accepted = iter([server for _, server in self.pairs])
        self.received = []
        self.login = (aimecho.KEY_RESPONSE, struct.pack(">H", len(KEY)) + KEY)
        self.result = aimecho.pack_tlv(aimecho.TLV_COOKIE, COOKIE)
        self.session = []

    def send(self, client, frame_type, payload):
        client.sendall(struct.pack(">cBHH", b"*", frame_type, 0, len(payload)) + payload)

    def send_message(self, client, kind, body):
        self.send(client, aimecho.FRAME_DATA, struct.pack(">HHHI", *kind, 0, 0) + body)

    def read(self, stream, wanted = None):
        frame_type = None
        while frame_type is None or wanted not in (None, frame_type):
            _, frame_type, _, length = struct.unpack(">cBHH", stream.read(6))
            self.received.append((frame_type, stream.read(length)))

    def accept(self):
        client = next(self.accepted)
        stream = client.makefile("rb")
        self.send(client, aimecho.FRAME_SIGNON, aimecho.FLAP_VERSION)
        self.read(stream)
        return client, stream

    def serve(self):
        client, stream = self.accept()
        self.read(stream)
        self.send_message(client, *self.login)
        if self.login[0] == aimecho.KEY_RESPONSE:
            self.read(stream)
            self.send_message(client, aimecho.LOGIN_RESPONSE, self.result)
        stream.close()
        client.close()
        if self.session:
            client, stream = self.accept()
            self.send_message(client, aimecho.HOST_ONLINE, b"")
            self.read(stream)
            self.read(stream)
            for step in self.session:
                step(client, stream)
            stream.close()
            client.close()


@pytest.fixture
def server(monkeypatch):
    stand_in = Server()
    monkeypatch.setattr(aimecho.socket, "create_connection", lambda address, timeout: next(stand_in.connections))
    thread = threading.Thread(target = stand_in.serve, daemon = True)
    stand_in.start = thread.start
    yield stand_in
    thread.join(5)
    for pair in stand_in.pairs:
        for end in pair:
            end.close()


def test_the_password_is_proven_without_sending_it(server):
    server.start()

    assert aimecho.sign_in(ADDRESS, "EchoBot", "hunter2") == COOKIE
    login = server.received[2][1]
    assert hashlib.md5(KEY + b"hunter2" + aimecho.PASSWORD_SALT, usedforsecurity = False).digest() in login
    assert b"hunter2" not in login


@pytest.mark.parametrize("stage", ["name", "password"])
def test_a_refused_sign_in_says_so(server, stage):
    refusal = aimecho.pack_tlv(aimecho.TLV_ERROR, b"\0\5")
    if stage == "name":
        server.login = (aimecho.LOGIN_RESPONSE, refusal)
    server.result = refusal
    server.start()

    with pytest.raises(aimecho.AimError, match = "error 0005"):
        aimecho.sign_in(ADDRESS, "EchoBot", "hunter2")


def test_a_session_answers_messages_until_the_server_ends_it(server, monkeypatch):
    monkeypatch.setattr(aimecho, "KEEPALIVE_SECONDS", 0.05)
    server.session = [
        lambda client, stream: server.read(stream, aimecho.FRAME_KEEPALIVE),
        lambda client, stream: server.send_message(client, aimecho.MESSAGE_RECEIVED, b"short"),
        lambda client, stream: server.send_message(client, aimecho.MESSAGE_RECEIVED, received(channel = 2)),
        lambda client, stream: server.send(client, aimecho.FRAME_KEEPALIVE, b""),
        lambda client, stream: server.send_message(client, (0x0B, 0x02), b"\0\1"),
        lambda client, stream: server.send_message(client, aimecho.MESSAGE_RECEIVED, received()),
        lambda client, stream: server.read(stream, aimecho.FRAME_DATA),
        lambda client, stream: server.send(client, aimecho.FRAME_SIGNOFF, b""),
    ]
    server.start()

    with pytest.raises(aimecho.AimError, match = "ended the session"):
        aimecho.run_session(ADDRESS, "EchoBot", "hunter2")

    signon, *rest = server.received[3:]
    messages = [payload for frame_type, payload in rest if frame_type == aimecho.FRAME_DATA]
    assert COOKIE in signon[1]
    assert [struct.unpack(">HH", payload[:4]) for payload in messages] == [
        aimecho.BUDDY_LIST_IN_USE, aimecho.CLIENT_ONLINE, aimecho.MESSAGE_SEND]
    assert FRAGMENTS in messages[-1]


def test_a_server_that_hangs_up_ends_the_session(server):
    server.session = [lambda client, stream: None]
    server.start()

    with pytest.raises((aimecho.AimError, ConnectionError)):
        aimecho.run_session(ADDRESS, "EchoBot", "hunter2")


def test_it_signs_in_again_after_every_ending(monkeypatch, caplog):
    endings = [aimecho.AimError("refused"), ConnectionRefusedError("down"), KeyboardInterrupt()]
    sessions, waits = [], []

    def run_session(address, user, password):
        sessions.append((address, user, password))
        raise endings[len(sessions) - 1]
    monkeypatch.setattr(aimecho, "run_session", run_session)
    monkeypatch.setattr(aimecho.time, "sleep", waits.append)
    for name, value in [("HOST", "oscar"), ("PORT", "5190"), ("USER", "EchoBot"), ("PASS", "hunter2")]:
        monkeypatch.setenv("AIM_ECHO_" + name, value)

    with caplog.at_level("INFO"), pytest.raises(KeyboardInterrupt):
        aimecho.main()

    assert sessions == [(("oscar", 5190), "EchoBot", "hunter2")] * 3
    assert waits == [aimecho.RETRY_SECONDS] * 2
    assert "Signed off: refused" in caplog.text
    assert "hunter2" not in caplog.text


def test_run_as_a_script_it_needs_to_know_where_to_sign_in(monkeypatch):
    monkeypatch.delenv(aimecho.HOST_VARIABLE, raising = False)

    with pytest.raises(KeyError, match = aimecho.HOST_VARIABLE):
        runpy.run_path(aimecho.__file__, run_name = "__main__")
