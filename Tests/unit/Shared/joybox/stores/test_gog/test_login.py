# Imports
import json
import os

# Third-party imports
import pytest

# Local imports
from joybox.stores import gog


###########################################################
# Saved password
#
# LGOGDownloader reads a login.txt beside its config for the email and
# password; it must exist only while the login runs, readable only by its
# owner, so the password does not stay on disk.
###########################################################

@pytest.fixture
def login_file(gog_store, tmp_path):
    return tmp_path / "config" / "lgogdownloader" / "login.txt"


@pytest.fixture
def seen_login_file(login_file, monkeypatch):
    seen = []

    def run_interactive_command(cmd, **kwargs):
        if login_file.exists():
            seen.append((login_file.read_text(), os.stat(login_file).st_mode & 0o777))
        else:
            seen.append(None)
        return 0
    monkeypatch.setattr(gog.command, "run_interactive_command", run_interactive_command)
    return seen


def test_a_saved_password_is_handed_to_lgogdownloader_while_it_signs_in(gog_store, isolated_settings, tools, seen_login_file, login_file):
    isolated_settings.set_value("UserData.GOG", "gog_password", "hunter2")

    assert gog_store.login_lgog_downloader() is True

    assert seen_login_file == [("player@joybox.test\nhunter2\n", 0o600)]
    assert not login_file.exists()


def test_the_password_file_is_removed_when_the_login_fails(gog_store, isolated_settings, tools, login_file, monkeypatch):
    isolated_settings.set_value("UserData.GOG", "gog_password", "hunter2")

    def run_interactive_command(cmd, **kwargs):
        raise KeyboardInterrupt()
    monkeypatch.setattr(gog.command, "run_interactive_command", run_interactive_command)

    with pytest.raises(KeyboardInterrupt):
        gog_store.login_lgog_downloader()
    assert not login_file.exists()


def test_without_a_saved_password_lgogdownloader_signs_in_through_the_browser(gog_store, tools, recording_command, login_file):
    assert gog_store.login_lgog_downloader() is True

    assert recording_command.only() == ["/tools/lgogdownloader", "--browser-login"]
    assert not login_file.exists()


def test_a_saved_password_that_works_needs_no_browser(gog_store, isolated_settings, tools, recording_command):
    isolated_settings.set_value("UserData.GOG", "gog_password", "hunter2")

    assert gog_store.login_lgog_downloader() is True

    assert recording_command.only() == ["/tools/lgogdownloader", "--login"]


def test_a_refused_saved_password_falls_back_to_the_browser_without_the_password_file(gog_store, isolated_settings, tools, login_file, monkeypatch):
    isolated_settings.set_value("UserData.GOG", "gog_password", "hunter2")
    ran = []

    def run_interactive_command(cmd, **kwargs):
        ran.append((cmd[-1], login_file.exists()))
        return 1 if cmd[-1] == "--login" else 0
    monkeypatch.setattr(gog.command, "run_interactive_command", run_interactive_command)

    assert gog_store.login_lgog_downloader() is True
    assert ran == [("--login", True), ("--browser-login", False)]


def test_a_failed_browser_login_fails(gog_store, tools, recording_command):
    recording_command.returncode = 1

    assert gog_store.login_lgog_downloader() is False


###########################################################
# One sign-in for both tools
#
# LGOGDownloader and HeroicGogDL use the same GOG Galaxy client, so the
# tokens from one sign-in serve both and the second browser login is skipped.
###########################################################

TOKENS = {
    "access_token": "access",
    "expires_in": 3600,
    "token_type": "bearer",
    "scope": "",
    "session_id": "session",
    "refresh_token": "refresh",
    "user_id": "42",
    "client_id": "46899977096215655",
    "client_secret": "secret",
    "expires_at": 1700003600}


@pytest.fixture
def auth_json(tools, tmp_path):
    path = tmp_path / "gogdl" / "auth.json"
    tools["paths"][("HeroicGogDL", "auth_json")] = str(path)
    return path


def write_tokens(gog_store, tokens):
    tokens_file = gog_store.get_lgog_tokens_file()
    os.makedirs(os.path.dirname(tokens_file), exist_ok = True)
    with open(tokens_file, "w", encoding = "utf-8") as handle:
        json.dump(tokens, handle)


def test_heroic_gogdl_gets_lgogdownloaders_tokens(gog_store, auth_json, recording_command):
    write_tokens(gog_store, TOKENS)

    assert gog_store.login_heroic_gogdl() is True

    assert recording_command.calls == []
    assert json.loads(auth_json.read_text()) == {
        "46899977096215655": {
            "access_token": "access",
            "expires_in": 3600,
            "token_type": "bearer",
            "scope": "",
            "session_id": "session",
            "refresh_token": "refresh",
            "user_id": "42",
            "loginTime": 1700000000}}


def test_tokens_from_a_fresh_login_fall_back_to_the_galaxy_client_and_now(gog_store, auth_json, monkeypatch):
    # A login LGOGDownloader has not refreshed yet stores neither the client nor the expiry.
    monkeypatch.setattr(gog.time, "time", lambda: 1800000000)
    write_tokens(gog_store, {"refresh_token": "refresh", "expires_in": 3600})

    gog_store.login_heroic_gogdl()

    entry = json.loads(auth_json.read_text())[gog.GOG_GALAXY_CLIENT_ID]
    assert entry["loginTime"] == 1800000000
    assert entry["refresh_token"] == "refresh"


@pytest.mark.parametrize("tokens", [None, {"access_token": "access"}, ["not", "a", "dict"]])
def test_without_usable_tokens_heroic_gogdl_signs_in_through_its_browser(gog_store, auth_json, recording_command, tokens):
    if tokens is not None:
        write_tokens(gog_store, tokens)

    assert gog_store.login_heroic_gogdl() is True

    assert recording_command.only() == ["/tools/python", "/tools/gogdl/login.py", str(auth_json)]
    assert not auth_json.exists()


def test_a_pretend_login_writes_no_auth_file(gog_store, auth_json):
    write_tokens(gog_store, TOKENS)

    assert gog_store.login_heroic_gogdl(pretend_run = True) is True
    assert not auth_json.exists()


def test_a_full_login_signs_in_through_the_browser_once(gog_store, auth_json, monkeypatch):
    ran = []

    def run_interactive_command(cmd, **kwargs):
        ran.append(cmd)
        write_tokens(gog_store, TOKENS)
        return 0
    monkeypatch.setattr(gog.command, "run_interactive_command", run_interactive_command)

    assert gog_store.login() is True

    assert ran == [["/tools/lgogdownloader", "--browser-login"]]
    assert auth_json.exists()
