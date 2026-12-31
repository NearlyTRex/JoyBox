# Imports
import json
import os

# Third-party imports
import pytest

# Local imports
from joybox import runoptions
from joybox.stores import gog


###########################################################
# Its own sign-in
###########################################################

@pytest.fixture(autouse = True)
def login_status(monkeypatch):
    # LGOGDownloader's --check-login-status after each login; recording_command,
    # when a test asks for it, takes over and answers with its own return code.
    state = {"code": 0, "calls": []}

    def run_returncode_command(cmd, options = None, **kwargs):
        state["calls"].append((list(cmd), options))
        return state["code"]
    monkeypatch.setattr(gog.login.command, "run_returncode_command", run_returncode_command)
    return state


def test_lgogdownloader_signs_in_through_the_browser(gog_store, tools, recording_command):
    assert gog_store.login_lgog_downloader() is True

    assert [call["cmd"] for call in recording_command.calls] == [
        ["/tools/lgogdownloader", "--browser-login"],
        ["/tools/lgogdownloader", "--check-login-status"]]


def test_without_lgogdownloader_there_is_nothing_to_sign_in(gog_store, tools, recording_command):
    tools["programs"]["LGOGDownloader"] = None

    assert gog_store.login_lgog_downloader() is False
    assert recording_command.calls == []


def test_a_failed_browser_login_fails(gog_store, tools, recording_command):
    recording_command.returncode = 1

    assert gog_store.login_lgog_downloader() is False


###########################################################
# Half a sign-in
#
# LGOGDownloader can exit cleanly from a login with its Galaxy tokens but no
# gog.com website session, which its game list needs, so a login only counts
# once --check-login-status says both work.
###########################################################

@pytest.fixture
def logins(monkeypatch):
    ran = []

    def run_interactive_command(cmd, **kwargs):
        ran.append(cmd[-1])
        return 0
    monkeypatch.setattr(gog.login.command, "run_interactive_command", run_interactive_command)
    return ran


def test_the_status_check_cannot_wait_on_a_prompt(gog_store, tools, logins, login_status):
    assert gog_store.login_lgog_downloader() is True

    [(cmd, options)] = login_status["calls"]
    assert cmd == ["/tools/lgogdownloader", "--check-login-status"]
    assert options.get_stdin_input() == ""


def test_a_browser_login_that_leaves_it_signed_out_fails(gog_store, tools, logins, login_status, caplog):
    login_status["code"] = 1

    assert gog_store.login_lgog_downloader() is False

    assert logins == ["--browser-login"]
    assert "LGOGDownloader --browser-login finished, but it is not signed in" in caplog.text


def test_a_pretend_login_does_not_check_the_status(gog_store, tools, logins, login_status):
    assert gog_store.login_lgog_downloader(flags = runoptions.CallFlags(pretend_run = True)) is True

    assert login_status["calls"] == []


###########################################################
# Heroic's sign-in
#
# LGOGDownloader needs Galaxy tokens and a gog.com session. Heroic has the
# tokens, and gog.com starts a session for them.
###########################################################

@pytest.fixture
def handover(gog_store, tools, monkeypatch, tmp_path):
    auth_file = tmp_path / "config" / "heroic" / "gog_store" / "auth.json"
    auth_file.parent.mkdir(parents = True)
    auth_file.write_text("{}")
    state = {
        "credentials": {"access_token": "access", "refresh_token": "refresh", "expires_in": 3600, "loginTime": 1700000000.5},
        "cookies": "cookies", "asked": [], "auth_file": auth_file,
        "folder": tmp_path / "config" / "lgogdownloader"}

    def get_response_cookies(url, headers):
        state["asked"].append((url, headers))
        return state["cookies"]
    monkeypatch.setattr(
        gog.login.signins, "get_gog_credentials", lambda: state["credentials"] and dict(state["credentials"]))
    monkeypatch.setattr(gog.login.webrequests, "get_response_cookies", get_response_cookies)
    return state


def test_lgogdownloader_gets_heroics_tokens_and_a_session(gog_store, handover):
    assert gog_store.hand_over_sign_in() is True

    tokens_file = handover["folder"] / "galaxy_tokens.json"
    cookies_file = handover["folder"] / "cookies.txt"
    assert json.loads(tokens_file.read_text()) == {
        "access_token": "access", "refresh_token": "refresh", "expires_in": 3600, "expires_at": 1700003600}
    assert cookies_file.read_text() == "cookies"
    assert [os.stat(file).st_mode & 0o777 for file in (tokens_file, cookies_file)] == [0o600, 0o600]
    assert handover["asked"] == [(gog.login.GOG_ACCOUNT_URL, {"Authorization": "Bearer access"})]


def test_a_sign_in_already_handed_over_is_not_repeated(gog_store, handover):
    gog_store.hand_over_sign_in()

    assert gog_store.hand_over_sign_in() is True
    assert len(handover["asked"]) == 1


@pytest.mark.parametrize("missing", ["credentials", "cookies"])
def test_a_sign_in_that_cannot_be_used_leaves_lgogdownloaders_own(gog_store, handover, missing):
    handover[missing] = None

    assert gog_store.hand_over_sign_in() is False
    assert not handover["folder"].exists()


def test_a_pretend_handover_writes_nothing(gog_store, handover):
    assert gog_store.hand_over_sign_in(flags = runoptions.CallFlags(pretend_run = True)) is True
    assert not handover["folder"].exists()


def test_a_login_uses_heroics_sign_in(gog_store, handover, logins):
    assert gog_store.login() is True

    assert gog_store.is_logged_in() is True
    assert logins == []


def test_a_second_login_does_nothing(gog_store, handover):
    gog_store.login()
    handover["credentials"] = None

    assert gog_store.login() is True
    assert len(handover["asked"]) == 1


@pytest.mark.parametrize("status, signed_in", [(0, True), (1, False)])
def test_a_failed_handover_signs_lgogdownloader_in_by_itself(gog_store, handover, logins, login_status, status, signed_in):
    handover["cookies"] = ""
    login_status["code"] = status

    assert gog_store.login() is signed_in

    assert gog_store.is_logged_in() is signed_in
    assert logins == ["--browser-login"]


def test_a_login_heroic_does_not_have_stops_there(gog_store, handover, logins, recording_command):
    handover["auth_file"].unlink()

    assert gog_store.login() is False
    assert logins == []


@pytest.mark.parametrize("home, expected", [
    (True, "LGOGDownloader.AppImage.home/.config/lgogdownloader"),
    (False, "config/lgogdownloader"),
])
def test_the_tokens_go_to_the_appimages_own_home_when_it_has_one(gog_store, tools, tmp_path, home, expected):
    tools["programs"]["LGOGDownloader"] = str(tmp_path / "LGOGDownloader.AppImage")
    if home:
        (tmp_path / "LGOGDownloader.AppImage.home").mkdir()

    assert gog_store.get_lgog_tokens_file() == str(tmp_path / expected / "galaxy_tokens.json")
