# Imports
import os
import sqlite3
import threading

# Third-party imports
import pytest

# Local imports
from joybox import webwindow

LOGIN_URL = "https://store.example/login"
ACCOUNT_URL = "https://store.example/library"
COOKIE = "/cookies/store.json"
SITE = webwindow.WindowSite(LOGIN_URL, ACCOUNT_URL, "session")


# Write a profile's cookie database holding the named cookies
def write_cookies(profile_dir, store, table, names):
    path = os.path.join(str(profile_dir), store)
    os.makedirs(os.path.dirname(path), exist_ok = True)
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE %s (name TEXT)" % table)
    connection.executemany("INSERT INTO %s VALUES (?)" % table, [(name,) for name in names])
    connection.commit()
    connection.close()


@pytest.fixture
def window(isolated_settings, monkeypatch):
    state = {
        "programs": {"Firefox": "/bin/firefox", "Chrome": "/bin/chrome", "Brave": "/bin/brave"},
        "commands": [], "returncode": 0, "on_run": lambda cmd: None, "driver": "driver", "drivers": [],
        "saved": [], "session_lost": False, "destroyed": []}

    def run(cmd, **kwargs):
        state["commands"].append(cmd)
        state["on_run"](cmd)
        return state["returncode"]

    def create(profile_dir, make_headless, **kwargs):
        state["drivers"].append((profile_dir, os.path.isdir(profile_dir), make_headless))
        return state["driver"]

    def save(driver, account_url, cookie, **kwargs):
        if state["session_lost"]:
            raise RuntimeError("session lost")
        state["saved"].append((account_url, cookie))
        return True

    monkeypatch.setattr(webwindow.programs, "get_tool_program", state["programs"].get)
    monkeypatch.setattr(webwindow.command, "run_returncode_command", run)
    monkeypatch.setattr(webwindow.webpage, "create_web_driver", create)
    monkeypatch.setattr(webwindow.webpage, "destroy_web_driver", lambda driver, **kwargs: state["destroyed"].append(driver))
    monkeypatch.setattr(webwindow.webcookies, "save_signed_in_cookie", save)
    isolated_settings.set_value("UserData.Scraping", "web_driver_type", "chrome")
    return state


###########################################################
# Browser window
###########################################################

@pytest.mark.parametrize("name", ["Chrome", "Brave"])
def test_a_chromium_window_keeps_cookies_where_its_driver_can_read_them(window, isolated_settings, name):
    isolated_settings.set_value("UserData.Scraping", "web_driver_type", name)

    cmd = webwindow.get_browser_command(LOGIN_URL, "/profile")
    assert cmd[0] == window["programs"][name]
    assert "--user-data-dir=/profile" in cmd
    assert "--password-store=basic" in cmd
    assert cmd[-1] == LOGIN_URL


def test_a_firefox_window_opens_on_the_profile(window, isolated_settings):
    isolated_settings.set_value("UserData.Scraping", "web_driver_type", "firefox")

    assert webwindow.get_browser_command(LOGIN_URL, "/profile") == [
        "/bin/firefox", "--no-remote", "--profile", "/profile", LOGIN_URL]


###########################################################
# Closing the window once signed in
###########################################################

@pytest.mark.parametrize("store,table", webwindow.COOKIE_STORES)
def test_a_cookie_is_found_in_each_browsers_profile(tmp_path, store, table):
    write_cookies(tmp_path, store, table, ["csrf", "session"])

    assert webwindow.has_profile_cookie(str(tmp_path), "session") is True
    assert webwindow.has_profile_cookie(str(tmp_path), "other") is False


def test_a_profile_without_cookies_yet_holds_none(tmp_path):
    assert webwindow.has_profile_cookie(str(tmp_path), "session") is False


def test_a_cookie_database_caught_mid_write_holds_none_yet(tmp_path):
    (tmp_path / "cookies.sqlite").write_bytes(b"half written")

    assert webwindow.has_profile_cookie(str(tmp_path), "session") is False


def test_a_cookie_database_that_cannot_be_copied_holds_none_yet(tmp_path, monkeypatch):
    write_cookies(tmp_path, "cookies.sqlite", "moz_cookies", ["session"])
    monkeypatch.setattr(webwindow.fileops, "create_temporary_directory", lambda **kwargs: (False, "disk full"))

    assert webwindow.has_profile_cookie(str(tmp_path), "session") is False


def test_the_window_is_closed_once_signed_in(window, tmp_path, monkeypatch):
    closed = threading.Event()
    profiles = []

    def terminate(text):
        profiles.append(text)
        closed.set()

    def sign_in(cmd):
        write_cookies(tmp_path, "Default/Cookies", "cookies", ["session"])
        assert closed.wait(30)

    monkeypatch.setattr(webwindow, "PROFILE_POLL_SECONDS", 0.01)
    monkeypatch.setattr(webwindow.process, "terminate_processes_with_argument", terminate)
    window["on_run"] = sign_in
    window["returncode"] = -15

    assert webwindow.browse_with_profile(LOGIN_URL, str(tmp_path), "session") is True
    assert profiles == [str(tmp_path)]


def test_a_window_without_the_cookie_is_left_open(tmp_path, monkeypatch):
    write_cookies(tmp_path, "Default/Cookies", "cookies", ["csrf"])
    waits = [False, False, True]
    closed = []
    monkeypatch.setattr(webwindow.process, "terminate_processes_with_argument", closed.append)

    class FakeEvent:
        def wait(self, seconds):
            return waits.pop(0)

    webwindow.close_on_cookie(str(tmp_path), "session", FakeEvent())
    assert waits == []
    assert closed == []


###########################################################
# Signing in
###########################################################

def test_a_login_reads_the_profile_signed_in_on_then_removes_it(window):
    assert webwindow.login_window_website(SITE, COOKIE) is True

    profile_dir, existed, headless = window["drivers"][0]
    assert "--user-data-dir=%s" % profile_dir in window["commands"][0]
    assert existed and headless
    assert window["saved"] == [(ACCOUNT_URL, COOKIE)]
    assert window["destroyed"] == ["driver"]
    assert not os.path.exists(profile_dir)


def test_a_login_needs_the_browser_installed(window):
    window["programs"].clear()

    assert webwindow.login_window_website(SITE, COOKIE) is False
    assert window["commands"] == []


def test_a_window_that_fails_saves_nothing(window):
    window["returncode"] = 1

    assert webwindow.login_window_website(SITE, COOKIE) is False
    assert window["drivers"] == []


def test_a_login_needs_a_driver_to_read_the_profile(window):
    window["driver"] = None

    assert webwindow.login_window_website(SITE, COOKIE) is False
    assert window["saved"] == []


def test_a_save_that_raises_still_closes_the_driver(window):
    window["session_lost"] = True

    with pytest.raises(RuntimeError):
        webwindow.login_window_website(SITE, COOKIE)
    assert window["destroyed"] == ["driver"]


def test_a_login_needs_a_profile_directory(window, monkeypatch):
    monkeypatch.setattr(webwindow.fileops, "create_temporary_directory", lambda **kwargs: (False, "disk full"))

    assert webwindow.login_window_website(SITE, COOKIE) is False
    assert window["commands"] == []
