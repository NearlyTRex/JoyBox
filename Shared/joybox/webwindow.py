# Signing in to sites that refuse automated browsers: the user signs in in an ordinary
# browser window, and a web driver then reads the cookies from the profile it used.

# Imports
import contextlib
import sqlite3
import threading
import typing

# Local imports
from joybox import command
from joybox import config
from joybox import fileops
from joybox import logger
from joybox import paths
from joybox import process
from joybox import programs
from joybox import webcookies
from joybox import webpage

# Seconds between looks at the profile while the user signs in
PROFILE_POLL_SECONDS = 1

# Where a Chromium and a Firefox profile keep their cookies: the database's path and its table
COOKIE_STORES = (
    ("Default/Cookies", "cookies"),
    ("cookies.sqlite", "moz_cookies"),
)

# Where to sign in to a site, the page only a signed-in user can open and the cookie signing in adds
class WindowSite(typing.NamedTuple):
    login_url: str
    account_url: str
    session_cookie: str

# Whether the cookie database at db_path holds the named cookie. Reads a copy, as a running
# Firefox locks the original; a copy caught mid-write counts as not holding it yet
def has_stored_cookie(db_path, table, name):
    with fileops.temporary_directory() as copy_dir:
        if not copy_dir:
            return False
        copy_path = paths.join_paths(copy_dir, "cookies")
        for suffix in ("", "-wal"):
            if paths.does_path_exist(db_path + suffix):
                fileops.copy_file_or_directory(src = db_path + suffix, dest = copy_path + suffix)
        try:
            with contextlib.closing(sqlite3.connect(copy_path)) as connection:
                query = "SELECT 1 FROM %s WHERE name = ?" % table
                return connection.execute(query, (name,)).fetchone() is not None
        except sqlite3.Error:
            return False

# Whether a running or closed browser has written the named cookie to its profile
def has_profile_cookie(profile_dir, name):
    for store, table in COOKIE_STORES:
        db_path = paths.join_paths(profile_dir, store)
        if paths.does_path_exist(db_path) and has_stored_cookie(db_path, table, name):
            return True
    return False

# Close the profile's browser once it has written the named cookie, giving up when window_closed is set
def close_on_cookie(profile_dir, name, window_closed):
    while not window_closed.wait(PROFILE_POLL_SECONDS):
        if has_profile_cookie(profile_dir, name):
            process.terminate_processes_with_argument(profile_dir)
            return

# Command opening url in the browser the settings choose, on the given profile and without a web driver;
# None when that browser is not installed
def get_browser_command(url, profile_dir):
    driver_type = webpage.resolve_driver_type()
    program = programs.get_tool_program(driver_type.val())
    if not program:
        return None
    if driver_type == config.WebDriverType.FIREFOX:
        return [program, "--no-remote", "--profile", profile_dir, url]

    # ChromeDriver reads cookies with the basic password store, so they have to be written with it
    return [
        program,
        "--user-data-dir=%s" % profile_dir,
        "--password-store=basic",
        "--no-first-run",
        "--no-default-browser-check",
        url,
    ]

# Let the user browse from url on the given profile until it holds the session cookie or they close
# the window themselves; False when the browser could not run
def browse_with_profile(url, profile_dir, session_cookie, verbose = False, pretend_run = False):
    browser_cmd = get_browser_command(url, profile_dir)
    if not browser_cmd:
        logger.log_error("The configured web browser was not found")
        return False
    window_closed = threading.Event()
    watcher = threading.Thread(target = close_on_cookie, args = (profile_dir, session_cookie, window_closed), daemon = True)
    watcher.start()
    try:
        returncode = command.run_returncode_command(
            cmd = browser_cmd,
            verbose = verbose,
            pretend_run = pretend_run)
    finally:
        window_closed.set()
        watcher.join()

    # A browser asked to exit may report the signal as a failure
    return returncode == 0 or has_profile_cookie(profile_dir, session_cookie)

# Save the cookies of a signed-in profile, read by a headless browser opening account_url on it
def save_profile_cookie(account_url, cookie, profile_dir, verbose = False, pretend_run = False):
    driver = webpage.create_web_driver(
        profile_dir = profile_dir,
        make_headless = True,
        verbose = verbose,
        pretend_run = pretend_run)
    if not driver:
        return False
    try:
        return webcookies.save_signed_in_cookie(driver, account_url, cookie, verbose = verbose, pretend_run = pretend_run)
    finally:
        webpage.destroy_web_driver(driver, verbose = verbose, pretend_run = pretend_run)

# Let the user sign in to site in a window with a temporary profile, then save its cookies once the
# account page opens with them
def login_window_website(site, cookie, verbose = False, pretend_run = False):
    with fileops.temporary_directory(verbose = verbose, pretend_run = pretend_run) as profile_dir:
        if not profile_dir:
            return False
        logger.log_info("Sign in at %s in the browser; its window closes by itself up to a minute later" % site.login_url)
        if not browse_with_profile(
            site.login_url, profile_dir, site.session_cookie, verbose = verbose, pretend_run = pretend_run):
            return False
        return save_profile_cookie(site.account_url, cookie, profile_dir, verbose = verbose, pretend_run = pretend_run)
