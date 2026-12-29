# Browser cookies: saving and restoring a session's cookies, and logging in to
# a site once so later visits reuse its cookies.

# Imports
import dataclasses
import time

# Local imports
from joybox import config
from joybox import fileops
from joybox import logger
from joybox import paths
from joybox import runoptions
from joybox import runtime
from joybox import serialization
from joybox import webpage

# Seconds between looks at the browser while the user signs in
LOGIN_POLL_SECONDS = 1

# Write the browser session's cookies to path as JSON; False when the session is gone or has none
def save_cookie(
    driver,
    path,
    flags = runoptions.CallFlags()):
    try:
        if not webpage.is_session_valid(driver, flags):
            return False
        if not paths.is_path_valid(path):
            if flags.verbose:
                logger.log_warning("SaveCookie: Invalid path provided")
            return False
        cookies = driver.get_cookies()
        if not cookies:
            if flags.verbose:
                logger.log_warning("SaveCookie: No cookies to save")
            return False
        if flags.verbose:
            logger.log_info("Saving cookies to %s" % path)
        return write_cookie_file(path, cookies, flags)
    except (webpage.get_selenium_errors().WebDriverException, TypeError) as e:
        if flags.verbose:
            logger.log_warning("SaveCookie: Failed to save cookies: %s" % str(e))
        if flags.exit_on_failure:
            logger.log_error("Unable to save cookies")
            logger.log_error(e)
            runtime.quit_program()
        return False

# Write cookies to path as JSON only the user can read, making its directory first; whether the file was written
def write_cookie_file(path, cookies, flags = runoptions.CallFlags()):
    success = fileops.make_directory(
        src = paths.get_filename_directory(path),
        flags = flags)
    if not success:
        if flags.verbose:
            logger.log_warning("SaveCookie: Failed to create cookie directory")
        return False
    success = fileops.touch_file(
        src = path,
        contents = serialization.format_json_string(cookies),
        private = True,
        flags = flags)
    if success and flags.verbose:
        logger.log_info("Successfully saved cookies")
    return success

# Add the cookies saved at path to the browser session; False when none could be added
def load_cookie(
    driver,
    path,
    flags = runoptions.CallFlags()):
    if not webpage.is_session_valid(driver, flags):
        return False
    if not paths.does_path_exist(path):
        if flags.verbose:
            logger.log_warning("LoadCookie: Cookie file does not exist: %s" % path)
        return False
    if flags.verbose:
        logger.log_info("Loading cookies from %s" % path)
    cookie_list = serialization.read_json_file(
        src = path,
        flags = flags)
    if not isinstance(cookie_list, list):
        if flags.verbose:
            logger.log_warning("LoadCookie: Cookie file does not contain valid cookie list")
        return False
    if not flags.pretend_run:
        cookies_loaded = add_cookies(driver, cookie_list, flags)
        if cookies_loaded == 0:
            if flags.verbose:
                logger.log_warning("LoadCookie: No cookies could be added")
            return False
        if flags.verbose:
            logger.log_info("Successfully loaded %d cookies" % cookies_loaded)
    return True

# Add each cookie to the browser session, skipping those it refuses; how many were added
def add_cookies(driver, cookie_list, flags = runoptions.CallFlags()):
    cookies_loaded = 0
    for cookie in cookie_list:
        try:
            driver.add_cookie(cookie)
            cookies_loaded += 1
        except webpage.get_selenium_errors().WebDriverException as cookie_error:
            if flags.verbose:
                logger.log_warning("LoadCookie: Failed to add cookie: %s" % str(cookie_error))
    return cookies_loaded

# Cookie file for a base name in the user's Cookies directory
def get_cookie_file(base_name):
    cookie_file = base_name + config.COOKIE_SUFFIX_PATH
    cookie_dir = runtime.get_cookie_directory()
    return paths.join_paths(cookie_dir, cookie_file)

###########################################################

# Save the session's cookies once account_url loads without redirecting to the login; False when signed out
def save_signed_in_cookie(driver, account_url, cookie, flags = runoptions.CallFlags()):
    if not webpage.load_url(driver, account_url, flags = flags.having(exit_on_failure = False)):
        return False
    if not webpage.is_url_loaded(driver, account_url, flags):
        logger.log_error("The browser was closed before the sign-in finished")
        return False
    return save_cookie(driver, cookie, flags = flags.having(exit_on_failure = False))

# Whether the browser is on a page under url and holds a cookie whose name starts with cookie_prefix
def has_site_cookie(driver, url, cookie_prefix, flags = runoptions.CallFlags()):
    if not webpage.is_url_loaded(driver, url, flags):
        return False
    return any(cookie["name"].startswith(cookie_prefix) for cookie in driver.get_cookies())

# Wait until the browser is on a page under url and holds a cookie whose name starts with
# cookie_prefix; False when the browser is closed or wait_time seconds pass first
def wait_for_cookie(driver, url, cookie_prefix, wait_time, flags = runoptions.CallFlags()):
    if flags.verbose:
        logger.log_info("WaitForCookie: Waiting for cookie %s* (timeout: %d seconds)" % (cookie_prefix, wait_time))
    deadline = time.monotonic() + wait_time
    try:
        while time.monotonic() < deadline:
            if not webpage.is_session_valid(driver, flags):
                return False
            if has_site_cookie(driver, url, cookie_prefix, flags):
                return True
            time.sleep(LOGIN_POLL_SECONDS)
    except webpage.get_selenium_errors().WebDriverException as e:
        if flags.verbose:
            logger.log_warning("WaitForCookie: WebDriver error: %s" % str(e))
        return False
    if flags.verbose:
        logger.log_warning("WaitForCookie: Timeout waiting for cookie after %d seconds" % wait_time)
    return False

# A site signed in to in the browser: the page to open, which redirects to the login when signed
# out, the address it is under, and how the name of its session cookie starts
@dataclasses.dataclass(frozen = True)
class SessionSite:
    url: str
    site_url: str
    cookie_prefix: str

# Open a page that redirects to the login when signed out, wait for the user to sign in until the
# site has its session cookie, then save the session's cookies
def login_session_website(
    driver,
    site,
    cookie,
    wait_time = 1000,
    flags = runoptions.CallFlags()):

    # Load the page
    success = webpage.load_url(
        driver = driver,
        url = site.url,
        flags = flags)
    if not success:
        return False

    # Wait for the sign-in
    if not wait_for_cookie(driver, site.site_url, site.cookie_prefix, wait_time, flags = flags):
        return False

    # Save cookie
    return save_cookie(
        driver = driver,
        path = cookie,
        flags = flags)

# Open the url, add the saved cookies, then reload it so the page sees them signed in
def load_cookie_website(
    driver,
    url,
    cookie,
    flags = runoptions.CallFlags()):

    # First load of cookie url
    success = webpage.load_url(
        driver = driver,
        url = url,
        flags = flags)
    if not success:
        return False

    # Load cookie file
    success = load_cookie(
        driver = driver,
        path = cookie,
        flags = flags)
    if not success:
        return False

    # Load cookie url a second time
    success = webpage.load_url(
        driver = driver,
        url = url,
        flags = flags)
    return success
