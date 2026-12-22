# Browser cookies: saving and restoring a session's cookies, and logging in to
# a site once so later visits reuse its cookies.

# Imports
import json
import time

# Local imports
from joybox import config
from joybox import fileops
from joybox import logger
from joybox import paths
from joybox import runtime
from joybox import serialization
from joybox import webpage

# Seconds between looks at the browser while the user signs in
LOGIN_POLL_SECONDS = 1

# Write the browser session's cookies to path as JSON; False when the session is gone or has none
def save_cookie(
    driver,
    path,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    try:
        if not webpage.is_session_valid(driver, verbose):
            return False
        if not paths.is_path_valid(path):
            if verbose:
                logger.log_warning("SaveCookie: Invalid path provided")
            return False
        cookies = driver.get_cookies()
        if not cookies:
            if verbose:
                logger.log_warning("SaveCookie: No cookies to save")
            return False
        if verbose:
            logger.log_info("Saving cookies to %s" % path)
        return write_cookie_file(path, cookies, verbose, pretend_run, exit_on_failure)
    except (webpage.get_selenium_errors().WebDriverException, TypeError) as e:
        if verbose:
            logger.log_warning("SaveCookie: Failed to save cookies: %s" % str(e))
        if exit_on_failure:
            logger.log_error("Unable to save cookies")
            logger.log_error(e)
            runtime.quit_program()
        return False

# Write cookies to path as JSON only the user can read, making its directory first; whether the file was written
def write_cookie_file(path, cookies, verbose = False, pretend_run = False, exit_on_failure = False):
    success = fileops.make_directory(
        src = paths.get_filename_directory(path),
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    if not success:
        if verbose:
            logger.log_warning("SaveCookie: Failed to create cookie directory")
        return False
    success = fileops.touch_file(
        src = path,
        contents = json.dumps(cookies),
        private = True,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    if success and verbose:
        logger.log_info("Successfully saved cookies")
    return success

# Add the cookies saved at path to the browser session; False when none could be added
def load_cookie(
    driver,
    path,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    if not webpage.is_session_valid(driver, verbose):
        return False
    if not paths.does_path_exist(path):
        if verbose:
            logger.log_warning("LoadCookie: Cookie file does not exist: %s" % path)
        return False
    if verbose:
        logger.log_info("Loading cookies from %s" % path)
    cookie_list = serialization.read_json_file(
        src = path,
        verbose = verbose,
        exit_on_failure = exit_on_failure)
    if not isinstance(cookie_list, list):
        if verbose:
            logger.log_warning("LoadCookie: Cookie file does not contain valid cookie list")
        return False
    if not pretend_run:
        cookies_loaded = add_cookies(driver, cookie_list, verbose)
        if cookies_loaded == 0:
            if verbose:
                logger.log_warning("LoadCookie: No cookies could be added")
            return False
        if verbose:
            logger.log_info("Successfully loaded %d cookies" % cookies_loaded)
    return True

# Add each cookie to the browser session, skipping those it refuses; how many were added
def add_cookies(driver, cookie_list, verbose = False):
    cookies_loaded = 0
    for cookie in cookie_list:
        try:
            driver.add_cookie(cookie)
            cookies_loaded += 1
        except webpage.get_selenium_errors().WebDriverException as cookie_error:
            if verbose:
                logger.log_warning("LoadCookie: Failed to add cookie: %s" % str(cookie_error))
    return cookies_loaded

# Cookie file for a base name in the user's Cookies directory
def get_cookie_file(base_name):
    cookie_file = base_name + config.COOKIE_SUFFIX_PATH
    cookie_dir = runtime.get_cookie_directory()
    return paths.join_paths(cookie_dir, cookie_file)

###########################################################

# Open the login page, wait for the user to sign in until locator appears, then save the session's cookies
def login_cookie_website(
    driver,
    url,
    cookie,
    locator,
    wait_time = 1000,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):

    # Load the login page
    success = webpage.load_url(
        driver = driver,
        url = url,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    if not success:
        return False

    # Look for element
    login_check = webpage.wait_for_element(
        driver = driver,
        locator = locator,
        wait_time = wait_time,
        verbose = verbose,
        exit_on_failure = exit_on_failure)
    if not login_check:
        return False

    # Save cookie
    success = save_cookie(
        driver = driver,
        path = cookie,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    return success

# Whether the browser is on a page under url and holds a cookie whose name starts with cookie_prefix
def has_site_cookie(driver, url, cookie_prefix, verbose = False):
    if not webpage.is_url_loaded(driver, url, verbose):
        return False
    return any(cookie["name"].startswith(cookie_prefix) for cookie in driver.get_cookies())

# Wait until the browser is on a page under url and holds a cookie whose name starts with
# cookie_prefix; False when the browser is closed or wait_time seconds pass first
def wait_for_cookie(driver, url, cookie_prefix, wait_time, verbose = False):
    if verbose:
        logger.log_info("WaitForCookie: Waiting for cookie %s* (timeout: %d seconds)" % (cookie_prefix, wait_time))
    deadline = time.monotonic() + wait_time
    try:
        while time.monotonic() < deadline:
            if not webpage.is_session_valid(driver, verbose):
                return False
            if has_site_cookie(driver, url, cookie_prefix, verbose):
                return True
            time.sleep(LOGIN_POLL_SECONDS)
    except webpage.get_selenium_errors().WebDriverException as e:
        if verbose:
            logger.log_warning("WaitForCookie: WebDriver error: %s" % str(e))
        return False
    if verbose:
        logger.log_warning("WaitForCookie: Timeout waiting for cookie after %d seconds" % wait_time)
    return False

# Open a page that redirects to the login when signed out, wait for the user to sign in until the
# site at site_url has its session cookie, then save the session's cookies
def login_session_website(
    driver,
    url,
    site_url,
    cookie,
    cookie_prefix,
    wait_time = 1000,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):

    # Load the page
    success = webpage.load_url(
        driver = driver,
        url = url,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    if not success:
        return False

    # Wait for the sign-in
    if not wait_for_cookie(driver, site_url, cookie_prefix, wait_time, verbose = verbose):
        return False

    # Save cookie
    return save_cookie(
        driver = driver,
        path = cookie,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)

# Open the url, add the saved cookies, then reload it so the page sees them signed in
def load_cookie_website(
    driver,
    url,
    cookie,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):

    # First load of cookie url
    success = webpage.load_url(
        driver = driver,
        url = url,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    if not success:
        return False

    # Load cookie file
    success = load_cookie(
        driver = driver,
        path = cookie,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    if not success:
        return False

    # Load cookie url a second time
    success = webpage.load_url(
        driver = driver,
        url = url,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    return success
