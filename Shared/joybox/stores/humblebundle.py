# Imports
import re
import types

# Local imports
from joybox import config
from joybox import logger
from joybox import programs
from joybox import serialization
from joybox import commandbase
from joybox import jsondata
from joybox import storebase
from joybox import strings
from joybox import paths
from joybox import settings
from joybox import webcookies

# Site whose pages see the session cookie, and its library, which redirects to the login when signed out
SITE_URL = "https://www.humblebundle.com/"
LIBRARY_URL = SITE_URL + "home/library"

# The session cookie's name is this plus a suffix chosen by Humble Bundle
SESSION_COOKIE_PREFIX = "ory_session_"

# A HumbleBundleManager log line: time, level and message, tab separated
MANAGER_LOG_LINE = re.compile(r"^[^\t]+\t(CRITICAL|ERROR)\s*\t(.+)$")

# Messages of the CRITICAL and ERROR lines the manager logged into its output
def get_manager_errors(output):
    manager_errors = []
    for line in output.splitlines():
        match = MANAGER_LOG_LINE.match(line.strip("\r"))
        if match:
            manager_errors.append(match.group(2).strip())
    return manager_errors

# HumbleBundle store
class HumbleBundle(storebase.StoreBase):

    TYPE = config.StoreType.HUMBLE_BUNDLE
    PLATFORM = config.Platform.COMPUTER_HUMBLE_BUNDLE
    SUPERCATEGORY = config.Supercategory.ROMS
    CATEGORY = config.Category.COMPUTER
    SUBCATEGORY = config.Subcategory.COMPUTER_HUMBLE_BUNDLE
    KEY = config.JSON_KEY_HUMBLE
    IDENTIFIER_KEYS = types.MappingProxyType({
        config.StoreIdentifierType.INFO: config.JSON_KEY_STORE_APPNAME,
        config.StoreIdentifierType.INSTALL: config.JSON_KEY_STORE_APPNAME,
        config.StoreIdentifierType.LAUNCH: config.JSON_KEY_STORE_APPNAME,
        config.StoreIdentifierType.DOWNLOAD: config.JSON_KEY_STORE_APPNAME,
        config.StoreIdentifierType.ASSET: config.JSON_KEY_STORE_NAME,
        config.StoreIdentifierType.METADATA: config.JSON_KEY_STORE_NAME,
        config.StoreIdentifierType.PAGE: config.JSON_KEY_STORE_APPNAME,
    })

    # Constructor
    def __init__(self):
        super().__init__()

        # Get username
        self.username = settings.get_value("UserData.HumbleBundle", "humblebundle_username")
        if not self.username:
            raise RuntimeError("Ini file does not have a valid username")

        # Get email
        self.email = settings.get_value("UserData.HumbleBundle", "humblebundle_email")
        if not self.email:
            raise RuntimeError("Ini file does not have a valid email")

        # Get platform
        self.platform = settings.get_value("UserData.HumbleBundle", "humblebundle_platform")
        if not self.platform:
            raise RuntimeError("Ini file does not have a valid platform")

        # Get install dir
        self.load_install_dir("UserData.HumbleBundle", "humblebundle_install_dir")

    ############################################################
    # Store
    ############################################################

    # The download platform (windows, linux, mac...) from the settings, used to filter listings and builds
    def get_preferred_platform(self):
        return self.platform

    # The Humble Bundle username from the settings; the constructor refuses to build without one
    def get_user_name(self):
        return self.username

    # The Humble Bundle account email from the settings; the constructor refuses to build without one
    def get_email(self):
        return self.email

    # Check if purchases can be imported
    def can_import_purchases(self):
        return True

    # Check if purchases can be downloaded
    def can_download_purchases(self):
        return True

    ############################################################
    # Connection
    ############################################################

    # Get files the purchase listing's saved sign-in is kept in
    def get_login_files(self):
        return [self.get_cookie_file()]

    # Sign in to Humble Bundle in a visible browser and save its cookie file; True at once when already signed in
    def login(
        self,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):
        return self.login_with_web_driver(
            login_func = lambda web_driver: webcookies.login_session_website(
                driver = web_driver,
                url = LIBRARY_URL,
                site_url = SITE_URL,
                cookie = self.get_cookie_file(),
                cookie_prefix = SESSION_COOKIE_PREFIX,
                verbose = verbose),
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

    ############################################################
    # Manager
    ############################################################

    # Get manager command prefix, signed in with the saved cookie file
    def get_manager_cmd(self):

        # Get script command
        script_cmd = programs.get_python_script_command("HumbleBundleManager")
        if not script_cmd:
            return None
        return script_cmd + ["--cookies", self.get_cookie_file()]

    # HumbleBundleManager's JSON description of one purchase as a dict; None when it gives nothing parsable
    def get_purchase_details(
        self,
        manager_cmd,
        appname,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):

        # Run info command
        info_cmd = manager_cmd + [
            "--show", appname,
            "--json",
            "--quiet"
        ]
        info_output = self.run_query_command(
            cmd = info_cmd,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if not info_output:
            logger.log_error("Unable to describe humble purchase %s" % appname)
            return None

        # Get humble json
        humble_json = serialization.parse_json_or_none(info_output)
        if not isinstance(humble_json, dict):
            logger.log_error("Unable to parse humble game information for '%s'" % appname)
            logger.log_error("Received output:\n%s" % info_output)
            return None
        return humble_json

    # The purchase's display name from its details, stripped; empty when missing
    def get_purchase_name(self, humble_json):
        name = humble_json.get("human_name")
        if not isinstance(name, str):
            return ""
        return name.strip()

    # The last download timestamp for the preferred platform in the purchase details; the default build id when none
    def get_purchase_buildid(self, humble_json):
        buildid = config.DEFAULT_BUILDID
        downloads = humble_json.get("downloads")
        if not isinstance(downloads, list):
            return buildid
        for download in downloads:
            if not isinstance(download, dict) or download.get("platform") != self.get_preferred_platform():
                continue
            download_structs = download.get("download_struct")
            if not isinstance(download_structs, list):
                continue
            for download_struct in download_structs:
                if not isinstance(download_struct, dict):
                    continue
                timestamp = download_struct.get("timestamp")
                if isinstance(timestamp, bool) or not isinstance(timestamp, (int, str)) or not str(timestamp).strip():
                    continue
                buildid = str(timestamp).strip()
        return buildid

    ############################################################
    # Purchases
    ############################################################

    # Owned games for the preferred platform with a generated id, appname and name, from a cache under a day old or else HumbleBundleManager
    def get_latest_purchases(
        self,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):

        # Get cache file path
        cache_dir = self.get_purchases_cache_dir()
        cache_file_purchases = paths.join_paths(cache_dir, "humble_purchases_cache.json")

        # Load from cache if recent
        cached_data = self.read_purchases_cache(cache_file_purchases, "Humble Bundle", verbose = verbose)
        if cached_data is not None:
            return self.make_purchases(cached_data)

        # Fetch purchases from the manager
        fetched = self._fetch_purchases(
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if fetched is None:
            return None

        # Save to cache
        purchases, purchases_data = fetched
        self.write_purchases_cache(
            cache_dir = cache_dir,
            cache_file = cache_file_purchases,
            purchases_data = purchases_data,
            store_label = "Humble Bundle",
            verbose = verbose,
            pretend_run = pretend_run)
        return purchases

    # Purchases and their cache dicts from the manager's listing and per-game details; None on any failure
    def _fetch_purchases(
        self,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):

        # Get manager
        manager_cmd = self.get_manager_cmd()
        if not manager_cmd:
            return None

        # Get library listing
        list_output = self._fetch_purchase_list(
            manager_cmd = manager_cmd,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if not list_output:
            return None

        # Parse output
        return self._parse_purchase_list(
            manager_cmd = manager_cmd,
            list_output = list_output,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

    # The manager's appname listing for the preferred platform; None (after logging) when empty
    def _fetch_purchase_list(
        self,
        manager_cmd,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):

        # Get list command, updating the manager's own cache of the library
        list_cmd = manager_cmd + [
            "--update",
            "--list",
            "--platform", self.get_preferred_platform(),
            "--quiet"
        ]

        # Run list command, with the manager's log lines merged in
        list_output = self.run_query_command(
            cmd = list_cmd,
            options = commandbase.create_command_options(include_stderr = True),
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if not list_output:
            logger.log_error("Unable to find humble purchases")
            return None

        # Fail with the manager's own reason when it logged one
        manager_errors = get_manager_errors(list_output)
        if manager_errors:
            logger.log_error("Unable to list humble purchases: %s" % "; ".join(manager_errors))
            return None
        return list_output

    # Purchases and their cacheable dicts for each appname line of the listing; None when a
    # purchase cannot be described or the output names no games
    def _parse_purchase_list(
        self,
        manager_cmd,
        list_output,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):
        purchases = []
        purchases_data = []
        for line in list_output.split("\n"):

            # Gather info
            tokens = strings.remove_string_escape_sequences(line).split()
            if len(tokens) != 1:
                continue
            line_appname = tokens[0]

            # Get details
            humble_json = self.get_purchase_details(
                manager_cmd = manager_cmd,
                appname = line_appname,
                verbose = verbose,
                pretend_run = pretend_run,
                exit_on_failure = exit_on_failure)
            if humble_json is None:
                return None

            # Create purchase
            purchase, purchase_data = self._create_purchase(line_appname, humble_json)
            purchases.append(purchase)
            purchases_data.append(purchase_data)

        # Output without any game names is not a library listing
        if not purchases:
            logger.log_error("Unable to find humble purchases")
            logger.log_error("Received output:\n%s" % list_output)
            return None
        return purchases, purchases_data

    # A purchase with a fresh appid, the appname and the details' name, plus the same values as a cache dict
    def _create_purchase(self, line_appname, humble_json):

        # Gather info
        line_appid = strings.generate_unique_id()
        line_name = self.get_purchase_name(humble_json)

        # Create purchase
        purchase = jsondata.JsonData(json_data = {}, json_platform = self.get_platform())
        purchase.set_value(config.JSON_KEY_STORE_APPID, line_appid)
        purchase.set_value(config.JSON_KEY_STORE_APPNAME, line_appname)
        purchase.set_value(config.JSON_KEY_STORE_NAME, line_name)

        # Store data for caching
        purchase_data = {
            config.JSON_KEY_STORE_APPID: line_appid,
            config.JSON_KEY_STORE_APPNAME: line_appname,
            config.JSON_KEY_STORE_NAME: line_name
        }
        return purchase, purchase_data

    ############################################################
    # Json
    ############################################################

    # Appname, name and build from HumbleBundleManager's details, with a fresh random appid each call; None when unknown
    def fetch_latest_jsondata(
        self,
        identifier,
        branch = None,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):

        # Get manager
        del branch
        manager_cmd = self.get_manager_cmd()
        if not manager_cmd:
            return None

        # Get details
        humble_json = self.get_purchase_details(
            manager_cmd = manager_cmd,
            appname = identifier,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if humble_json is None:
            return None

        # Build jsondata
        json_data = self.create_default_jsondata()
        json_data.set_value(config.JSON_KEY_STORE_APPID, strings.generate_unique_id())
        json_data.set_value(config.JSON_KEY_STORE_APPNAME, identifier)
        json_data.set_value(config.JSON_KEY_STORE_NAME, self.get_purchase_name(humble_json))
        json_data.set_value(config.JSON_KEY_STORE_BUILDID, self.get_purchase_buildid(humble_json))
        return json_data

    ############################################################
    # Download
    ############################################################

    # HumbleBundleManager's command prefix, the tool download fetches games with; None when it is missing
    def get_download_tool_cmd(self):
        return self.get_manager_cmd()

    # The manager command line that fetches the preferred platform's build into download_dir
    def build_download_cmd(self, tool_cmd, identifier, download_dir):

        # Get download command
        return tool_cmd + [
            "--download", identifier,
            "--platform", self.get_preferred_platform(),
            "--path", download_dir,
            "--quiet"
        ]
