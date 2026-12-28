# Imports
import importlib
import re

# Local imports
from joybox import config
from joybox import commandbase
from joybox import programs
from joybox import logger
from joybox import paths
from joybox import runoptions
from joybox import storebase
from joybox import manifest
from joybox.stores.steam import cloudsaves

# Get vdf, imported on first use
def _get_vdf():
    return importlib.import_module("vdf")

# Index just past the brace closing the VDF block that starts at vdf_start; end of text when unbalanced
def _find_vdf_block_end(info_output, vdf_start):
    brace_count = 0
    for i in range(vdf_start, len(info_output)):
        if info_output[i] == '{':
            brace_count += 1
        if info_output[i] != '}':
            continue
        brace_count -= 1
        if brace_count == 0:
            return i + 1
    return len(info_output)

# Set name, controller support, cloud saves, install dir and the branch's build id and date from app_info_print data
def _set_app_info_values(json_data, appdata, branch):
    appcommon = appdata.get("common", {})
    appconfig = appdata.get("config", {})
    appdepots = appdata.get("depots", {}).get("branches", {}).get(branch, {})
    json_data.set_value(config.JSON_KEY_STORE_NAME, appcommon.get("name", "").strip())
    json_data.set_value(config.JSON_KEY_STORE_CONTROLLER_SUPPORT, appcommon.get("controller_support", "unknown"))
    json_data.set_value(config.JSON_KEY_STORE_CLOUD_SAVES, cloudsaves.get_cloud_save_type(appdata).lower())
    if appconfig.get("installdir"):
        json_data.set_value(
            config.JSON_KEY_STORE_INSTALLDIR,
            f'STORE_INSTALL_DIR/steamapps/common/{appconfig.get("installdir")}'
        )
    json_data.set_value(config.JSON_KEY_STORE_BUILDID, str(appdepots.get("buildid", config.DEFAULT_BUILDID)))
    json_data.set_value(config.JSON_KEY_STORE_BUILDDATE, str(appdepots.get("timeupdated", "unknown")))

# What SteamCMD tells anyone about an app, as the store's json for the game
class SteamAppInfo(storebase.StoreBase):

    ############################################################
    # Json
    ############################################################

    # The manifest entry matched by appid, rooted at the game's install dir when known, then the base's
    def get_manifest_matches(self, json_data, identifier):
        manifest_entry = manifest.get_manifest_instance().find_entry_by_steamid(steamid = identifier)
        base_path = None
        if json_data.has_key(config.JSON_KEY_STORE_INSTALLDIR):
            base_path = json_data.get_value(config.JSON_KEY_STORE_INSTALLDIR)
        return [(manifest_entry, base_path)] + super().get_manifest_matches(json_data, identifier)

    # Name, install dir, controller support and the branch's build id and date from SteamCMD's anonymous app_info_print
    def fetch_latest_jsondata(
        self,
        identifier,
        branch = None,
        flags = runoptions.CallFlags()):

        # Get app info
        info_output = self._run_app_info_print(identifier, flags = flags)
        if info_output is None:
            return None

        # Get steam json
        steam_json = self._parse_app_info(identifier, info_output)
        if steam_json is None:
            return None

        # Build jsondata
        return self._create_app_jsondata(identifier, branch, steam_json)

    # Store json for the appid on the branch (public by default) from its parsed app info, before augmenting
    def _create_app_jsondata(self, identifier, branch, steam_json):
        if not isinstance(branch, str) or not branch:
            branch = config.SteamBranchType.PUBLIC.lower()
        json_data = self.create_default_jsondata()
        json_data.set_value(config.JSON_KEY_STORE_APPID, identifier)
        json_data.set_value(config.JSON_KEY_STORE_APPURL, self.get_latest_url(identifier))
        json_data.set_value(config.JSON_KEY_STORE_BRANCHID, branch)
        save_paths = [paths.join_paths(config.TOKEN_STORE_INSTALL_DIR, "userdata", config.TOKEN_STORE_USER_ID, identifier)]
        appdata = steam_json.get(identifier)
        if isinstance(appdata, dict):
            save_paths += cloudsaves.get_cloud_save_paths(appdata)
            _set_app_info_values(json_data, appdata, branch)
        json_data.set_value(config.JSON_KEY_STORE_PATHS, save_paths)
        return json_data

    # SteamCMD's anonymous app_info_print output for the appid; None without SteamCMD or output
    def _run_app_info_print(self, identifier, flags = runoptions.CallFlags()):

        # Get tool
        steamcmd_tool = programs.find_tool_program("SteamCMD")
        if not steamcmd_tool:
            return None

        # Get info command
        info_cmd = [
            steamcmd_tool,
            "+login", "anonymous",
            "+app_info_print", identifier,
            "+quit"
        ]

        # Run info command
        info_output = self.run_query_command(
            cmd = info_cmd,
            options = commandbase.create_command_options(
                blocking_processes = [steamcmd_tool]),
            flags = flags)
        if len(info_output) == 0:
            logger.log_error("Unable to find steam information for '%s'" % identifier)
            return None
        return info_output

    # The app's VDF block cut from the app_info_print output and parsed; None, logged, when it cannot be
    def _parse_app_info(self, identifier, info_output):
        vdf = _get_vdf()
        try:
            vdf_start = info_output.find(f'"{identifier}"')
            if vdf_start == -1:
                raise ValueError("App VDF not found in output")
            vdf_end = info_output.find("Unloading Steam API", vdf_start)
            if vdf_end == -1:
                vdf_end = _find_vdf_block_end(info_output, vdf_start)
            vdf_text = info_output[vdf_start:vdf_end].strip()

            # SteamCMD leaves a value's last backslash unescaped, which would hide its closing quote
            vdf_text = re.sub(r'(?<!\\)\\"(?=\s*\n)', r'\\\\"', vdf_text)
            return vdf.loads(vdf_text)
        except (SyntaxError, ValueError) as e:
            logger.log_error(e)
            logger.log_error("Unable to parse steam information for '%s'" % identifier)
            logger.log_error("Received output:\n%s" % info_output)
            return None
