# What Steam publishes about a game's cloud saves, in the "ufs" section of its app info.

# Local imports
from joybox import config
from joybox import paths
from joybox import storepaths

# The manifest placeholder for each Windows root Steam's save file entries use
SAVE_ROOTS = {
    "gameinstall": "<base>",
    "WinAppDataLocal": "<winLocalAppData>",
    "WinAppDataLocalLow": "<winAppDataLocalLow>",
    "WinAppDataRoaming": "<winAppData>",
    "WinMyDocuments": "<winDocuments>",
    "WinSavedGames": "<home>/Saved Games",
}

# Store page category of games with Steam Cloud
STEAM_CLOUD_CATEGORY = "category_23"

# Words in the names of files that hold settings
CONFIG_FILE_WORDS = ("config", "option", "pref", "setting")

# The numbered entries of a list in an app's "ufs" section, without the odd plain value among them
def _get_entries(appdata, key):
    entries = appdata.get("ufs", {}).get(key)
    return [entry for entry in entries.values() if isinstance(entry, dict)] if isinstance(entries, dict) else []

# True when a file pattern names only settings files. An .ini alone doesn't tell, as some games save to one
def _is_config_pattern(pattern):
    pattern = pattern.lower()
    if "save" in pattern:
        return False
    return pattern.endswith(".cfg") or any(word in pattern for word in CONFIG_FILE_WORDS)

# Whether Steam Cloud keeps the game's saves, only its settings, or nothing. Either the storage
# allowance or the store page category shows it has cloud, as neither is always filled in
def get_cloud_save_type(appdata):
    has_allowance = str(appdata.get("ufs", {}).get("maxnumfiles") or "0") != "0"
    if not has_allowance and STEAM_CLOUD_CATEGORY not in (appdata.get("common", {}).get("category") or {}):
        return config.CloudSaveType.NONE
    entries = _get_entries(appdata, "savefiles")
    if entries and all(_is_config_pattern(entry.get("pattern", "")) for entry in entries):
        return config.CloudSaveType.CONFIG
    return config.CloudSaveType.SAVES

# True when an entry applies to the Windows game as it is: for that system or all, at a root
# Steam doesn't swap for another there
def _is_windows_entry(appdata, entry):
    systems = {system.lower() for system in (entry.get("platforms") or {}).values()}
    if systems and not systems & {"all", "windows"}:
        return False
    return not any(
        override.get("os", "").lower() == "windows" and override.get("root") == entry.get("root")
        for override in _get_entries(appdata, "rootoverrides"))

# Tokenized paths of the files Steam lists as the Windows game's saves
def get_cloud_save_paths(appdata):
    save_paths = []
    for entry in _get_entries(appdata, "savefiles"):
        if entry.get("root") not in SAVE_ROOTS or not _is_windows_entry(appdata, entry):
            continue
        parts = [SAVE_ROOTS[entry["root"]], entry.get("path", "").replace("\\", "/").strip("/")]
        pattern = entry.get("pattern", "")
        if pattern.strip("*."):
            parts += ["**", pattern] if entry.get("recursive") == "1" else [pattern]
        path = paths.join_paths(*[part for part in parts if part])
        save_paths.append(storepaths.create_tokenized_path(path))
    return save_paths
