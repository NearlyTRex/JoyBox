# Imports
import os
import re

# Local imports
from joybox import config
from joybox import paths

# Tokens a tokenized save path can be rooted at
ROOT_TOKENS = (
    config.TOKEN_USER_PROFILE_DIR,
    config.TOKEN_USER_PUBLIC_DIR,
    config.TOKEN_GAME_INSTALL_DIR,
    config.TOKEN_STORE_INSTALL_DIR,
)

# The path from the last root token in it on, so a path that repeats its root partway through
# (a full path pasted after a folder placeholder) starts at the real root
def drop_repeated_root(path):
    parts = path.split(os.sep)
    root_indexes = [index for index, part in enumerate(parts) if part in ROOT_TOKENS]
    if not root_indexes:
        return path
    return os.sep.join(parts[root_indexes[-1]:])

# True when the path starts at a root token; manifest entries also hold drive paths, registry
# keys, stray folder names and notes, none of which can be backed up
def is_rooted_path(path):
    return path.split(os.sep)[0] in ROOT_TOKENS

# True when the path is only wildcards under a root token, which would back up the whole root
def is_catch_all_path(path):
    parts = path.split(os.sep)
    if len(parts) < 2 or parts[0] not in ROOT_TOKENS:
        return False
    return all(part and set(part) == {config.TOKEN_GLOB} for part in parts[1:])

# Rewrite a store or manifest save path's placeholders into JoyBox path tokens
# Install-dir placeholders become base_path when valid, else the game install token
def create_tokenized_path(path, base_path = None):

    # Replace tokens
    new_path = path
    new_path = new_path.replace("{EpicID}", "<storeUserId>")
    new_path = new_path.replace("{EpicId}", "<storeUserId>")
    new_path = new_path.replace("{UserDir}", "<home>")
    new_path = new_path.replace("{UserProfile}", "<home>")
    new_path = new_path.replace("%USERPROFILE%", "<home>")
    new_path = new_path.replace("%userprofile%", "<home>")
    new_path = new_path.replace("{InstallDir}", "<base>")
    new_path = new_path.replace("{UserSavedGames}", "<home>/Saved Games")
    new_path = new_path.replace("{AppData}/../Roaming", "<winAppData>")
    new_path = new_path.replace("{AppData}/../Roaming".lower(), "<winAppData>")
    new_path = new_path.replace("{AppData}/../LocalLow", "<winAppDataLocalLow>")
    new_path = new_path.replace("{AppData}/../LocalLow".lower(), "<winAppDataLocalLow>")
    new_path = new_path.replace("{AppData}", "<winLocalAppData>")
    new_path = new_path.replace("<storeUserId>", config.TOKEN_STORE_USER_ID)
    new_path = new_path.replace("<winPublic>", config.TOKEN_USER_PUBLIC_DIR)
    new_path = new_path.replace("<winDir>", config.TOKEN_USER_PROFILE_DIR + "/AppData/Local/VirtualStore")
    new_path = new_path.replace("<winAppData>", config.TOKEN_USER_PROFILE_DIR + "/AppData/Roaming")
    new_path = new_path.replace("<winAppDataLocalLow>", config.TOKEN_USER_PROFILE_DIR + "/AppData/LocalLow")
    new_path = new_path.replace("<winLocalAppData>", config.TOKEN_USER_PROFILE_DIR + "/AppData/Local")
    new_path = new_path.replace("<winProgramData>", config.TOKEN_USER_PROFILE_DIR + "/AppData/Local/VirtualStore")
    new_path = new_path.replace("<winDocuments>", config.TOKEN_USER_PROFILE_DIR + "/Documents")
    new_path = new_path.replace("<home>", config.TOKEN_USER_PROFILE_DIR)
    new_path = new_path.replace("<root>", config.TOKEN_STORE_INSTALL_DIR)
    if paths.is_path_valid(base_path):
        new_path = new_path.replace("<base>", base_path)
    else:
        new_path = new_path.replace("<base>", config.TOKEN_GAME_INSTALL_DIR)

    # Condense runs of three or more wildcards, which match no more than one; "**" stays, as it spans folders
    new_path = re.sub(r"\*{3,}", config.TOKEN_GLOB, new_path)

    # Return path
    return drop_repeated_root(paths.normalize_file_path(new_path))
