# Imports
import os
import pathlib
import re
import types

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

# Folders of a Windows profile that hold every program's files, as Windows spells them, by lower case path
SHARED_PROFILE_FOLDERS = types.MappingProxyType({folder.lower(): folder for folder in (
    "AppData",
    "AppData/Local",
    "AppData/Local/Packages",
    "AppData/Local/VirtualStore",
    "AppData/Local/VirtualStore/Program Files",
    "AppData/Local/VirtualStore/Program Files (x86)",
    "AppData/LocalLow",
    "AppData/Roaming",
    "Desktop",
    "Documents",
    "Documents/My Games",
    "Downloads",
    "Music",
    "Pictures",
    "Saved Games",
    "Videos",
)})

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

# True when a path part is only wildcards: "*", "**" or "*.*"
def _is_bare_wildcard(part):
    return config.TOKEN_GLOB in part and not part.strip(config.TOKEN_GLOB + ".")

# How many leading parts of a split path name its root: the token, and under a profile the
# folders every program shares
def count_root_parts(parts):
    if parts[0] in (config.TOKEN_USER_PROFILE_DIR, config.TOKEN_USER_PUBLIC_DIR):
        for count in range(len(parts), 1, -1):
            if os.sep.join(parts[1:count]).lower() in SHARED_PROFILE_FOLDERS:
                return count
    return 1

# The path with the shared profile folders it starts with spelled as Windows does
def spell_shared_folders(path):
    parts = path.split(os.sep)
    count = count_root_parts(parts)
    if count == 1:
        return path
    return os.sep.join([parts[0], SHARED_PROFILE_FOLDERS[os.sep.join(parts[1:count]).lower()], *parts[count:]])

# The paths with shared folders spelled as Windows does, without those that another names or
# holds in any case. Of two spellings the one with the earlier capital stays
def merge_path_spellings(save_paths):
    merged_paths = {}
    for path in sorted(map(spell_shared_folders, save_paths), key = lambda path: (path.count(os.sep), path)):
        pure_path = pathlib.PurePath(path.lower())
        if not any(str(folder) in merged_paths for folder in (pure_path, *pure_path.parents)):
            merged_paths[str(pure_path)] = path
    return list(merged_paths.values())

# True when the path is a root token or shared profile folder, alone or with only wildcards
# under it, which would back up far more than one game
def is_catch_all_path(path):
    parts = path.split(os.sep)
    if parts[0] not in ROOT_TOKENS:
        return False
    return all(_is_bare_wildcard(part) for part in parts[count_root_parts(parts):])

# The paths without those under the game install token that the store's path to the same folder,
# installdir, already names: it or a folder it is in, or files inside it unless it is a save folder
def drop_repeated_install_paths(save_paths, installdir):
    if not installdir:
        return list(save_paths)
    known_paths = {path.lower() for path in save_paths}

    def is_repeated(path):
        if not path.startswith(config.TOKEN_GAME_INSTALL_DIR + os.sep):
            return False
        store_path = pathlib.PurePath(path.replace(config.TOKEN_GAME_INSTALL_DIR, installdir, 1).lower())
        if any(str(folder) in known_paths for folder in (store_path, *store_path.parents)):
            return True
        return not store_path.name.startswith("save") and any(
            known_path.startswith(str(store_path) + os.sep) for known_path in known_paths)
    return [path for path in save_paths if not is_repeated(path)]

# The entries of a folder one part of a save path names, wildcards included. Windows and DOS
# ignore case, so without an entry of that exact name any case matches
def _match_path_part(folder, part):
    if part == config.TOKEN_GLOB * 2:
        return paths.build_directory_list(folder, ignore_symlinks = True)
    exact_path = os.path.join(folder, part)
    if config.TOKEN_GLOB not in part and os.path.exists(exact_path):
        return [exact_path]
    pattern = re.compile(re.escape(part).replace(re.escape(config.TOKEN_GLOB), ".*"), re.IGNORECASE)
    return [os.path.join(folder, name) for name in paths.get_directory_contents(folder) if pattern.fullmatch(name)]

# The files and folders on disk an absolute save path names, each with its place in the save
# archive: relative_path, its wildcards filled in from the match
def find_save_path_matches(path, relative_path):
    path_parts = pathlib.Path(path).parts
    if not os.path.isabs(path):
        return []
    matches = [path_parts[0]]
    for part in path_parts[1:]:
        matches = list(dict.fromkeys(found for match in matches for found in _match_path_part(match, part)))

    # Only the parts from the first wildcard on differ between matches
    wildcards = [index for index, part in enumerate(path_parts) if config.TOKEN_GLOB in part]
    if not wildcards:
        return [(match, relative_path) for match in matches]
    fixed_count = wildcards[0]
    relative_parts = pathlib.Path(relative_path).parts
    relative_root = relative_parts[:len(relative_parts) - (len(path_parts) - fixed_count)]
    return [(match, os.path.join(*relative_root, *pathlib.Path(match).parts[fixed_count:])) for match in matches]

# A relative path under root, spelled as the folders and files already there are when only case differs
def match_existing_case(root, relative_path):
    path = root
    for part in pathlib.Path(relative_path).parts:
        path = next(iter(_match_path_part(path, part)), os.path.join(path, part))
    return path

# Rewrite a store or manifest save path's placeholders into JoyBox path tokens
# Install-dir placeholders become base_path when valid, else the game install token
def create_tokenized_path(path, base_path = None):

    # Replace tokens
    new_path = path
    new_path = new_path.replace("{EpicID}", "<storeUserId>")
    new_path = new_path.replace("{EpicId}", "<storeUserId>")
    new_path = re.sub(r"\{(64BitSteamID|Steam3AccountID)\}", "<storeUserId>", new_path, flags = re.IGNORECASE)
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
    if base_path is not None and paths.is_path_valid(base_path):
        new_path = new_path.replace("<base>", base_path)
    else:
        new_path = new_path.replace("<base>", config.TOKEN_GAME_INSTALL_DIR)

    # Condense runs of three or more wildcards, which match no more than one; "**" stays, as it spans folders
    new_path = re.sub(r"\*{3,}", config.TOKEN_GLOB, new_path)

    # Return path
    return spell_shared_folders(drop_repeated_root(paths.normalize_file_path(new_path)))
