# How far up a save path can be raised: from the single files and folders a source lists to the
# game's own folder, and never to one that holds other games or the game's program.

# Imports
import os
import re

# Local imports
from joybox import config
from joybox import storepaths

# Roots whose folders games share
PROFILE_TOKENS = (config.TOKEN_USER_PROFILE_DIR, config.TOKEN_USER_PUBLIC_DIR)

# Shortest name taken as a match when it is only part of the other
MIN_PARTIAL_NAME_LENGTH = 4

# Each profile folder on the way to one game's save paths, lower case, with what the game uses directly in it
def _get_used_folders(save_paths):
    used_folders = {}
    for path in save_paths:
        parts = path.lower().split(os.sep)
        if parts[0].upper() not in PROFILE_TOKENS:
            continue
        for count in range(1, len(parts) + 1):
            used_folders.setdefault(os.sep.join(parts[:count]), set()).update(parts[count:count + 1] or [""])
    return used_folders

# Profile folders, lower case, where games keep different things, such as a publisher's, from each
# game's save paths. Editions of one game use the same things, so theirs is not one
def find_shared_folders(games_save_paths):
    common_uses = {}
    for save_paths in games_save_paths:
        for folder, uses in _get_used_folders(save_paths).items():
            common_uses[folder] = common_uses[folder] & uses if folder in common_uses else uses
    shared_folders = set()
    for folder, uses in common_uses.items():
        while not uses and folder and folder not in shared_folders:
            shared_folders.add(folder)
            folder = os.path.dirname(folder)
    return shared_folders

# Letters and digits of a name, lower case
def _simplify_name(name):
    return re.sub(r"[\W_]+", "", str(name or "").lower())

# True when a folder's name is one of the game's, or either is part of the other
def _is_named_after(folder_name, game_names):
    folder_name = _simplify_name(folder_name)
    for game_name in map(_simplify_name, game_names):
        shorter, longer = sorted((folder_name, game_name), key = len)
        if folder_name == game_name or (len(shorter) >= MIN_PARTIAL_NAME_LENGTH and shorter in longer):
            return True
    return False

# True when a path part varies or is a file, so is something in a game's folder and not the folder
def _is_folder_content(part):
    return config.TOKEN_GLOB in part or part == config.TOKEN_STORE_USER_ID or bool(re.search(r"\.\w{1,8}$", part))

# The folders on a profile path that no other game uses, outermost first, each as how many of the
# path's parts it has; the path itself too unless it varies
def _get_own_folder_counts(parts, shared_folders):
    counts = []
    for count in range(storepaths.count_root_parts(parts) + 1, len(parts) + 1):
        part = parts[count - 1]
        if config.TOKEN_GLOB in part or (count < len(parts) and _is_folder_content(part)):
            break
        if os.sep.join(parts[:count]).lower() not in shared_folders:
            counts.append(count)
    return counts

# True when a folder is likely a publisher's: directly under the profile's shared folders, with
# only one folder used in it, or with one named after the game
def _is_publisher_folder(parts, count, uses, game_names):
    if any(_is_named_after(use, game_names) for use in uses):
        return True
    is_outermost = count == storepaths.count_root_parts(parts) + 1
    return is_outermost and count < len(parts) and len(uses) == 1 and not _is_folder_content(parts[count])

# Highest folder on a profile path that is the game's alone: one named after the game, else the
# first that isn't likely a publisher's
def _raise_profile_path(path, used_folders, game_names, shared_folders):
    parts = path.split(os.sep)
    counts = _get_own_folder_counts(parts, shared_folders)
    named_counts = [count for count in counts if _is_named_after(parts[count - 1], game_names)]
    for count in named_counts or counts:
        folder = os.sep.join(parts[:count])
        if named_counts or not _is_publisher_folder(parts, count, used_folders[folder.lower()], game_names):
            return folder
    return path

# The first save folder on a path into the install, whose other folders hold the game itself
def _raise_install_path(path):
    parts = path.split(os.sep)
    for count, part in enumerate(parts[:-1], start = 1):
        if part.lower().startswith("save") and config.TOKEN_GLOB not in part:
            return os.sep.join(parts[:count])
    return path

# One game's save paths, each raised to the highest folder that is safe to archive, without repeats
def raise_save_paths(save_paths, game_names, shared_folders):
    used_folders = _get_used_folders(save_paths)
    raised_paths = []
    for path in save_paths:
        root = path.split(os.sep)[0]
        if root in PROFILE_TOKENS:
            path = _raise_profile_path(path, used_folders, game_names, shared_folders)
        elif root == config.TOKEN_GAME_INSTALL_DIR:
            path = _raise_install_path(path)
        raised_paths.append(path)
    return list(dict.fromkeys(raised_paths))
