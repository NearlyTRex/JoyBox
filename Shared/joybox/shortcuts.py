# Imports
import os
import struct
import ntpath

# Local imports
from joybox import logger
from joybox import modules
from joybox import paths
from joybox import programs
from joybox import text

# Get the target, working directory and arguments of a parsed link file with a full path, under a base path
def get_parsed_link_info(lnk, lnk_base_path):
    lnk_offset_path = paths.get_filename_drive_offset(paths.normalize_file_path(lnk.link_info.path))
    lnk_working_dir = "."
    if lnk.link_flags.HasWorkingDir:
        lnk_working_dir = paths.normalize_file_path(lnk.work_dir)
    lnk_arguments = []
    if lnk.link_flags.HasArguments:
        lnk_arguments = text.split_by_enclosed_substrings(lnk.arguments.strip("\x00"), "\"", "\"")
    lnk_target = paths.normalize_file_path(os.path.join(lnk_base_path, lnk_offset_path))
    if ntpath.isabs(lnk_working_dir):
        lnk_cwd = paths.normalize_file_path(os.path.join(lnk_base_path, paths.get_directory_drive_offset(lnk_working_dir)))
    else:
        lnk_cwd = paths.normalize_file_path(os.path.join(paths.get_filename_directory(lnk_target), lnk_working_dir))
    return {"target": lnk_target, "cwd": lnk_cwd, "args": lnk_arguments}

# Target, working directory and arguments of a Windows .lnk shortcut, mapped under the base
# path through PyLnk; empty values when either path is invalid or parsing fails
def get_link_info(lnk_path, lnk_base_path):
    pylnk = modules.import_python_module_file(
        module_path = programs.get_tool_program("PyLnk"),
        module_name = "pylnk")
    info = {"target": "", "cwd": "", "args": []}
    if pylnk is None or not paths.is_path_valid(lnk_path) or not os.path.isfile(lnk_path) or not lnk_path.endswith(".lnk"):
        return info
    if not paths.is_path_valid(lnk_base_path) or not os.path.isdir(lnk_base_path):
        return info
    try:
        lnk = pylnk.Lnk(lnk_path)
        if lnk.link_info:
            info = get_parsed_link_info(lnk, lnk_base_path)
    except (OSError, ValueError, KeyError, struct.error, pylnk.FormatException) as e:
        logger.log_error(e)
    return info
