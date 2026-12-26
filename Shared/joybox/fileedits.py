# Checking and editing text files in place: headers, string replacements,
# appended lines and sorted contents.

# Imports
import os
import re

# Local imports
from joybox import logger
from joybox import fileops
from joybox import runoptions
from joybox import serialization

###########################################################
# File checking utilities
###########################################################

# Determine if file is correctly headered
def is_file_correctly_headered(src, expected_header):
    if not os.path.isfile(src):
        return False
    if isinstance(expected_header, str):
        expected_header = bytes(expected_header, "utf-8")
    elif not isinstance(expected_header, bytes):
        return False
    return serialization.read_binary_file(src, length = len(expected_header)) == expected_header

###########################################################
# File content modification utilities
###########################################################

# The line breaks Python's universal newlines read a text file by
universal_newline_pattern = re.compile(r"\r\n|\r|\n")

# Apply string replacements to contents, skipping any without both a from and a to
def apply_replacements(contents, replacements):
    for entry in replacements:
        if entry["from"] and entry["to"]:
            contents = contents.replace(entry["from"], entry["to"])
    return contents

# Rewrite the file with each from/to replacement applied; False when it isn't a file,
# can't be read, or a replacement lacks a key
def replace_strings_in_file(src, replacements = (), flags = runoptions.CallFlags()):
    if not os.path.isfile(src):
        if flags.verbose:
            logger.log_info("Path %s is not a file" % src)
        return False
    if flags.verbose:
        logger.log_info("Replacing lines in file %s" % src)
    if flags.pretend_run:
        return True
    src_contents = serialization.read_text_file(src, flags = flags.having(verbose = False))
    if src_contents is None:
        return False
    try:
        new_contents = apply_replacements(src_contents, replacements)
    except KeyError as e:
        return fileops.report_failure("Unable to replace strings in file %s, a replacement lacks %s" % (src, e), e, flags)
    return serialization.write_text_file(src, new_contents, flags = runoptions.CallFlags(exit_on_failure = flags.exit_on_failure))

# Add the line at the end unless the file already has it, keeping the file's own line
# endings; False when it isn't a file or isn't UTF-8
def append_line_to_file(src, line, flags = runoptions.CallFlags()):
    try:
        if not os.path.isfile(src):
            if flags.verbose:
                logger.log_info("Path %s is not a file" % src)
            return False
        if flags.verbose:
            logger.log_info("Adding line '%s' to file %s" % (line, src))
        if not flags.pretend_run:
            # Appended as bytes, so the file keeps its own line endings
            src_bytes = serialization.read_binary_file(src, flags = flags.having(verbose = False))
            if src_bytes is None:
                return False
            src_lines = universal_newline_pattern.split(src_bytes.decode("utf-8"))
            if line in src_lines[:-1] or (src_lines[-1] and src_lines[-1] == line):
                return True
            separator = b"" if not src_bytes or src_bytes.endswith((b"\n", b"\r")) else b"\n"
            return serialization.write_binary_file(
                src, src_bytes + separator + (line + "\n").encode("utf-8"), flags = runoptions.CallFlags(exit_on_failure = flags.exit_on_failure))
        return True
    except UnicodeDecodeError as e:
        return fileops.report_failure("Unable to add line '%s' to file %s" % (line, src), e, flags)

# Rewrite the file with its lines in sorted order, each ending in a newline
def sort_file_contents(src, flags = runoptions.CallFlags()):
    if not os.path.isfile(src):
        if flags.verbose:
            logger.log_info("Path %s is not a file" % src)
        return False
    if flags.verbose:
        logger.log_info("Sorting contents of file %s" % src)
    if flags.pretend_run:
        return True
    src_contents = serialization.read_text_file(src, flags = flags.having(verbose = False))
    if src_contents is None:
        return False
    return serialization.write_text_file(
        src, "".join(line + "\n" for line in sorted(src_contents.splitlines())), flags = runoptions.CallFlags(exit_on_failure = flags.exit_on_failure))
