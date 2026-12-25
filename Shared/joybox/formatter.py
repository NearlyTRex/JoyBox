# Imports
import os

# Local imports
from joybox import command
from joybox import runoptions

# Format C/C++ file
def format_cpp_file(
    src,
    style_name = None,
    style_inline = None,
    style_file = None,
    flags = runoptions.CallFlags()):

    # Get format command
    format_cmd = [
        "clang-format"
    ]
    if style_name:
        format_cmd += ["-style", style_name]
    elif style_inline:
        format_cmd += [f"-style={style_inline}"]
    elif style_file:
        format_cmd += ["-style", os.path.realpath(style_file)]
    format_cmd += [
        "-i", src
    ]

    # Run format command
    code = command.run_returncode_command(
        cmd = format_cmd,
        flags = flags)
    return code == 0
