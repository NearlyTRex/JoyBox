# Imports

# Local imports
from joybox import arguments


def build(description = "Test parser"):
    return arguments.ArgumentParser(help_text = arguments.CommandHelp(description = description))


def package_parser():
    parser = build()
    parser.add_package_setup_arguments("emulator", "emulators", "Dolphin,PCSX2")
    return parser


def describe_options(parser):
    return {option["dest"]: option for group in parser.describe()["groups"] for option in group["options"]}
