# Ini files whose values can be worked out by a function.
#
# A value written as a call, such as jsonencode({...}), reads as what the function
# makes of its argument, so an ini file can hold structured settings:
#
#     locker_hetzner_sync_config = jsonencode({
#         "excluded_dirs": ["Temp/**"]
#         })
#
# An ini value goes on for as long as its lines are indented, so the closing line
# has to be as well. Lines starting with ; or # are comments there too.

# Imports
import configparser
import re

# Local imports
from joybox import serialization

# A value that is one call: a function's name and its whole argument
FUNCTION_CALL = re.compile(r"^([a-z]\w*)\((.*)\)$", re.DOTALL)

# What the lines of a written call after its first start with
CALL_INDENT = "    "

# A call whose argument the function cannot use. The message holds no part of the value,
# which may be a secret
class FunctionError(configparser.Error):
    pass

###########################################################
# Functions
###########################################################

# The argument, which must be JSON, as JSON on one line
def _encode_json(argument):
    return serialization.format_json_string(serialization.load_json_string(argument))

# What a value can call, by name
FUNCTIONS = {"jsonencode": _encode_json}

# What a value reads as: the function's result when it is a call to one, otherwise the value
# as it is. Raises FunctionError, naming the setting, for an argument the function cannot use
def evaluate_value(value, name = "value"):
    call = FUNCTION_CALL.match(value.strip()) if isinstance(value, str) else None
    if not call or call.group(1) not in FUNCTIONS:
        return value
    try:
        return FUNCTIONS[call.group(1)](call.group(2))
    except ValueError as e:
        raise FunctionError("%s has a %s() that can't be read: %s" % (name, call.group(1), e)) from e

# A jsonencode() call holding data, over several lines that are all indented after the first
def format_json_call(data):
    return "jsonencode(%s)" % serialization.format_json_string(data, indent = 4).replace("\n", "\n" + CALL_INDENT)

###########################################################
# Parser
###########################################################

# Works out calls as values are read. Nothing else is expanded, a % included
class FunctionInterpolation(configparser.Interpolation):
    # What the parser gives for a value as it was written
    def before_get(self, parser, section, option, value, defaults):
        del parser, defaults
        return evaluate_value(value, "%s in [%s]" % (option, section))

# An ini parser that works out calls; get with raw = True gives a value as it was written
class IniParser(configparser.ConfigParser):
    def __init__(self):
        super().__init__(interpolation = FunctionInterpolation())

    # Every value as it was written, as {section: {option: value}}
    def get_raw_values(self):
        return {section: dict(self.items(section, raw = True)) for section in self.sections()}
