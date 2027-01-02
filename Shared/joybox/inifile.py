# Ini files whose values can be worked out by a function.
#
# A value written as a call, such as jsonencode({...}), reads as what the function
# makes of its argument, so an ini file can hold structured settings:
#
#     locker_hetzner = jsonencode({
#         "name": "Hetzner"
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

# What the last line of a written call starts with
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

# A jsonencode() call holding data, over several lines; the last is indented too, so the value
# does not end before it
def format_json_call(data):
    text = serialization.format_json_string(data, indent = 4)
    return "jsonencode(%s%s)" % (text[:-1] + CALL_INDENT if "\n" in text else text[:-1], text[-1])

# A value the parser read raw, laid out to be written again; a call that can't be read stays as
# it is, for its error to be seen when it is used
def format_raw_value(value):
    try:
        evaluated = evaluate_value(value)
    except FunctionError:
        evaluated = value
    if evaluated != value:
        return format_json_call(serialization.load_json_string(evaluated))
    return value.replace("\n", "\n" + CALL_INDENT)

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

    # Every value as it can be written again, as {section: {option: value}}: a call as it was, not
    # what it gives. The parser drops indentation, without which the file could not be read back
    def get_raw_values(self):
        return {
            section: {option: format_raw_value(value) for option, value in self.items(section, raw = True)}
            for section in self.sections()}
