# Imports
import os
import os.path
import argparse
import dataclasses
import enum
import functools

# Local imports
from joybox import logger
from joybox import paths
from joybox import runoptions
from joybox import serialization

# Enum parser
def parse_enum_value(enum_type, enum_value):
    if isinstance(enum_value, enum_type):
        return enum_value
    if not hasattr(enum_type, "from_string"):
        return None
    return enum_type.from_string(enum_value)

# Enum argparse action
class EnumArgparseAction(argparse.Action):
    def __init__(self, option_strings, dest, type, **kwargs):
        self.enum_type = type
        super().__init__(option_strings, dest, type=str, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        if isinstance(values, list):
            result = [parse_enum_value(self.enum_type, v) for v in values]
        else:
            result = parse_enum_value(self.enum_type, values)
        setattr(namespace, self.dest, result)

# Help formatter
# Keeps the epilog's line breaks, since examples are commands, and shows a
# default only when there is one worth reading
class HelpFormatter(argparse.RawDescriptionHelpFormatter, argparse.ArgumentDefaultsHelpFormatter):
    def _get_help_string(self, action):
        if action.default in (None, False, [], "") or action.default is argparse.SUPPRESS:
            return action.help
        return super()._get_help_string(action)

# The folder holding each command's help text, one <command>.toml per command
def get_command_help_dir():
    return paths.join_paths(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "clidata")

# A command's help text, with its examples as (summary, command line) pairs
@dataclasses.dataclass(frozen = True)
class CommandHelp:
    description: str | None = None
    details: str | None = None
    examples: tuple = ()
    notes: tuple = ()
    see_also: tuple = ()
    section: str | None = None

# A command's help text from its data file; read once per command
@functools.cache
def load_command_help(command):
    data = serialization.read_toml_file(paths.join_paths(get_command_help_dir(), command + ".toml"), flags = runoptions.CallFlags(exit_on_failure = True))
    return CommandHelp(
        description = data.get("description"),
        details = data.get("details"),
        examples = tuple(tuple(example) for example in data.get("examples", [])),
        notes = tuple(data.get("notes", [])),
        see_also = tuple(data.get("see_also", [])),
        section = data.get("section"))

# Declares and reads a command's options, and describes them for -h and the man pages
class ArgumentParserCore:

    # The help text is read from the command's data file when command names one, and is
    # help_text otherwise
    def __init__(self, command = None, help_text = CommandHelp()):
        self.help_text = load_command_help(command) if command else help_text
        self.parser = argparse.ArgumentParser(
            description = self.help_text.description,
            epilog = self._build_epilog(),
            formatter_class = HelpFormatter)
        self._target = self.parser
        self._groups = []
        self._added = []
        self._declared: dict[argparse.Action, dict] = {}
        self._warned_unknown = set()

    # Build the text shown after the options in -h
    def _build_epilog(self):
        lines = []
        if self.help_text.details:
            lines += [self.help_text.details.strip(), ""]
        if self.help_text.examples:
            lines.append("examples:")
            for title, command in self.help_text.examples:
                lines += ["  # %s" % title, "  %s" % command, ""]
        if self.help_text.notes:
            lines.append("notes:")
            lines += ["  - %s" % note for note in self.help_text.notes]
            lines.append("")
        if self.help_text.see_also:
            lines.append("see also: %s" % ", ".join(self.help_text.see_also))
        return "\n".join(lines).strip() or None

    # Start a titled group; arguments added after this belong to it
    def add_group(self, title):
        group = self.parser.add_argument_group(title)
        self._groups.append(group)
        self._target = group
        return group

    # Expand long-option names so hyphen and underscore forms are interchangeable
    # (e.g. --pretend_run also accepts --pretend-run, and vice versa). This avoids
    # silently dropping a mistyped safety flag like --pretend-run.
    def _expand_arg_aliases(self, args):
        arg_names = list(args if isinstance(args, tuple) else (args,))
        aliases = []
        for name in arg_names:
            if not name.startswith("--"):
                continue
            if "_" in name:
                alt = name.replace("_", "-")
            elif "-" in name[2:]:
                alt = "--" + name[2:].replace("-", "_")
            else:
                continue
            if alt not in arg_names and alt not in aliases:
                aliases.append(alt)
        return tuple(arg_names) + tuple(aliases)

    # Add an argument to the current group, remembering what was declared
    # rather than the aliases, and the description before any decoration
    def _add_argument(self, args, description, **kwargs):
        declared = tuple(args if isinstance(args, tuple) else (args,))
        action = self._target.add_argument(*self._expand_arg_aliases(declared), **kwargs)
        self._declared[action] = {"flags": declared, "description": description, "choices": None}
        self._added.append((action, self._target))
        return action

    # Parse arguments
    def parse_args(self):
        return self.parser.parse_args()

    # Parse known arguments
    def parse_known_args(self):
        args, unknown = self.parser.parse_known_args()
        flagged = [u for u in unknown if u.startswith("-") and u not in self._warned_unknown]
        for u in flagged:
            self._warned_unknown.add(u)
        if flagged:
            logger.log_warning("Ignoring unrecognized argument(s): %s" % " ".join(flagged))
        return args, unknown

    # Check if the given name is a known argument
    def is_known_argument(self, name):
        return any(action.dest == name for action, _ in self._added)

    # Describe the parser as plain data, for generating documentation
    def describe(self):
        def describe_action(action):
            flags = self._declared[action]["flags"]
            default = action.default
            if isinstance(default, enum.Enum):
                default = str(default)
            elif isinstance(default, list):
                default = [str(value) for value in default]
            return {
                "flags": list(flags),
                "dest": action.dest,
                "positional": not action.option_strings,
                "takes_value": action.nargs != 0,
                "required": bool(action.required) or (not action.option_strings and action.nargs != "?"),
                "description": self._declared[action]["description"],
                "default": default,
                "choices": self._declared[action]["choices"] or ([str(choice) for choice in action.choices] if action.choices else None),
            }
        def describe_target(title, target):
            return {
                "title": title,
                "options": [describe_action(action) for action, added_to in self._added if added_to is target],
            }
        groups = [describe_target(None, self.parser)]
        groups += [describe_target(group.title, group) for group in self._groups]
        return {
            "description": self.help_text.description,
            "details": self.help_text.details,
            "examples": [list(example) for example in self.help_text.examples],
            "notes": list(self.help_text.notes),
            "see_also": list(self.help_text.see_also),
            "section": self.help_text.section,
            "groups": [group for group in groups if group["options"]],
        }

    # Resolved real path given for the named option; None when the option is undeclared or unset
    def get_path(self, argname):
        if not self.is_known_argument(argname):
            return None
        args, _ = self.parse_known_args()
        virt_path = vars(args).get(argname)
        if not virt_path:
            return None
        real_path = os.path.realpath(virt_path)
        return real_path

    # Resolved path given for the named option, quitting with an error when it does not exist
    def get_checked_path(self, argname):
        path = self.get_path(argname)
        if not path or not paths.does_path_exist(path):
            logger.log_error("Path '%s' does not exist" % path, quit_program = True)
        return path

    # Declare an option converted by value_type; a positional one becomes optional when it has a default
    def _add_typed_argument(self, args, value_type, default, required, description):
        is_positional = not args[0].startswith("-") if isinstance(args, tuple) else not args.startswith("-")
        if is_positional:
            return self._add_argument(args, description,
                default = default,
                nargs = "?" if default is not None else None,
                type = value_type,
                help = description)
        return self._add_argument(args, description,
            default = default,
            required = required,
            type = value_type,
            help = description)

    # Declare a text option; a positional one becomes optional when it has a default
    def add_string_argument(
        self,
        args,
        default = None,
        required = False,
        description = None):
        return self._add_typed_argument(args, str, default, required, description)

    # Declare the words left on the command line as one positional list, empty when there are none
    def add_words_argument(self, name, description = None):
        return self._add_argument((name,), description,
            nargs = "*",
            type = str,
            help = description)

    # Add string list argument
    # With several_per_flag, "-c a b" and "-c a -c b" both give ["a", "b"]
    def add_string_list_argument(
        self,
        args,
        default = None,
        required = False,
        description = None,
        several_per_flag = False):
        return self._add_argument(args, description,
            action = "extend" if several_per_flag else "append",
            nargs = "+" if several_per_flag else None,
            default = default,
            required = required,
            type = str,
            help = description)

    # Declare a whole-number option; a positional one becomes optional when it has a default
    def add_integer_argument(
        self,
        args,
        default = None,
        required = False,
        description = None):
        return self._add_typed_argument(args, int, default, required, description)

    # Declare an on/off flag that is False unless passed
    def add_boolean_argument(
        self,
        args,
        description = None):
        return self._add_argument(args, description,
            action = "store_true",
            help = description)

    # Declare an option parsed into a member of the enum, listing allowed values in help; allow_multiple takes several
    def add_enum_argument(
        self,
        args,
        arg_type,
        default = None,
        description = None,
        allow_multiple = False,
        required = False):
        enum_values = arg_type.values()
        quoted_enum_values = [f"'{value}'" for value in enum_values]
        metavar = (args if isinstance(args, tuple) else (args,))[-1].lstrip("-").upper()
        if allow_multiple:
            if default is not None:
                if not isinstance(default, list):
                    default = [default]
            else:
                default = []
            return self._add_argument(args, description,
                default = default,
                type = arg_type,
                action = EnumArgparseAction,
                choices = arg_type.values(),
                help = f"{description}.\nAllowed values are [{', '.join(quoted_enum_values)}]",
                nargs = "+",
                required = required,
                metavar = metavar)
        return self._add_argument(args, description,
            default = default,
            type = arg_type,
            action = EnumArgparseAction,
            choices = arg_type.values(),
            help = f"{description}.\nAllowed values are [{', '.join(quoted_enum_values)}]",
            required = required,
            metavar = metavar)

    # Declare a comma-delimited option whose allowed values come from the enum; the value stays an unparsed string
    def add_enum_list_argument(
        self,
        args,
        arg_type,
        description = None):
        enum_values = arg_type.values()
        quoted_enum_values = [f"'{value}'" for value in enum_values]
        action = self._add_argument(args, description,
            default = None,
            type = str,
            help = f"{description} (comma delimited).\nAllowed values are [{', '.join(quoted_enum_values)}]")
        self._declared[action]["choices"] = [str(value) for value in enum_values]
        return action
