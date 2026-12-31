# The Python functions agents may call, by the name a definition uses. Each takes a
# ToolContext and the call's checked arguments, and returns whether it worked and
# what to tell the model.

# Imports
import dataclasses

# Local imports
from joybox import runoptions
from joybox.agents import definitions
from joybox.agents import encryption
from joybox.agents import files
from joybox.agents import limits
from joybox.agents import locker
from joybox.agents import media

# What a function runs with: the sites it may use, the run's limiter for them, its flags, and
# what functions keep for later calls
@dataclasses.dataclass(frozen = True)
class ToolContext:
    sites: tuple
    limiter: limits.SiteLimiter
    flags: runoptions.CallFlags
    memory: dict = dataclasses.field(default_factory = dict)

    # Wait for a turn at every site the tool uses
    def take_turn(self):
        self.limiter.take_turn(self.sites)

FUNCTIONS = {
    "count_missing_media": media.count_missing_media,
    "list_missing_media": media.list_missing_media,
    "fetch_missing_media": media.fetch_missing_media,
    "find_files": locker.find_files,
    "count_files": locker.count_files,
    "show_folder": locker.show_folder,
    "list_largest_files": locker.list_largest_files,
    "find_duplicates": locker.find_duplicates,
    "check_backup": locker.check_backup,
    "list_missing_files": locker.list_missing_files,
    "move_files": locker.move_files,
    "rename_file": locker.rename_file,
    "recycle_files": locker.recycle_files,
    "restore_files": locker.restore_files,
    "open_items": files.open_items,
    "show_in_file_manager": files.show_in_file_manager,
    "show_details": files.show_details,
    "list_recent_files": files.list_recent_files,
    "copy_out": files.copy_out,
    "zip_items": files.zip_items,
    "find_recycled": files.find_recycled,
    "put_back": files.put_back,
    "encrypt_folder": encryption.encrypt_folder,
    "publish_files": encryption.publish_files,
    "list_public": encryption.list_public,
}

# Functions describing exactly what a call would change, by the function they are for. They take
# the same arguments, return lines, and raise CallRefused for a call that cannot be made
PREVIEWS = {
    "move_files": locker.preview_move_files,
    "rename_file": locker.preview_rename_file,
    "recycle_files": locker.preview_recycle_files,
    "restore_files": locker.preview_restore_files,
    "copy_out": files.preview_copy_out,
    "zip_items": files.preview_zip_items,
    "put_back": files.preview_put_back,
    "encrypt_folder": encryption.preview_encrypt_folder,
    "publish_files": encryption.preview_publish_files,
}

# Call a registered function by name
def call_function(name, context, arguments):
    return FUNCTIONS[name](context, **arguments)

# What a call to a function would change, line by line; empty when it has no preview
def preview_function(name, context, arguments):
    return PREVIEWS[name](context, **arguments) if name in PREVIEWS else []

# Refuse an agent whose tools name functions that are not registered
def check_functions(agent):
    for tool in agent.tools:
        if tool.function and tool.function not in FUNCTIONS:
            raise definitions.DefinitionError("%s.%s: unknown function %s" % (agent.name, tool.name, tool.function))
