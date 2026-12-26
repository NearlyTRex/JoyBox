# Local imports
from joybox import programcatalog

# What a tool's program data says about it
class ToolData:

    # The name the tool is registered under, which also files its program data
    NAME = ""

    # The tool's registered name
    def get_name(self):
        return self.NAME

    # Get config, from the tool's program data
    def get_config(self):
        return programcatalog.get_tool_config(self.get_name())

    # Get the files setup writes, by path, with their contents
    def get_config_files(self):
        return programcatalog.get_config_files(programcatalog.FAMILY_TOOLS, self.get_name())
