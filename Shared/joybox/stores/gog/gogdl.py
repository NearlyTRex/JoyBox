# Imports

# Local imports
from joybox import programs
from joybox import logger

# HeroicGogDL's program, or the path config value named, and its auth json path; Nones,
# logged, when either is missing
def _find_gogdl_file(script_key = None):
    script = None
    auth_json = None
    if programs.is_tool_installed("HeroicGogDL"):
        if script_key:
            script = programs.get_tool_path_config_value("HeroicGogDL", script_key)
        else:
            script = programs.get_tool_program("HeroicGogDL")
        auth_json = programs.get_tool_path_config_value("HeroicGogDL", "auth_json")
    if not script or not auth_json:
        logger.log_error("HeroicGogDL was not found")
        return None, None
    return script, auth_json

# HeroicGogDL's program and auth json paths; Nones, logged, when either is missing
def find_gogdl_script():
    return _find_gogdl_file()

# HeroicGogDL's login script and auth json paths; Nones, logged, when either is missing
def find_gogdl_login_script():
    return _find_gogdl_file("login_script")
