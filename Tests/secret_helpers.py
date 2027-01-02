# Imports
import importlib.util

# Local imports
from joybox import secretcache


###########################################################
# The secret cache as it is outside the tests, whose session turns the shared one off
###########################################################

def load_secretcache():
    spec = importlib.util.spec_from_file_location("joybox.fresh_secretcache", secretcache.__file__)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
