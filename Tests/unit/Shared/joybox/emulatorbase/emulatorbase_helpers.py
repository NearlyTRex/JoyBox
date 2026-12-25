# Local imports
from joybox import emulatorbase


ROOT = "/emulators"


# The base with only its abstract steps filled in, to see the defaults
class Bare(emulatorbase.EmulatorBase):
    def setup(self, setup_params = None):
        return True

    def setup_offline(self, setup_params = None):
        return True


def build(config_values, name = "TestMulator", platforms = None):
    class TestEmulator(Bare):
        def get_name(self):
            return name

        def get_platforms(self):
            return platforms or []

        def get_config(self):
            return {name: config_values}

    return TestEmulator()
