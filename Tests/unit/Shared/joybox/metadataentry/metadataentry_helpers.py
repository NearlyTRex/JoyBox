# Imports

# Local imports
from joybox import metadataentry


def build(**values):
    entry = metadataentry.MetadataEntry()
    for key, value in values.items():
        entry.set_value(key, value)
    return entry
