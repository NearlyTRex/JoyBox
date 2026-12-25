# Imports

# Third-party imports
import pytest

# Local imports
from storebase_helpers import IDENTIFIER_ACCESSORS, SampleStore


@pytest.mark.parametrize("accessor,identifier_type,expected", IDENTIFIER_ACCESSORS)
def test_each_accessor_matches_a_direct_lookup(accessor, identifier_type, expected):
    store = SampleStore()

    assert getattr(store, accessor)() == store.get_identifier_key(identifier_type)


def test_an_unknown_identifier_type_has_no_key():
    assert SampleStore().get_identifier_key("not-a-type") is None
