# Imports
import subprocess
import sys

# Third-party imports
import pytest

# Local imports
from secret_helpers import load_secretcache

pytestmark = pytest.mark.integration


###########################################################
# The kernel's keyring
#
# The module is loaded afresh, since the session turns off the shared one, and given a
# keyring of its own so nothing kept for real is read or forgotten.
###########################################################

REFERENCE = "op://Test/Item/field"
READ_ELSEWHERE = """
from joybox import secretcache
secretcache.SECRETS_KEYRING = %r
print(secretcache.read_secret(%r))
"""


@pytest.fixture
def cache():
    module = load_secretcache()
    module.SECRETS_KEYRING = b"joybox-test-secrets"
    if not module.keep_secret(REFERENCE, "probe", 5):
        pytest.skip("this system has no usable keyring")
    yield module
    library = module.get_library()
    library.keyctl_revoke(module.find_secrets_keyring(library))


def test_another_process_reads_what_was_kept_until_it_is_forgotten(cache):
    def read_elsewhere():
        script = READ_ELSEWHERE % (cache.SECRETS_KEYRING, REFERENCE)
        return subprocess.run([sys.executable, "-c", script], capture_output = True, text = True, check = True, start_new_session = True).stdout.strip()

    cache.keep_secret(REFERENCE, "a sëcret", 60)
    assert read_elsewhere() == "a sëcret"

    assert cache.forget_secrets() is True
    assert read_elsewhere() == "None"
