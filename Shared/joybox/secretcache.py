# Secrets kept between runs for a while, so 1Password is not asked again by each one.
#
# They go in the Linux kernel's keyring for this user: held in memory only, never in a file, and
# dropped by the kernel once their time is up or the computer restarts. Until then any program
# running as this user can read them without the approval 1Password would have asked for. Other
# systems have no such place, so nothing is kept there.

# Imports
import ctypes
import functools
import hashlib

# Local imports
from joybox import platform_info

# The library that talks to the keyring
KEYRING_LIBRARY = "libkeyutils.so.1"

# The user's own keyring, which all of their sessions share
USER_KEYRING = -4

# The keyring in it that holds the secrets, so they can be forgotten together
SECRETS_KEYRING = b"joybox-secrets"

# Everything for whoever holds the key, and for the user from any other session: to view, read,
# write, search and link it
KEY_PERMISSIONS = 0x3f1f0000

# The most bytes a key can hold
MAX_SECRET_BYTES = 32767

# The keyring library with its argument types set; None where there is none
@functools.cache
def get_library():
    if not platform_info.is_linux_platform():
        return None
    try:
        library = ctypes.CDLL(KEYRING_LIBRARY)
    except OSError:
        return None
    library.add_key.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int32]
    library.add_key.restype = ctypes.c_int32
    library.keyctl_search.argtypes = [ctypes.c_int32, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int32]
    library.keyctl_search.restype = ctypes.c_long
    library.keyctl_read.argtypes = [ctypes.c_int32, ctypes.c_char_p, ctypes.c_size_t]
    library.keyctl_read.restype = ctypes.c_long
    library.keyctl_setperm.argtypes = [ctypes.c_int32, ctypes.c_uint32]
    library.keyctl_set_timeout.argtypes = [ctypes.c_int32, ctypes.c_uint]
    library.keyctl_clear.argtypes = [ctypes.c_int32]
    library.keyctl_revoke.argtypes = [ctypes.c_int32]
    return library

# The name a reference's secret is kept under, which does not say what it is
def get_key_name(reference):
    return b"joybox:" + hashlib.sha256(reference.encode()).hexdigest().encode()

# The keyring that holds the secrets, made when asked to; None when there is none
def find_secrets_keyring(library, create = False):
    keyring = library.keyctl_search(USER_KEYRING, b"keyring", SECRETS_KEYRING, 0)
    if keyring <= 0 and create:
        keyring = library.add_key(b"keyring", SECRETS_KEYRING, None, 0, USER_KEYRING)
        if keyring > 0 and library.keyctl_setperm(keyring, KEY_PERMISSIONS) != 0:
            return None
    return keyring if keyring > 0 else None

# The secret kept for a reference; None when there is none or its time is up
def read_secret(reference):
    library = get_library()
    keyring = find_secrets_keyring(library) if library else None
    if not library or not keyring:
        return None
    key = library.keyctl_search(keyring, b"user", get_key_name(reference), 0)
    if key <= 0:
        return None
    buffer = ctypes.create_string_buffer(MAX_SECRET_BYTES)
    size = library.keyctl_read(key, buffer, MAX_SECRET_BYTES)
    return buffer.raw[:size].decode() if 0 < size <= MAX_SECRET_BYTES else None

# Keep a reference's secret for some seconds; whether it was kept. One that cannot be given its
# time limit is dropped again
def keep_secret(reference, value, seconds):
    library = get_library()
    data = value.encode()
    if not library or seconds <= 0 or len(data) > MAX_SECRET_BYTES:
        return False
    keyring = find_secrets_keyring(library, create = True)
    if not keyring:
        return False
    key = library.add_key(b"user", get_key_name(reference), data, len(data), keyring)
    if key <= 0:
        return False
    if library.keyctl_set_timeout(key, seconds) != 0 or library.keyctl_setperm(key, KEY_PERMISSIONS) != 0:
        library.keyctl_revoke(key)
        return False
    return True

# Forget every secret kept; False when they could not be
def forget_secrets():
    library = get_library()
    keyring = find_secrets_keyring(library) if library else None
    return not library or not keyring or library.keyctl_clear(keyring) == 0
