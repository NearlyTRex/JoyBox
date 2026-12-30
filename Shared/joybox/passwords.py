# Imports
import dataclasses
import secrets
import string

# Local imports
from joybox import config
from joybox import logger

###########################################################
# Making passwords
#
# Each profile is the rules of a place a password is used. Characters come
# from the system's secure random source, and every kind a profile lists is in
# each password, since that is what sites check for.
###########################################################

# Characters read as one another, left out of passwords meant to be typed
LOOKALIKES = "0O1Il"

# The rules a password follows: its length, and the kinds of character it is made of
@dataclasses.dataclass(frozen = True)
class PasswordRules:
    length: int
    min_length: int
    max_length: int
    kinds: tuple

    # Every character a password may hold
    def get_alphabet(self):
        return "".join(self.kinds)

# Characters without the ones easily misread
def drop_lookalikes(characters):
    return "".join(character for character in characters if character not in LOOKALIKES)

# Letters of both cases and digits, each its own kind
LETTERS_AND_DIGITS = (string.ascii_lowercase, string.ascii_uppercase, string.digits)

PASSWORD_RULES = {
    config.PasswordProfileType.STRONG: PasswordRules(24, 12, 256, LETTERS_AND_DIGITS + ("!@#$%^&*()-_=+",)),
    config.PasswordProfileType.MAXIMUM: PasswordRules(64, 32, 256, LETTERS_AND_DIGITS + (string.punctuation,)),

    # Hetzner takes 12 to 128 characters with all four kinds. Its other symbols are left out: some
    # are not ASCII, which SSH clients encode differently, and the rest need quoting in a shell or JSON.
    config.PasswordProfileType.HETZNER: PasswordRules(40, 12, 128, LETTERS_AND_DIGITS + ("-._+=",)),
    config.PasswordProfileType.SIMPLE: PasswordRules(20, 12, 256, tuple(drop_lookalikes(kind) for kind in LETTERS_AND_DIGITS)),
    config.PasswordProfileType.PIN: PasswordRules(8, 4, 32, (string.digits,)),
}

# One password by a profile's rules, starting with a letter or digit so that no program takes it for an
# option. Drawn again until every kind is in it, which keeps each allowed password equally likely.
def generate_password(rules, length):
    alphabet = rules.get_alphabet()
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if password[0].isalnum() and all(any(character in kind for character in password) for kind in rules.kinds):
            return password

# Passwords for a profile, at its usual length unless given one; None, logged, for a length
# the profile does not allow or a count below one
def generate_passwords(profile, length = None, count = 1):
    rules = PASSWORD_RULES[profile]
    length = rules.length if length is None else length
    if not rules.min_length <= length <= rules.max_length:
        logger.log_error("A %s password has %d to %d characters, not %d" % (profile, rules.min_length, rules.max_length, length))
        return None
    if count < 1:
        logger.log_error("Ask for at least one password")
        return None
    return [generate_password(rules, length) for _ in range(count)]
