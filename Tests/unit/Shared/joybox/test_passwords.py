# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import passwords

HETZNER = config.PasswordProfileType.HETZNER
PIN = config.PasswordProfileType.PIN


###########################################################
# Making passwords
###########################################################

@pytest.mark.parametrize("profile", config.PasswordProfileType.members())
def test_a_password_follows_its_profiles_rules(profile):
    rules = passwords.PASSWORD_RULES[profile]

    made = passwords.generate_passwords(profile, count = 50)

    assert [len(password) for password in made] == [rules.length] * 50
    assert set("".join(made)) <= set(rules.get_alphabet())
    assert all(set(password) & set(kind) for password in made for kind in rules.kinds)
    assert all(password[0].isalnum() for password in made)


def test_a_hetzner_password_uses_only_what_hetzner_allows():
    allowed = set("^!$%/()=?+#-.,;:~*@{}_&")
    symbols = {character for character in passwords.PASSWORD_RULES[HETZNER].get_alphabet() if not character.isalnum()}

    assert symbols <= allowed
    assert passwords.PASSWORD_RULES[HETZNER].get_alphabet().isascii()


def test_a_simple_password_has_no_lookalikes():
    assert not set(passwords.PASSWORD_RULES[config.PasswordProfileType.SIMPLE].get_alphabet()) & set(passwords.LOOKALIKES)


def test_each_password_is_new():
    assert len(set(passwords.generate_passwords(HETZNER, count = 20))) == 20


def test_a_length_can_be_given_within_the_profiles_limits(caplog):
    assert [len(password) for password in passwords.generate_passwords(HETZNER, length = 128)] == [128]
    assert passwords.generate_passwords(HETZNER, length = 129) is None
    assert passwords.generate_passwords(PIN, length = 0) is None
    assert "A Hetzner password has 12 to 128 characters, not 129" in caplog.text


def test_at_least_one_password_has_to_be_asked_for(caplog):
    assert passwords.generate_passwords(PIN, count = 0) is None
    assert "at least one" in caplog.text
