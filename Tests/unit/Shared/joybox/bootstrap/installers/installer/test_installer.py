# Local imports
from installer_helpers import build


###########################################################
# Abstract defaults
###########################################################

def test_the_base_reports_nothing_installed():
    base, _ = build()

    assert base.is_installed() is False
    assert base.get_package_status() is None


def test_the_base_does_not_claim_a_successful_action():
    # A subclass that forgets to override must not report success.
    base, _ = build()

    assert base.install() is False
    assert base.uninstall() is False


def test_the_base_update_backup_and_restore_are_harmless():
    base, connection = build()

    assert base.update() is True
    assert base.backup() is True
    assert base.restore() is True
    assert connection.calls == []
