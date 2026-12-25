# Imports
import os
import sys

# Third-party imports
import pytest

# Local imports
import joybox.bootstrap.installers as installers


# The helper modules beside this conftest are imported by name
_here = os.path.dirname(os.path.abspath(__file__))
if _here not in sys.path:
    sys.path.append(_here)


@pytest.fixture
def wordpress(isolated_settings, recording_connection):
    settings = isolated_settings
    settings.set_value("UserData.Wordpress", "wordpress_db_user", "wpuser")
    settings.set_value("UserData.Wordpress", "wordpress_db_name", "wpdatabase")
    settings.set_value("UserData.Wordpress", "wordpress_db_pass", "dbpass")
    settings.set_value("UserData.Wordpress", "wordpress_db_root_pass", "rootpass")
    settings.set_value("UserData.Wordpress", "wordpress_admin_user", "admin")
    settings.set_value("UserData.Wordpress", "wordpress_admin_pass", "adminpass")
    settings.set_value("UserData.Wordpress", "wordpress_admin_email", "a@joybox.test")
    return installers.Wordpress(recording_connection)
