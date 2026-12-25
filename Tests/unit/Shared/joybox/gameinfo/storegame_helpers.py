# Imports

# Local imports


class FakeStore:

    def __init__(self):
        self.asked = []

    def get_key(self):
        return "steam"

    def get_type(self):
        return "Steam"

    def get_install_dir(self):
        return "/steam/steamapps"

    def _key(self, name):
        self.asked.append(name)
        return name

    def get_info_identifier_key(self):
        return self._key("info_id")

    def get_install_identifier_key(self):
        return self._key("install_id")

    def get_launch_identifier_key(self):
        return self._key("launch_id")

    def get_download_identifier_key(self):
        return self._key("download_id")

    def get_asset_identifier_key(self):
        return self._key("asset_id")

    def get_metadata_identifier_key(self):
        return self._key("metadata_id")

    def get_page_identifier_key(self):
        return self._key("page_id")


IDENTIFIERS = [
    ("get_store_info_identifier", "info"),
    ("get_store_install_identifier", "install"),
    ("get_store_launch_identifier", "launch"),
    ("get_store_download_identifier", "download"),
    ("get_store_asset_identifier", "asset"),
    ("get_store_metadata_identifier", "metadata"),
    ("get_store_page_identifier", "page"),
]
