# Imports

# Third-party imports

# Local imports
from joybox import config, storebase


class SampleStore(storebase.StoreBase):

    def get_name(self):
        return "SampleStore"

    def get_key(self):
        return "teststore"

    def get_install_dir(self):
        return "/store/install"

    def get_identifier_keys(self):
        return {
            config.StoreIdentifierType.INFO: "info_id",
            config.StoreIdentifierType.INSTALL: "install_id",
            config.StoreIdentifierType.LAUNCH: "launch_id",
            config.StoreIdentifierType.DOWNLOAD: "download_id",
            config.StoreIdentifierType.ASSET: "asset_id",
            config.StoreIdentifierType.METADATA: "metadata_id",
            config.StoreIdentifierType.PAGE: "page_id",
        }


IDENTIFIER_ACCESSORS = [
    ("get_info_identifier_key", config.StoreIdentifierType.INFO, "info_id"),
    ("get_install_identifier_key", config.StoreIdentifierType.INSTALL, "install_id"),
    ("get_launch_identifier_key", config.StoreIdentifierType.LAUNCH, "launch_id"),
    ("get_download_identifier_key", config.StoreIdentifierType.DOWNLOAD, "download_id"),
    ("get_asset_identifier_key", config.StoreIdentifierType.ASSET, "asset_id"),
    ("get_metadata_identifier_key", config.StoreIdentifierType.METADATA, "metadata_id"),
    ("get_page_identifier_key", config.StoreIdentifierType.PAGE, "page_id"),
]
