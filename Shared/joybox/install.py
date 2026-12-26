# Imports
import os
import os.path

# Local imports
from joybox import config
from joybox import fileops
from joybox import paths
from joybox import archive
from joybox import runoptions

# Check if install image is mounted
def is_install_image_mounted(mount_dir):
    return paths.does_directory_contain_files(mount_dir)

# Unpack the install archive into the mount folder unless it already holds files
def mount_install_image(
    install_file,
    mount_dir,
    flags = runoptions.CallFlags()):
    if paths.is_directory_empty(mount_dir):
        return unpack_install_image(
            input_image = install_file,
            output_dir = mount_dir,
            flags = flags)
    return True

# Copy an install's files into a directory, leaving out the paths installs ignore
def copy_install_files(input_dir, output_dir, flags = runoptions.CallFlags()):
    for relative_path in paths.build_file_list(input_dir, options = paths.ListingOptions(use_relative_paths = True)):
        if relative_path.startswith(tuple(config.ignored_paths_install)):
            continue
        path_to = paths.join_paths(output_dir, relative_path)
        fileops.make_directory(
            src = paths.get_filename_directory(path_to),
            flags = flags)
        fileops.copy_file_or_directory(
            src = paths.join_paths(input_dir, relative_path),
            dest = path_to,
            flags = flags)

# Archive an install folder's files, minus the ignored install paths, into an image; optionally delete the folder; True when the image exists
def pack_install_image(
    input_dir,
    output_image,
    delete_original = False,
    flags = runoptions.CallFlags()):

    # Archive a copy of the install's files from a temporary directory
    with fileops.temporary_directory(flags = flags) as tmp_dir:
        if not tmp_dir:
            return False
        copy_install_files(input_dir, tmp_dir, flags)
        if not paths.does_directory_contain_files(tmp_dir):
            return False
        success = archive.create_archive_from_folder(
            archive_file = output_image,
            source_dir = tmp_dir,
            flags = flags)
        if not success:
            return False
    if delete_original:
        fileops.remove_directory(
            src = input_dir,
            flags = flags)
    return os.path.exists(output_image)

# Extract an install archive into a folder, optionally deleting the archive
def unpack_install_image(
    input_image,
    output_dir,
    delete_original = False,
    flags = runoptions.CallFlags()):
    return archive.extract_archive(
        archive_file = input_image,
        extract_dir = output_dir,
        delete_original = delete_original,
        flags = flags)
