# Nintendo Wii U NUS packages: decrypting, verifying and installing them, and
# keeping the keys file up to date.

# Imports
import os

# Local imports
from joybox import command
from joybox import commandbase
from joybox import config
from joybox import fileops
from joybox import filebulk
from joybox import logger
from joybox import paths
from joybox import programs
from joybox import runoptions
from joybox import serialization
from joybox import webpage

# Run CDecrypt on the package's tmd and tik from inside the package dir; its return code
def run_decrypt_command(
    decrypt_tool,
    input_file_tmd,
    input_file_tik,
    nus_package_dir,
    flags = runoptions.CallFlags()):

    # Get decrypt command
    decrypt_cmd = [
        decrypt_tool,
        input_file_tmd,
        input_file_tik
    ]

    # Run decrypt command
    return command.run_returncode_command(
        cmd = decrypt_cmd,
        options = commandbase.create_command_options(
            cwd = nus_package_dir,
            output_paths = [nus_package_dir],
            blocking_processes = [decrypt_tool]),
        flags = flags)

# Remove the package dir's files that have a Wii U NUS package extension
def remove_wiiu_package_files(nus_package_dir, flags = runoptions.CallFlags()):
    for obj in paths.get_directory_contents(nus_package_dir):
        obj_path = paths.join_paths(nus_package_dir, obj)
        if not paths.is_path_file(obj_path):
            continue
        obj_ext = paths.get_filename_extension(obj_path)
        if obj_ext in config.NintendoWiiUFileType.cvalues():
            fileops.remove_file(
                src = obj_path,
                flags = flags)

# Decrypt Wii U NUS package
def decrypt_wiiu_nus_package(
    nus_package_dir,
    delete_original = False,
    flags = runoptions.CallFlags()):

    # Get tool
    decrypt_tool = programs.find_tool_program("CDecrypt")
    if not decrypt_tool:
        return False

    # Get input files
    input_file_tmd = paths.join_paths(nus_package_dir, "title.tmd")
    input_file_tik = paths.join_paths(nus_package_dir, "title.tik")
    if not os.path.exists(input_file_tmd) or not os.path.exists(input_file_tik):
        return False

    # Run decrypt command
    code = run_decrypt_command(
        decrypt_tool,
        input_file_tmd,
        input_file_tik,
        nus_package_dir,
        flags = flags)
    if code != 0:
        return False

    # Clean up
    if delete_original:
        remove_wiiu_package_files(nus_package_dir, flags = flags)

    # Should be decrypted now
    return True

# Verify Wii U NUS package
def verify_wiiu_nus_package(
    nus_package_dir,
    flags = runoptions.CallFlags()):

    # Test decrypting a copy of the package in a temporary directory
    with fileops.temporary_directory(flags = flags) as tmp_dir:
        if not tmp_dir:
            return False
        filebulk.copy_contents(
            src = nus_package_dir,
            dest = tmp_dir,
            flags = flags)
        return decrypt_wiiu_nus_package(
            nus_package_dir = tmp_dir,
            flags = flags)

# Get the title id a decrypted package's app xml names, or "" when it has none of 16 characters
def get_wiiu_package_title_id(package_dir, flags = runoptions.CallFlags()):
    app_xml_file = paths.join_paths(package_dir, "code", "app.xml")
    if not os.path.exists(app_xml_file):
        return ""
    app_titleid = ""
    app_xml_contents = serialization.read_text_file(
        src = app_xml_file,
        flags = flags)
    soup = webpage.parse_xml_page_source(app_xml_contents) if app_xml_contents else None
    if soup:
        for tag in soup.find_all("title_id"):
            app_titleid = tag.text
    return app_titleid if len(app_titleid) == 16 else ""

# Move a decrypted package's folders into a nand, under the title its id names
def move_wiiu_title_folders(package_dir, nand_dir, app_titleid, flags = runoptions.CallFlags()):
    title_dir = paths.join_paths(nand_dir, "usr", "title", app_titleid[:8].lower(), app_titleid[8:].lower())
    for obj in ["code", "content", "meta"]:
        success = fileops.make_directory(
            src = paths.join_paths(package_dir, obj),
            flags = flags)
        if not success:
            return False
        success = fileops.move_file_or_directory(
            src = paths.join_paths(package_dir, obj),
            dest = paths.join_paths(title_dir, obj),
            flags = flags)
        if not success:
            return False
    return True

# Install Wii U NUS package
def install_wiiu_nus_package(
    nus_package_dir,
    nand_dir,
    flags = runoptions.CallFlags()):

    # Decrypt a copy of the package in a temporary directory, then move it into the nand
    with fileops.temporary_directory(flags = flags) as tmp_dir:
        if not tmp_dir:
            return False
        filebulk.copy_contents(
            src = nus_package_dir,
            dest = tmp_dir,
            flags = flags)
        if paths.is_directory_empty(tmp_dir):
            return False
        success = decrypt_wiiu_nus_package(
            nus_package_dir = tmp_dir,
            flags = flags)
        if not success:
            return False
        app_titleid = get_wiiu_package_title_id(tmp_dir, flags)
        if not app_titleid:
            return False
        return move_wiiu_title_folders(tmp_dir, nand_dir, app_titleid, flags)

# Update Wii U keys file
def update_wiiu_keys(
    src_key_file,
    dest_key_file,
    flags = runoptions.CallFlags()):

    # Read keys
    key_sets = []
    for key_file in [dest_key_file, src_key_file]:
        key_contents = serialization.read_text_file(
            src = key_file,
            flags = flags)
        if key_contents is None:
            logger.log_error("Unable to read Wii U keys file %s" % key_file)
            return False
        key_sets.append({line.strip() for line in key_contents.splitlines() if line.strip()})

    # Write keys
    return serialization.write_text_file(
        src = dest_key_file,
        contents = "".join("%s\n" % key for key in sorted(set.union(*key_sets))),
        flags = flags)

######################################################
# Package folders
######################################################

# Decrypt, or else verify when asked, every NUS package under input_path, found by its title.tik
def process_wiiu_nus_packages(
    input_path,
    decrypt = False,
    verify = False,
    delete_originals = False,
    flags = runoptions.CallFlags()):
    for tik_file in paths.build_file_list_by_extensions(input_path, extensions = [".tik"]):
        if not tik_file.endswith("title.tik"):
            continue
        package_dir = paths.get_filename_directory(tik_file)
        if decrypt:
            decrypt_wiiu_nus_package(
                nus_package_dir = package_dir,
                delete_original = delete_originals,
                flags = flags)
        elif verify:
            verify_wiiu_nus_package(
                nus_package_dir = package_dir,
                flags = flags)
