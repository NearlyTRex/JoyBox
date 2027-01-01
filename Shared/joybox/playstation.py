# Imports
import os
import os.path
import struct
import zlib
import base64

# Local imports
from joybox import config
from joybox import command
from joybox import programs
from joybox import logger
from joybox import paths
from joybox import runoptions
from joybox import serialization
from joybox import fileops
from joybox import fileedits
from joybox import iso
from joybox import chd
from joybox import runtime

######################################################
# Sony PlayStation 3
######################################################

# Files a decrypted ps3 iso holds, and the header each starts with when the decryption held
PS3_DECRYPTED_HEADERS = [
    (("PS3_GAME", "LICDIR", "LIC.DAT"), "PS3LICDA"),
    (("PS3_GAME", "USRDIR", "EBOOT.BIN"), "SCE")
]

# Hex key text from a .dkey file, stripped; empty when the file is missing or unreadable
def get_ps3_decryption_key(dkey_file):
    if not os.path.exists(dkey_file):
        return ""
    return (serialization.read_text_file(dkey_file) or "").strip()

# Run a conversion command, logging the failure given when it does not succeed
def run_conversion_command(cmd, failure_message, flags = runoptions.CallFlags()):
    code = command.run_returncode_command(
        cmd = cmd,
        flags = flags)
    if code != 0:
        if flags.exit_on_failure:
            logger.log_error(failure_message, quit_program = True)
        return False
    return True

# Finish a conversion: check its result exists, then remove its source when asked
def finish_conversion(src, dest, delete_original = False, flags = runoptions.CallFlags()):
    if not os.path.exists(dest):
        return False
    if delete_original:
        fileops.remove_file(
            src = src,
            flags = flags)
    return True

# Encrypt or decrypt a ps3 iso with PS3Dec, in mode "e" or "d", using the key in a key file
def crypt_ps3_iso(mode, src_iso_file, dest_iso_file, dkey_file, failure_message, flags = runoptions.CallFlags()):
    crypt_tool = programs.find_tool_program("PS3Dec")
    if not crypt_tool:
        return False
    key = get_ps3_decryption_key(dkey_file)
    if len(key) == 0:
        if flags.exit_on_failure:
            logger.log_error("PS3 key file '%s' is invalid" % dkey_file, quit_program = True)
        return False
    if not run_conversion_command(
        [crypt_tool, mode, "key", key, src_iso_file, dest_iso_file], failure_message, flags):
        return False
    return os.path.exists(dest_iso_file)

# Re-encrypt a decrypted ps3 iso with PS3Dec and the .dkey key; True when the output exists
def encrypt_ps3_iso(
    iso_file_dec,
    iso_file_enc,
    dkey_file,
    flags = runoptions.CallFlags()):
    return crypt_ps3_iso(
        "e", iso_file_dec, iso_file_enc, dkey_file,
        "Unable to encrypt ps3 iso '%s' to '%s'" % (iso_file_dec, iso_file_enc),
        flags)

# Decrypt a ps3 iso with PS3Dec and the .dkey key; True when the output exists
def decrypt_ps3_iso(
    iso_file_enc,
    iso_file_dec,
    dkey_file,
    flags = runoptions.CallFlags()):
    return crypt_ps3_iso(
        "d", iso_file_enc, iso_file_dec, dkey_file,
        "Unable to decrypt ps3 iso '%s' to '%s'" % (iso_file_enc, iso_file_dec),
        flags)

# Check a file extracted from a decrypted ps3 iso, when there, has the header it should;
# a wrong one means the decryption key did not fit the iso
def is_ps3_file_decrypted(extract_dir, rel_path, header, dkey_file, iso_file, flags = runoptions.CallFlags()):
    file_path = paths.join_paths(extract_dir, *rel_path)
    if not os.path.exists(file_path) or fileedits.is_file_correctly_headered(file_path, header):
        return True
    if flags.exit_on_failure:
        logger.log_error("Decryption failure, %s '%s' has the wrong header (expected %s)." % (rel_path[-1], file_path, header))
        logger.log_error("It seems likely that the decryption key file '%s' is not compatible with '%s'" % (dkey_file, iso_file))
        runtime.quit_program()
    return False

# Decrypt to a .dec.iso beside the source, extract it, and check the LIC.DAT and EBOOT.BIN headers prove the key fit;
# the .dec.iso is always removed, and delete_original removes the input iso after a successful extraction
def extract_ps3_iso(
    iso_file,
    dkey_file,
    extract_dir,
    delete_original = False,
    flags = runoptions.CallFlags()):

    # Decrypt and extract, removing the decrypted scratch copy whatever the outcome
    iso_file_dec = paths.change_filename_extension(iso_file, ".dec.iso")
    try:
        success = decrypt_and_extract_ps3_iso(iso_file, iso_file_dec, dkey_file, extract_dir, flags)
    finally:
        fileops.remove_file(
            src = iso_file_dec,
            flags = flags)
    if not success:
        return False
    return finish_conversion(iso_file, extract_dir, delete_original, flags)

# Decrypt a ps3 iso to iso_file_dec, extract that copy, and check the extracted headers prove the key fit
def decrypt_and_extract_ps3_iso(iso_file, iso_file_dec, dkey_file, extract_dir, flags = runoptions.CallFlags()):
    success = decrypt_ps3_iso(
        iso_file_enc = iso_file,
        iso_file_dec = iso_file_dec,
        dkey_file = dkey_file,
        flags = flags)
    if not success:
        return False
    success = iso.extract_iso(
        iso_file = iso_file_dec,
        extract_dir = extract_dir,
        delete_original = False,
        flags = flags)
    if not success:
        return False
    for rel_path, header in PS3_DECRYPTED_HEADERS:
        if not is_ps3_file_decrypted(extract_dir, rel_path, header, dkey_file, iso_file, flags):
            return False
    return True

# Extract a ps3 chd within a scratch directory and decrypt it, checking the decryption held
def extract_and_decrypt_ps3_chd(chd_file, tmp_dir, flags = runoptions.CallFlags()):
    iso_tmp_dir = paths.join_paths(tmp_dir, "iso")
    raw_tmp_dir = paths.join_paths(tmp_dir, "raw")
    chd_basename = paths.get_filename_basename(chd_file)
    iso_bin_file = paths.join_paths(iso_tmp_dir, chd_basename + config.DiscImageFileType.ISO.cval())
    for directory in (iso_tmp_dir, raw_tmp_dir):
        fileops.make_directory(
            src = directory,
            flags = flags)
    success = chd.extract_disc_chd(
        chd_file = chd_file,
        binary_file = iso_bin_file,
        toc_file = paths.join_paths(iso_tmp_dir, chd_basename + ".toc"),
        flags = flags)
    if not success:
        return False
    return extract_ps3_iso(
        iso_file = iso_bin_file,
        dkey_file = paths.join_paths(paths.get_filename_directory(chd_file), chd_basename + ".dkey"),
        extract_dir = raw_tmp_dir,
        flags = flags)

# Whether a ps3 chd extracts and decrypts cleanly with the .dkey beside it, working in a temporary directory
def verify_ps3_chd(
    chd_file,
    flags = runoptions.CallFlags()):

    # Extract and decrypt in a temporary directory
    with fileops.temporary_directory(flags = flags) as tmp_dir:
        if not tmp_dir:
            return False
        return extract_and_decrypt_ps3_chd(chd_file, tmp_dir, flags)

# Unpack a psn pkg's content into extract_dir with PSNGetPkgInfo; True when the directory exists after
def extract_psn_pkg(
    pkg_file,
    extract_dir,
    delete_original = False,
    flags = runoptions.CallFlags()):
    script_cmd = programs.get_python_script_command("PSNGetPkgInfo")
    if not script_cmd:
        return False
    if not run_conversion_command(
        script_cmd + ["--content", extract_dir, pkg_file],
        "Unable to extract psn pkg '%s' to '%s'" % (pkg_file, extract_dir),
        flags):
        return False
    return finish_conversion(pkg_file, extract_dir, delete_original, flags)

######################################################
# Sony PlayStation Vita
######################################################

# Strip psv file
def strip_psv(
    src_psv_file,
    dest_psv_file,
    delete_original = False,
    flags = runoptions.CallFlags()):
    strip_tool = programs.find_tool_program("PSVStrip")
    if not strip_tool:
        return False
    if not run_conversion_command(
        [strip_tool, "-psvstrip", src_psv_file, dest_psv_file],
        "Unable to strip psv file '%s'" % src_psv_file,
        flags):
        return False
    return finish_conversion(src_psv_file, dest_psv_file, delete_original, flags)

# Unstrip psv file
def unstrip_psv(
    src_psv_file,
    src_psve_file,
    dest_psv_file,
    delete_original = False,
    flags = runoptions.CallFlags()):
    unstrip_tool = programs.find_tool_program("PSVStrip")
    if not unstrip_tool:
        return False
    if not run_conversion_command(
        [unstrip_tool, "-applypsve", src_psv_file, dest_psv_file, src_psve_file],
        "Unable to unstrip psv file '%s'" % src_psv_file,
        flags):
        return False
    return finish_conversion(src_psv_file, dest_psv_file, delete_original, flags)

# Run PSVTools with the arguments given, logging the failure given when it does not succeed
def run_psv_tools(args, failure_message, flags = runoptions.CallFlags()):
    script_cmd = programs.get_python_script_command("PSVTools")
    if not script_cmd:
        return False
    return run_conversion_command(script_cmd + args, failure_message, flags)

# Trim psv file
def trim_psv(
    src_psv_file,
    dest_psv_file,
    delete_original = False,
    flags = runoptions.CallFlags()):
    if not run_psv_tools(
        ["--trim", "-o", dest_psv_file, src_psv_file],
        "Unable to trim psv file '%s'" % src_psv_file,
        flags):
        return False
    return finish_conversion(src_psv_file, dest_psv_file, delete_original, flags)

# Untrim psv file
def untrim_psv(
    src_psv_file,
    dest_psv_file,
    delete_original = False,
    flags = runoptions.CallFlags()):
    if not run_psv_tools(
        ["--expand", "-o", dest_psv_file, src_psv_file],
        "Unable to untrim psv file '%s'" % src_psv_file,
        flags):
        return False
    return finish_conversion(src_psv_file, dest_psv_file, delete_original, flags)

# Verify psv file
def verify_psv(
    psv_file,
    flags = runoptions.CallFlags()):
    return run_psv_tools(
        ["--verify", psv_file],
        "Unable to verify psv file '%s'" % psv_file,
        flags)

# Turn one cartridge image format into another with a VCI-TOOLS program. Both hold the whole
# cartridge after a header of one size, and the programs miss failed writes, so a smaller result failed
def convert_cartridge_image(tool_name, src_file, dest_file, keys_file, delete_original = False, flags = runoptions.CallFlags()):
    if os.path.exists(dest_file):
        logger.log_error("Not converting '%s': '%s' already exists" % (src_file, dest_file))
        return False
    convert_tool = programs.find_tool_program(tool_name)
    if not convert_tool:
        return False
    file_args = [src_file, dest_file, keys_file] if tool_name == "VCITools" else [src_file, keys_file, dest_file]
    if not run_conversion_command(
        [convert_tool] + file_args,
        "Unable to convert cartridge image '%s' to '%s'" % (src_file, dest_file),
        flags):
        return False
    if flags.pretend_run:
        return True
    if not os.path.exists(dest_file) or paths.get_file_size(dest_file) < paths.get_file_size(src_file):
        logger.log_error("Converting '%s' left '%s' incomplete" % (src_file, dest_file))
        return False
    return finish_conversion(src_file, dest_file, delete_original, flags)

# Convert a vci to a psv, writing its cartridge keys to keys_file, which converting back needs
def convert_vci_to_psv(
    src_vci_file,
    dest_psv_file,
    keys_file,
    delete_original = False,
    flags = runoptions.CallFlags()):
    return convert_cartridge_image("VCITools", src_vci_file, dest_psv_file, keys_file, delete_original, flags)

# Convert a psv to a vci with that cartridge's own keys; False when the keys file is missing or another's
def convert_psv_to_vci(
    src_psv_file,
    dest_vci_file,
    keys_file,
    delete_original = False,
    flags = runoptions.CallFlags()):
    if not paths.is_path_file(keys_file):
        logger.log_error("No cartridge keys for '%s' at '%s'" % (src_psv_file, keys_file))
        return False
    return convert_cartridge_image("GC2VCI", src_psv_file, dest_vci_file, keys_file, delete_original, flags)

# Write the bare cartridge image in a psv or vci to img_file, with its keys beside the source
def dump_cartridge_image(
    src_file,
    img_file,
    flags = runoptions.CallFlags()):
    dump_tool = programs.find_tool_program("GC2IMG")
    if not dump_tool:
        return False
    if not run_conversion_command(
        [dump_tool, src_file, img_file],
        "Unable to dump cartridge image from '%s'" % src_file,
        flags):
        return False
    return finish_conversion(src_file, img_file, flags = flags)

# Run a VCI-TOOLS extractor into extract_dir, made first as they need it; True when it then holds files
def run_cartridge_extractor(tool_name, args, src_file, extract_dir, flags = runoptions.CallFlags()):
    extract_tool = programs.find_tool_program(tool_name)
    if not extract_tool:
        return False
    if not fileops.make_directory(
        src = extract_dir,
        flags = flags):
        return False
    if not run_conversion_command(
        [extract_tool, src_file] + args + [extract_dir],
        "Unable to extract '%s' to '%s'" % (src_file, extract_dir),
        flags):
        return False
    return flags.pretend_run or paths.does_directory_contain_files(extract_dir)

# Extract every partition's files from a psv, vci or bare cartridge image into extract_dir
def extract_cartridge_files(
    src_file,
    extract_dir,
    flags = runoptions.CallFlags()):
    return run_cartridge_extractor("ExtractGC", ["false"], src_file, extract_dir, flags)

# Extract the game in a psv or vci into extract_dir in NoNpDrm form, with its licence as work.bin
def extract_cartridge_nonpdrm(
    src_file,
    extract_dir,
    flags = runoptions.CallFlags()):
    return run_cartridge_extractor("GC2NoNpDrm", [], src_file, extract_dir, flags)

# Read param.sfo values
def read_param_sfo(sfo_file):
    data = serialization.read_binary_file(sfo_file)
    if data is None:
        return None
    try:
        magic, _, key_table, data_table, count = struct.unpack_from("<4sIIII", data, 0)
        if magic != b"\x00PSF":
            return None
        values = {}
        for index in range(count):
            key_offset, data_fmt, data_len, _, data_offset = struct.unpack_from("<HHIII", data, 20 + index * 16)
            key = data[key_table + key_offset:].split(b"\x00", 1)[0].decode("utf-8")
            raw = data[data_table + data_offset:data_table + data_offset + data_len]
            if data_fmt == 0x0404:
                values[key] = struct.unpack_from("<I", raw)[0]
            else:
                values[key] = raw.split(b"\x00", 1)[0].decode("utf-8")
        return values
    except (struct.error, UnicodeDecodeError):
        return None

# Find psv content root (the dir holding sce_sys/param.sfo)
def find_psv_content_root(search_dir, title_id):
    content_roots = []
    for root, dirs, _ in os.walk(search_dir):
        dirs.sort()
        sfo_file = paths.join_paths(root, "sce_sys", "param.sfo")
        if not os.path.isfile(sfo_file):
            continue
        sfo_values = read_param_sfo(sfo_file) or {}
        if sfo_values.get("TITLE_ID") == title_id:
            return root
        content_roots.append(root)
        dirs.clear()
    if len(content_roots) == 1:
        return content_roots[0]
    return None

######################################################
# Sony PlayStation Network
######################################################

# The psn package info fields kept, by the name PSNGetPkgInfo prints them under
PSN_PACKAGE_INFO_FIELDS = {
    "NPS Type": "nps_type",
    "Title ID": "title_id",
    "Title": "title",
    "Region": "region",
    "Content ID": "content_id",
    "Content Type": "content_type",
    "DRM Type": "drm_type",
    "Min FW": "min_fw",
    "Version": "version",
    "App Ver": "app_ver",
    "Size": "size"
}

# Get psn work.bin bytes from zrif string
def get_psn_workbin_bytes_from_zrif_string(zrif_str):
    try:
        zrif_base64 = b"eNpjYBgFo2AU0AsYAIElGt8MRJiDCAsw3xhEmIAIU4N4AwNdRxcXZ3+/EJCAkW6Ac7C7ARwYgviuQAaIdoPSzlDaBUo7QmknIM3ACIZM78+u7kx3VWYEAGJ9HV0="
        zrif_dict = list(zlib.decompress(base64.b64decode(zrif_base64)))
        zrif_str_bytes = base64.b64decode(zrif_str.encode("ascii"))
        zrif_decompressor = zlib.decompressobj(wbits=10, zdict=bytes(zrif_dict))
        workbin_bytes = zrif_decompressor.decompress(zrif_str_bytes)
        workbin_bytes += zrif_decompressor.flush()
        return workbin_bytes
    except (ValueError, zlib.error):
        return None

# A content id read out of a file, or None when it could not be read or is not text
def decode_content_id(data):
    if data is None:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None

# Content id stored at offset 0x30 of a pkg file; None when unreadable or not text
def get_psn_package_content_id(pkg_file):
    return decode_content_id(serialization.read_binary_file(pkg_file, offset = 0x30, length = 0x24))

# Get psn work.bin content id
def get_psn_workbin_content_id(workbin_file):
    return decode_content_id(serialization.read_binary_file(workbin_file, offset = 0x10, length = 0x24))

# Get psn fake.rif content id
def get_psn_fakerif_content_id(fakerif_file):
    return decode_content_id(serialization.read_binary_file(fakerif_file, offset = 0x50, length = 0x24))

# Parse the "Field: value" lines of a psn package's info, keeping the fields it knows
def parse_psn_package_info(info_output):
    info = {}
    for line in info_output.split("\n"):
        line_field, separator, line_value = line.partition(":")
        info_key = PSN_PACKAGE_INFO_FIELDS.get(line_field.strip())
        if separator and info_key:
            info[info_key] = line_value.strip()
    return info

# Title, region, content id and the other fields PSNGetPkgInfo reports for a pkg; None when it fails
def get_psn_package_info(
    pkg_file,
    flags = runoptions.CallFlags()):
    script_cmd = programs.get_python_script_command("PSNGetPkgInfo")
    if not script_cmd:
        return None
    info_output = command.run_output_command(
        cmd = script_cmd + [pkg_file],
        flags = flags)
    if not info_output:
        return None
    return parse_psn_package_info(info_output)

# Rename a pkg to <content id>.pkg in place, leaving an existing target alone; False without an id
def rename_psn_package_file(
    pkg_file,
    flags = runoptions.CallFlags()):
    content_id = get_psn_package_content_id(pkg_file)
    if not content_id:
        return False
    return fileops.move_file_or_directory(
        src = pkg_file,
        dest = paths.join_paths(paths.get_filename_directory(pkg_file), content_id + ".pkg"),
        transfer_options = fileops.TransferOptions(skip_existing = True),
        flags = flags)

# Rename a rap to <content id>.rap using the pkg of the same base name beside it; False without that pkg
def rename_psn_rap_file(
    rap_file,
    flags = runoptions.CallFlags()):
    pkg_file = paths.change_filename_extension(rap_file, ".pkg")
    if not paths.is_path_file(pkg_file):
        return False
    content_id = get_psn_package_content_id(pkg_file)
    if not content_id:
        return False
    return fileops.move_file_or_directory(
        src = rap_file,
        dest = paths.join_paths(paths.get_filename_directory(rap_file), content_id + ".rap"),
        transfer_options = fileops.TransferOptions(skip_existing = True),
        flags = flags)

# Rename psn work.bin file
def rename_psn_workbin_file(
    workbin_file,
    flags = runoptions.CallFlags()):
    content_id = get_psn_workbin_content_id(workbin_file)
    if not content_id:
        return False
    return fileops.move_file_or_directory(
        src = workbin_file,
        dest = paths.join_paths(paths.get_filename_directory(workbin_file), content_id + ".work.bin"),
        transfer_options = fileops.TransferOptions(skip_existing = True),
        flags = flags)

# Rename psn fake.rif file
def rename_psn_fakerif_file(
    fakerif_file,
    flags = runoptions.CallFlags()):
    content_id = get_psn_fakerif_content_id(fakerif_file)
    if not content_id:
        return False
    return fileops.move_file_or_directory(
        src = fakerif_file,
        dest = paths.join_paths(paths.get_filename_directory(fakerif_file), content_id + ".fake.rif"),
        transfer_options = fileops.TransferOptions(skip_existing = True),
        flags = flags)

######################################################
# Rom folders
######################################################

# The psv tool actions, in the order a set of options picks the one it names
PSV_ACTION_NAMES = [
    ("strip", "Strip"),
    ("unstrip", "Unstrip"),
    ("trim", "Trim"),
    ("untrim", "Untrim"),
    ("verify", "Verify"),
    ("vci_to_psv", "Convert to PSV"),
    ("psv_to_vci", "Convert to VCI"),
    ("image", "Dump image"),
    ("extract", "Extract files"),
    ("nonpdrm", "Extract NoNpDrm"),
]

# The file types each action reads, where it is not .psv alone
PSV_ACTION_EXTENSIONS = {
    "Convert to PSV": [".vci"],
    "Dump image": [".psv", ".vci"],
    "Extract files": [".psv", ".vci", ".img"],
    "Extract NoNpDrm": [".psv", ".vci"],
}

# The name of the first psv tool action set in the options, a map by option name; None when none is
def get_psv_action_name(options):
    for action, name in PSV_ACTION_NAMES:
        if options.get(action):
            return name
    return None

# The single-source psv conversions by action name: each one's function and the suffix of
# the file it writes beside the source
def _get_psv_conversions():
    return {
        "Strip": (strip_psv, "_stripped.psv"),
        "Trim": (trim_psv, "_trimmed.psv"),
        "Untrim": (untrim_psv, "_untrimmed.psv"),
    }

# The cartridge image conversions and extractions by action name: each one's function and the
# ending of what it writes beside the source
def _get_cartridge_conversions():
    return {
        "Convert to PSV": (convert_vci_to_psv, ".psv"),
        "Convert to VCI": (convert_psv_to_vci, ".vci"),
    }

def _get_cartridge_extractions():
    return {
        "Dump image": (dump_cartridge_image, ".img"),
        "Extract files": (extract_cartridge_files, "_files"),
        "Extract NoNpDrm": (extract_cartridge_nonpdrm, "_nonpdrm"),
    }

# Convert, dump or extract one cartridge image by its action name, writing the result beside it;
# dumping and extracting keep the source, since what they write cannot be checked against it
def _process_cartridge_image(image_file, action, delete_originals, flags):
    base_path = paths.join_paths(paths.get_filename_directory(image_file), paths.get_filename_basename(image_file))
    conversion = _get_cartridge_conversions().get(action)
    if conversion:
        convert, ending = conversion
        convert(image_file, base_path + ending, base_path + "-keys.bin", delete_originals, flags)
        return
    extraction = _get_cartridge_extractions().get(action)
    if extraction:
        extract, ending = extraction
        extract(image_file, base_path + ending, flags)

# Strip, unstrip, trim, untrim or verify one psv file by its action name, writing any
# result beside it with a suffix naming the action
def _process_psv_file(psv_file, action, delete_originals, flags):
    psv_dir = paths.get_filename_directory(psv_file)
    psv_basename = paths.get_filename_basename(psv_file)
    conversion = _get_psv_conversions().get(action)
    if conversion:
        convert, suffix = conversion
        convert(
            src_psv_file = psv_file,
            dest_psv_file = paths.join_paths(psv_dir, psv_basename + suffix),
            delete_original = delete_originals,
            flags = flags)
    elif action == "Unstrip":
        unstrip_psv(
            src_psv_file = psv_file,
            src_psve_file = paths.join_paths(psv_dir, psv_basename + ".psve"),
            dest_psv_file = paths.join_paths(psv_dir, psv_basename + "_unstripped.psv"),
            delete_original = delete_originals,
            flags = flags)
    elif action == "Verify":
        verify_psv(psv_file = psv_file, flags = flags)
    else:
        _process_cartridge_image(psv_file, action, delete_originals, flags)

# Run a psv tool action, named as get_psv_action_name names it, on every file it reads under input_path
def process_psv_files(
    input_path,
    action,
    delete_originals = False,
    flags = runoptions.CallFlags()):
    for psv_file in paths.build_file_list_by_extensions(input_path, extensions = PSV_ACTION_EXTENSIONS.get(action, [".psv"])):
        _process_psv_file(psv_file, action, delete_originals, flags)

# Rename every psn .rap, .pkg, .work.bin and .fake.rif under input_path to the content id it holds
def rename_psn_files(
    input_path,
    flags = runoptions.CallFlags()):
    for rap_file in paths.build_file_list_by_extensions(input_path, extensions = [".rap"]):
        rename_psn_rap_file(rap_file = rap_file, flags = flags)
    for pkg_file in paths.build_file_list_by_extensions(input_path, extensions = [".pkg"]):
        rename_psn_package_file(pkg_file = pkg_file, flags = flags)
    for bin_file in paths.build_file_list_by_extensions(input_path, extensions = [".bin"]):
        if bin_file.endswith(".work.bin"):
            rename_psn_workbin_file(workbin_file = bin_file, flags = flags)
    for rif_file in paths.build_file_list_by_extensions(input_path, extensions = [".rif"]):
        if rif_file.endswith(".fake.rif"):
            rename_psn_fakerif_file(fakerif_file = rif_file, flags = flags)
