# Imports
import importlib
import stat
import struct
import unicodedata

# Local imports
from joybox import fileops
from joybox import logger
from joybox import paths
from joybox import serialization
from joybox import symlinks

# Get machfs, imported on first use
def _get_machfs():
    return importlib.import_module("machfs")

# Volume signatures, 1024 bytes into the volume
HFS_SIGNATURE = b"BD"
hfsplus_signatures = [b"H+", b"HX"]

# Classic HFS volume name, a Pascal string in the master directory block
HFS_VOLUME_NAME_OFFSET = 0x24
HFS_VOLUME_NAME_MAX_LENGTH = 27

# Apple partition map
APM_SIGNATURE = b"ER"
APM_ENTRY_SIGNATURE = b"PM"
APM_HFS_PARTITION_TYPE = b"Apple_HFS"
APM_DEFAULT_BLOCK_SIZE = 512

# Seconds from the HFS epoch (1904) to the Unix epoch (1970) and to the AppleDouble epoch (2000)
HFS_TO_UNIX_SECONDS = 2082844800
HFS_TO_APPLEDOUBLE_SECONDS = 3029529600

# AppleDouble entries
APPLEDOUBLE_MAGIC = 0x00051607
APPLEDOUBLE_VERSION = 0x00020000
APPLEDOUBLE_ENTRY_RESOURCE_FORK = 2
APPLEDOUBLE_ENTRY_FILE_DATES = 8
APPLEDOUBLE_ENTRY_FINDER_INFO = 9
APPLEDOUBLE_UNKNOWN_DATE = -0x80000000

# HFS+ volume header
HFSPLUS_BLOCK_SIZE_OFFSET = 40
HFSPLUS_EXTENTS_FILE_OFFSET = 192
HFSPLUS_CATALOG_FILE_OFFSET = 272

# HFS+ catalog
HFSPLUS_ROOT_PARENT_ID = 1
HFSPLUS_ROOT_FOLDER_ID = 2
HFSPLUS_EXTENTS_FILE_ID = 3
HFSPLUS_CATALOG_FILE_ID = 4
HFSPLUS_FOLDER_RECORD = 1
HFSPLUS_FILE_RECORD = 2
HFSPLUS_DATA_FORK = 0x00
HFSPLUS_RESOURCE_FORK = 0xFF
HFSPLUS_LEAF_NODE = -1
HFSPLUS_HARD_LINK_FINDER_INFO = b"hlnkhfs+"
HFSPLUS_COMPRESSED_FLAG = 0x20

# Filesystem internals at the root of an HFS+ volume
HFSPLUS_PRIVATE_DATA_NAME = "\0\0\0\0HFS+ Private Data"
hfsplus_private_names = [HFSPLUS_PRIVATE_DATA_NAME, ".HFS+ Private Directory Data\r", ".journal", ".journal_info_block"]

# Bytes read from the image at a time
HFSPLUS_CHUNK_SIZE = 8 * 1024 * 1024

###########################################################
# Volumes
###########################################################

# Get hfs volume info
# An HFS volume that wraps an HFS+ volume gives the HFS+ volume inside it
def get_hfs_volume_info(image_file, offset, length):
    mdb = serialization.read_binary_file(image_file, offset = offset + 1024, length = 0x82)
    if not mdb or len(mdb) < 0x82:
        return None
    signature = mdb[0:2]
    if signature in hfsplus_signatures:
        return (offset, length, signature)
    if signature != HFS_SIGNATURE:
        return None
    if mdb[0x7C:0x7E] in hfsplus_signatures:
        allocation_block_size = struct.unpack(">I", mdb[0x14:0x18])[0]
        allocation_start = struct.unpack(">H", mdb[0x1C:0x1E])[0]
        embed_start, embed_count = struct.unpack(">HH", mdb[0x7E:0x82])
        embedded_offset = offset + allocation_start * 512 + embed_start * allocation_block_size
        return (embedded_offset, embed_count * allocation_block_size, mdb[0x7C:0x7E])
    return (offset, length, signature)

# Find apm partition
# Returns (start_block, block_count) of the first partition of a type, reading entries spaced entry_size apart
def find_apm_partition(image_file, entry_size, partition_type):
    entry_count = 1
    index = 0
    while index < entry_count:
        entry = serialization.read_binary_file(image_file, offset = entry_size * (index + 1), length = 80)
        if not entry or len(entry) < 80 or entry[0:2] != APM_ENTRY_SIGNATURE:
            return None
        entry_count, start_block, block_count = struct.unpack(">III", entry[4:16])
        if entry[48:80].rstrip(b"\0") == partition_type:
            return (start_block, block_count)
        index += 1
    return None

# (offset, length, signature) of the HFS partition an Apple partition map lists, trying
# 512-byte and the map's own block sizes for entries and units; None when none is readable
def _find_apm_hfs_volume(image_file, header):
    block_size = struct.unpack(">H", header[2:4])[0] or APM_DEFAULT_BLOCK_SIZE
    for entry_size in sorted({APM_DEFAULT_BLOCK_SIZE, block_size}):
        partition = find_apm_partition(image_file, entry_size, APM_HFS_PARTITION_TYPE)
        if not partition:
            continue
        start_block, block_count = partition
        for unit_size in sorted({entry_size, block_size}):
            volume_info = get_hfs_volume_info(image_file, start_block * unit_size, block_count * unit_size)
            if volume_info:
                return volume_info
    return None

# Find hfs volume
# Returns (offset, length, signature) of the HFS or HFS+ volume in a disc image, or None
def find_hfs_volume(image_file):
    header = serialization.read_binary_file(image_file, length = 4)
    if not header or len(header) < 4:
        return None

    # Volume behind an Apple partition map
    # CD maps often give 2048-byte blocks yet space their entries and count their partitions in 512 bytes
    if header[0:2] == APM_SIGNATURE:
        return _find_apm_hfs_volume(image_file, header)

    # Bare volume, as on hybrids that lay ISO 9660 over an HFS volume without a partition map
    return get_hfs_volume_info(image_file, 0, paths.get_file_size(image_file))

# Name of the HFS+ volume at an offset: its root folder's catalog name; None when unreadable
def get_hfsplus_volume_name(image_file, volume_offset):
    try:
        volume = read_hfsplus_volume(image_file, volume_offset)
    except (ValueError, struct.error):
        return None
    roots = volume["children"].get(HFSPLUS_ROOT_PARENT_ID, [])
    return roots[0]["name"] if roots else None

# Name of the classic HFS volume at an offset: the Pascal string in the master directory block find_hfs_volume read; None when empty
def get_classic_hfs_volume_name(image_file, volume_offset):
    mdb = serialization.read_binary_file(image_file, offset = volume_offset + 1024, length = HFS_VOLUME_NAME_OFFSET + 1 + HFS_VOLUME_NAME_MAX_LENGTH)
    if mdb is None:
        return None
    name_length = min(mdb[HFS_VOLUME_NAME_OFFSET], HFS_VOLUME_NAME_MAX_LENGTH)
    name_start = HFS_VOLUME_NAME_OFFSET + 1
    return mdb[name_start:name_start + name_length].decode("mac_roman") or None

# Name of the HFS or HFS+ volume in a disc image or device, or None when there is none readable
def get_hfs_volume_name(image_file):
    try:
        volume_info = find_hfs_volume(image_file)
    except OSError:
        return None
    if not volume_info:
        return None
    volume_offset, _, volume_signature = volume_info
    if volume_signature in hfsplus_signatures:
        return get_hfsplus_volume_name(image_file, volume_offset)
    return get_classic_hfs_volume_name(image_file, volume_offset)

###########################################################
# Files
###########################################################

# Get local filename
# HFS names may hold "/" but never ":", so they swap, as macOS does
def get_local_filename(hfs_name):
    local_name = unicodedata.normalize("NFC", hfs_name).replace("/", ":")
    if local_name in ["", ".", ".."] or "\0" in local_name:
        return None
    return local_name

# HFS seconds-since-1904 as AppleDouble seconds-since-2000; zero (unset) becomes the unknown-date marker
def convert_hfs_date_to_appledouble(hfs_date):
    if not hfs_date:
        return APPLEDOUBLE_UNKNOWN_DATE
    return hfs_date - HFS_TO_APPLEDOUBLE_SECONDS

# Check if finder info needs appledouble
def does_finder_info_need_appledouble(finder_info, resource_fork_size):
    if resource_fork_size:
        return True
    if struct.unpack(">H", finder_info[8:10])[0]:
        return True
    return finder_info[0:4] not in [b"\0\0\0\0", b"    "] or finder_info[4:8] not in [b"\0\0\0\0", b"    "]

# Build appledouble
# Finder info, dates and resource fork, in the layout of a macOS ._ file
def build_appledouble(finder_info, dates, resource_fork):
    created, modified, backed_up = dates
    file_dates = struct.pack(">iiii",
        convert_hfs_date_to_appledouble(created),
        convert_hfs_date_to_appledouble(modified),
        convert_hfs_date_to_appledouble(backed_up),
        convert_hfs_date_to_appledouble(modified))
    entries = [
        (APPLEDOUBLE_ENTRY_FILE_DATES, file_dates),
        (APPLEDOUBLE_ENTRY_FINDER_INFO, finder_info.ljust(32, b"\0")[:32]),
        (APPLEDOUBLE_ENTRY_RESOURCE_FORK, bytes(resource_fork))
    ]
    header = struct.pack(">II16sH", APPLEDOUBLE_MAGIC, APPLEDOUBLE_VERSION, b"", len(entries))
    offset = len(header) + 12 * len(entries)
    descriptors = b""
    for entry_id, entry_data in entries:
        descriptors += struct.pack(">III", entry_id, offset, len(entry_data))
        offset += len(entry_data)
    return header + descriptors + b"".join(entry_data for _, entry_data in entries)

# Write mac metadata
# The AppleDouble file when there is anything for it to hold, then the modified date
def write_mac_metadata(
    local_path,
    finder_info,
    dates,
    resource_fork,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    if does_finder_info_need_appledouble(finder_info, len(resource_fork)):
        success = fileops.touch_file(
            src = paths.join_paths(paths.get_filename_directory(local_path), "._" + paths.get_filename_file(local_path)),
            contents = build_appledouble(finder_info, dates, resource_fork),
            contents_mode = "wb",
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if not success:
            return False
    if dates[1]:
        fileops.set_file_modified_time(
            src = local_path,
            timestamp = dates[1] - HFS_TO_UNIX_SECONDS,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
    return True

###########################################################
# HFS
###########################################################

# Write a machfs file's data fork to local_path, with its finder info, dates and resource
# fork as Mac metadata
def _extract_hfs_file(hfs_file, local_path, verbose, pretend_run, exit_on_failure):

    # Extract data fork
    success = fileops.touch_file(
        src = local_path,
        contents = bytes(hfs_file.data),
        contents_mode = "wb",
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    if not success:
        return False

    # Extract finder info, dates and resource fork
    return write_mac_metadata(
        local_path = local_path,
        finder_info = struct.pack(">4s4sHHH", hfs_file.type, hfs_file.creator, hfs_file.flags, hfs_file.x, hfs_file.y),
        dates = (hfs_file.crdate, hfs_file.mddate, hfs_file.bkdate),
        resource_fork = hfs_file.rsrc,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)

# Write a machfs folder tree to disk: data forks as files, finder info and resource forks as ._ AppleDouble files
def extract_hfs_folder(
    hfs_folder,
    extract_dir,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    machfs = _get_machfs()

    # Make folder
    success = fileops.make_directory(
        src = extract_dir,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    if not success:
        return False

    # Extract each item
    for hfs_name, hfs_item in hfs_folder.items():
        local_name = get_local_filename(hfs_name)
        if not local_name:
            logger.log_warning("Skipping HFS item with unusable name '%s'" % hfs_name)
            continue
        local_path = paths.join_paths(extract_dir, local_name)
        success = _extract_hfs_item(machfs, hfs_item, local_path, verbose, pretend_run, exit_on_failure)
        if not success:
            return False
    return True

# Extract one machfs item to local_path, recursing into a folder
def _extract_hfs_item(machfs, hfs_item, local_path, verbose, pretend_run, exit_on_failure):

    # Extract subfolder
    if isinstance(hfs_item, machfs.Folder):
        return extract_hfs_folder(
            hfs_folder = hfs_item,
            extract_dir = local_path,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

    # Extract file
    return _extract_hfs_file(
        hfs_file = hfs_item,
        local_path = local_path,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)

# Read an HFS volume from the image with machfs and extract it to the folder; False when machfs is missing or the volume is unreadable
def extract_hfs_volume(
    image_file,
    volume_offset,
    volume_length,
    extract_dir,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):

    # Get tool
    try:
        machfs = _get_machfs()
    except ImportError:
        logger.log_error("machfs was not found")
        return False

    # Read volume
    volume_data = serialization.read_binary_file(
        image_file,
        offset = volume_offset,
        length = volume_length,
        exit_on_failure = exit_on_failure)
    if not volume_data:
        return False
    volume = machfs.Volume()
    try:
        volume.read(volume_data)
    except (ValueError, KeyError, IndexError, ZeroDivisionError, struct.error) as e:
        logger.log_error("Unable to read the HFS volume in '%s'" % image_file)
        logger.log_error(e)
        return False

    # Extract volume
    return extract_hfs_folder(
        hfs_folder = volume,
        extract_dir = extract_dir,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)

###########################################################
# HFS+
###########################################################

# Logical size, total blocks and the non-empty inline extents of an 80-byte HFS+ fork record
def parse_hfsplus_fork_data(fork_data):
    logical_size, _, total_blocks = struct.unpack(">QII", fork_data[0:16])
    extents = [struct.unpack(">II", fork_data[16 + 8 * index:24 + 8 * index]) for index in range(8)]
    return {
        "size": logical_size,
        "blocks": total_blocks,
        "extents": [extent for extent in extents if extent[1]]
    }

# Get hfsplus fork extents
# The first eight live in the catalog; the rest in the extents overflow file, keyed by the fork block they start at
def get_hfsplus_fork_extents(volume, file_id, fork_type, fork):
    extents = list(fork["extents"])
    found_blocks = sum(block_count for _, block_count in extents)
    while found_blocks < fork["blocks"]:
        more_extents = volume["overflow"].get((file_id, fork_type, found_blocks))
        if not more_extents:
            break
        extents += more_extents
        found_blocks += sum(block_count for _, block_count in more_extents)
    return extents

# Yield a fork's bytes in chunks from the image across all its extents; ValueError when the image is truncated
def iterate_hfsplus_fork(volume, file_id, fork_type, fork):
    remaining = fork["size"]
    for start_block, block_count in get_hfsplus_fork_extents(volume, file_id, fork_type, fork):
        position = volume["offset"] + start_block * volume["block_size"]
        extent_remaining = min(block_count * volume["block_size"], remaining)
        while extent_remaining > 0:
            length = min(HFSPLUS_CHUNK_SIZE, extent_remaining)
            chunk = serialization.read_binary_file(volume["image_file"], offset = position, length = length)
            if not chunk or len(chunk) != length:
                raise ValueError("A fork of catalog node %d runs past the end of the image" % file_id)
            yield chunk
            position += length
            extent_remaining -= length
            remaining -= length
    if remaining > 0:
        raise ValueError("A fork of catalog node %d is missing %d bytes" % (file_id, remaining))

# A whole HFS+ fork as bytes
def read_hfsplus_fork(volume, file_id, fork_type, fork):
    return b"".join(iterate_hfsplus_fork(volume, file_id, fork_type, fork))

# Yield each record of every leaf node of an HFS+ B-tree, following forward links from the first leaf
def iterate_btree_leaf_records(tree_data):
    if len(tree_data) < 34:
        raise ValueError("A B-tree is too short for its header node")
    first_leaf_node = struct.unpack(">I", tree_data[24:28])[0]
    node_size = struct.unpack(">H", tree_data[32:34])[0]
    if not node_size:
        raise ValueError("A B-tree has no node size")
    node_index = first_leaf_node
    seen_nodes = set()
    while node_index and node_index not in seen_nodes:
        seen_nodes.add(node_index)
        node = tree_data[node_index * node_size:(node_index + 1) * node_size]
        if len(node) < node_size:
            raise ValueError("B-tree node %d is past the end of its file" % node_index)
        forward_link, _, node_kind, _, record_count = struct.unpack(">IIbBH", node[0:12])
        if node_kind != HFSPLUS_LEAF_NODE:
            raise ValueError("B-tree node %d is not a leaf node" % node_index)
        offsets = [struct.unpack(">H", node[node_size - 2 * (index + 1):node_size - 2 * index])[0] for index in range(record_count + 1)]
        for index in range(record_count):
            yield node[offsets[index]:offsets[index + 1]]
        node_index = forward_link

# Folder or file entry from an HFS+ catalog leaf record, with dates, finder info and fork data; None for thread records
def parse_hfsplus_catalog_record(record):
    key_length, parent_id, name_length = struct.unpack(">HIH", record[0:8])
    name = record[8:8 + 2 * name_length].decode("utf-16-be", errors = "replace")
    data = record[2 + key_length:]
    record_type = struct.unpack(">h", data[0:2])[0]
    if record_type not in [HFSPLUS_FOLDER_RECORD, HFSPLUS_FILE_RECORD]:
        return None
    entry = {
        "folder": record_type == HFSPLUS_FOLDER_RECORD,
        "id": struct.unpack(">I", data[8:12])[0],
        "parent": parent_id,
        "name": name,
        "dates": struct.unpack(">III", data[12:20] + data[28:32]),
        "finder_info": data[48:80]
    }
    if record_type == HFSPLUS_FILE_RECORD:
        entry["owner_flags"] = data[41]
        entry["mode"], entry["special"] = struct.unpack(">HI", data[42:48])
        entry["data_fork"] = parse_hfsplus_fork_data(data[88:168])
        entry["resource_fork"] = parse_hfsplus_fork_data(data[168:248])
    return entry

# Volume header, extents overflow map and catalog entries grouped by parent folder id, read from the image
def read_hfsplus_volume(image_file, volume_offset):
    header = serialization.read_binary_file(image_file, offset = volume_offset + 1024, length = 512)
    if not header or len(header) < 512:
        raise ValueError("The HFS+ volume header is past the end of the image")
    volume = {
        "image_file": image_file,
        "offset": volume_offset,
        "block_size": struct.unpack(">I", header[HFSPLUS_BLOCK_SIZE_OFFSET:HFSPLUS_BLOCK_SIZE_OFFSET + 4])[0],
        "overflow": {},
        "children": {}
    }

    # Read extents overflow file
    extents_fork = parse_hfsplus_fork_data(header[HFSPLUS_EXTENTS_FILE_OFFSET:HFSPLUS_EXTENTS_FILE_OFFSET + 80])
    extents_tree = read_hfsplus_fork(volume, HFSPLUS_EXTENTS_FILE_ID, HFSPLUS_DATA_FORK, extents_fork)
    for record in iterate_btree_leaf_records(extents_tree):
        fork_type, file_id, start_block = struct.unpack(">BxII", record[2:12])
        extents = [struct.unpack(">II", record[12 + 8 * index:20 + 8 * index]) for index in range(8)]
        volume["overflow"][(file_id, fork_type, start_block)] = [extent for extent in extents if extent[1]]

    # Read catalog file
    catalog_fork = parse_hfsplus_fork_data(header[HFSPLUS_CATALOG_FILE_OFFSET:HFSPLUS_CATALOG_FILE_OFFSET + 80])
    catalog_tree = read_hfsplus_fork(volume, HFSPLUS_CATALOG_FILE_ID, HFSPLUS_DATA_FORK, catalog_fork)
    for record in iterate_btree_leaf_records(catalog_tree):
        entry = parse_hfsplus_catalog_record(record)
        if entry:
            volume["children"].setdefault(entry["parent"], []).append(entry)
    return volume

# Get hfsplus hard link targets
# Hard-linked files keep their contents as iNode<number> files in a hidden folder at the root
def get_hfsplus_hard_link_targets(volume):
    for entry in volume["children"].get(HFSPLUS_ROOT_FOLDER_ID, []):
        if entry["folder"] and entry["name"] == HFSPLUS_PRIVATE_DATA_NAME:
            return {child["name"]: child for child in volume["children"].get(entry["id"], [])}
    return {}

# The catalog entry holding a file's contents, the hard link's target when it is one; None,
# with a warning, for a hard link without a target or a compressed file
def _get_hfsplus_file_source(entry, local_path, hard_link_targets):

    # Follow hard link
    source = entry
    if entry["finder_info"][0:8] == HFSPLUS_HARD_LINK_FINDER_INFO:
        source = hard_link_targets.get("iNode%d" % entry["special"])
        if not source:
            logger.log_warning("Skipping hard link '%s' with no target" % local_path)
            return None

    # Skip compressed file
    if source["owner_flags"] & HFSPLUS_COMPRESSED_FLAG:
        logger.log_warning("Skipping compressed file '%s'" % local_path)
        return None
    return source

# Create local_path as a symlink to the target stored in a link's data fork
def _create_hfsplus_symlink(volume, source, local_path, verbose, pretend_run, exit_on_failure):
    link_target = read_hfsplus_fork(volume, source["id"], HFSPLUS_DATA_FORK, source["data_fork"])
    return symlinks.create_symlink(
        src = link_target.decode("utf-8", errors = "replace"),
        dest = local_path,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)

# Write a file's data fork to local_path chunk by chunk, touching an empty file for an empty
# fork; False when a write fails
def _write_hfsplus_data_fork(volume, source, local_path, verbose, pretend_run, exit_on_failure):
    contents_mode = "wb"
    for chunk in iterate_hfsplus_fork(volume, source["id"], HFSPLUS_DATA_FORK, source["data_fork"]):
        success = fileops.touch_file(
            src = local_path,
            contents = chunk,
            contents_mode = contents_mode,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if not success:
            return False
        contents_mode = "ab"
    if contents_mode == "wb":
        success = fileops.touch_file(
            src = local_path,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if not success:
            return False
    return True

# Extract one HFS+ catalog file, following hard links, as a file or symlink with mode and Mac metadata; compressed files are skipped
def extract_hfsplus_file(
    volume,
    entry,
    local_path,
    hard_link_targets,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):

    # Follow hard link, skipping a missing target or a compressed file
    source = _get_hfsplus_file_source(entry, local_path, hard_link_targets)
    if not source:
        return True

    # Make symlink
    if stat.S_ISLNK(source["mode"]):
        return _create_hfsplus_symlink(volume, source, local_path, verbose, pretend_run, exit_on_failure)

    # Extract data fork
    if not _write_hfsplus_data_fork(volume, source, local_path, verbose, pretend_run, exit_on_failure):
        return False

    # Keep executable bit
    if source["mode"] & 0o111:
        fileops.mark_as_executable(
            src = local_path,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

    # Extract finder info, dates and resource fork
    return write_mac_metadata(
        local_path = local_path,
        finder_info = source["finder_info"],
        dates = source["dates"],
        resource_fork = read_hfsplus_fork(volume, source["id"], HFSPLUS_RESOURCE_FORK, source["resource_fork"]),
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)

# Extract an HFS+ folder recursively, leaving out the filesystem's private items at the root
def extract_hfsplus_folder(
    volume,
    folder_id,
    extract_dir,
    hard_link_targets,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):

    # Make folder
    success = fileops.make_directory(
        src = extract_dir,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    if not success:
        return False

    # Extract each item
    for entry in volume["children"].get(folder_id, []):
        if folder_id == HFSPLUS_ROOT_FOLDER_ID and entry["name"] in hfsplus_private_names:
            continue
        local_name = get_local_filename(entry["name"])
        if not local_name:
            logger.log_warning("Skipping HFS+ item with unusable name '%s'" % entry["name"])
            continue
        local_path = paths.join_paths(extract_dir, local_name)
        success = _extract_hfsplus_entry(volume, entry, local_path, hard_link_targets, verbose, pretend_run, exit_on_failure)
        if not success:
            return False
    return True

# Extract one catalog entry to local_path, recursing into a folder
def _extract_hfsplus_entry(volume, entry, local_path, hard_link_targets, verbose, pretend_run, exit_on_failure):
    if entry["folder"]:
        return extract_hfsplus_folder(
            volume = volume,
            folder_id = entry["id"],
            extract_dir = local_path,
            hard_link_targets = hard_link_targets,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
    return extract_hfsplus_file(
        volume = volume,
        entry = entry,
        local_path = local_path,
        hard_link_targets = hard_link_targets,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)

# Read an HFS+ volume and extract its root folder; False when the volume structures are unreadable
def extract_hfsplus_volume(
    image_file,
    volume_offset,
    extract_dir,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    try:
        volume = read_hfsplus_volume(image_file, volume_offset)
        return extract_hfsplus_folder(
            volume = volume,
            folder_id = HFSPLUS_ROOT_FOLDER_ID,
            extract_dir = extract_dir,
            hard_link_targets = get_hfsplus_hard_link_targets(volume),
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
    except (ValueError, struct.error) as e:
        logger.log_error("Unable to read the HFS+ volume in '%s'" % image_file)
        logger.log_error(e)
        return False

###########################################################

# Extract a found (offset, length, signature) volume as HFS+ or HFS by its signature
def _extract_found_volume(image_file, volume_info, extract_dir, verbose, pretend_run, exit_on_failure):
    volume_offset, volume_length, volume_signature = volume_info
    if volume_signature in hfsplus_signatures:
        return extract_hfsplus_volume(
            image_file = image_file,
            volume_offset = volume_offset,
            extract_dir = extract_dir,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
    return extract_hfs_volume(
        image_file = image_file,
        volume_offset = volume_offset,
        volume_length = volume_length,
        extract_dir = extract_dir,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)

# Extract the HFS or HFS+ volume of a disc image to a folder, optionally deleting the image; True when the folder ends up with files
def extract_hfs(
    image_file,
    extract_dir,
    delete_original = False,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):

    # Check source
    if not paths.is_path_file(image_file):
        logger.log_error("Image file '%s' was not found" % image_file)
        return False

    # Find volume
    volume_info = find_hfs_volume(image_file)
    if not volume_info:
        logger.log_error("No HFS volume was found in '%s'" % image_file)
        return False
    volume_offset, _, volume_signature = volume_info
    if verbose:
        logger.log_info("Reading %s volume at offset %d of '%s'" % (volume_signature.decode(), volume_offset, image_file))

    # Extract volume
    if not _extract_found_volume(image_file, volume_info, extract_dir, verbose, pretend_run, exit_on_failure):
        return False

    # Clean up
    if delete_original:
        fileops.remove_file(
            src = image_file,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

    # Check result
    if pretend_run:
        return True
    return paths.does_directory_contain_files(extract_dir)
