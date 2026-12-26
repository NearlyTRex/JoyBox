# Imports
import dataclasses
import urllib.parse

# Local imports
from joybox import config
from joybox import environment
from joybox import fileops
from joybox import hashutil
from joybox import locker
from joybox import logger
from joybox import modelcatalog
from joybox import network
from joybox import paths
from joybox import prompts
from joybox import runoptions
from joybox import serialization

###########################################################
# Choosing
###########################################################

# Which models to archive: what the presets pick, up to limit each, or else the repositories named
@dataclasses.dataclass(frozen = True)
class ModelSelection:
    presets: tuple = (config.ModelPresetType.GENERAL, config.ModelPresetType.CODING)
    repositories: tuple = ()
    limit: int = 3

# The plans for a selection, each repository's weights once however many presets pick them,
# and whether every repository named could be planned
def plan_selection(catalog, selection):
    if selection.repositories:
        named = [catalog.plan_repository(repository) for repository in selection.repositories]
        return [plan for plan in named if plan], all(named)
    plans = {}
    for preset_type in selection.presets:
        for plan in catalog.plan_preset(preset_type, selection.limit):
            plans.setdefault((plan.repository, plan.label), plan)
    return list(plans.values()), True

# Bytes as GB, the decimal unit Hugging Face shows
def format_gigabytes(size):
    return "%.1f GB" % (size / 10 ** 9)

# One line on a plan: its repository, quantization, size and the cards it needs
def describe_plan(plan):
    details = [plan.label, format_gigabytes(plan.get_size())]
    if plan.gpus:
        details.append("%d GPU%s" % (plan.gpus, "" if plan.gpus == 1 else "s"))
    if plan.license:
        details.append("license: %s" % plan.license)
    return "%s (%s)" % (plan.repository, ", ".join(details))

# A line for each plan and their size together
def describe_plans(plans):
    total_size = sum(plan.get_size() for plan in plans)
    return [describe_plan(plan) for plan in plans] + ["Total: %s" % format_gigabytes(total_size)]

###########################################################
# Downloading
###########################################################

# The address of a plan's file at the plan's revision
def get_file_url(plan, file):
    return "%s/%s/resolve/%s/%s" % (
        modelcatalog.HUGGINGFACE_URL, plan.repository, plan.revision, urllib.parse.quote(file.path))

# Whether the file at the path has the size and checksum Hugging Face lists for it
def is_file_intact(path, file, flags = runoptions.CallFlags()):
    if not paths.is_path_file(path) or paths.get_file_size(path) != file.size:
        return False
    return not file.sha256 or hashutil.calculate_file_sha256(path, flags = flags) == file.sha256

# Download one of a plan's files into the staging folder, carrying on from a partial one. One
# that is complete but damaged is removed, so the next try starts it over.
def download_model_file(plan, file, staging_dir, flags = runoptions.CallFlags()):
    path = paths.join_paths(staging_dir, file.path)
    if is_file_intact(path, file, flags = flags):
        return True
    if paths.is_path_file(path) and paths.get_file_size(path) >= file.size:
        fileops.remove_file(path, flags = flags)
    fileops.make_directory(paths.get_filename_directory(path), flags = flags)
    logger.log_info("Downloading %s (%s)" % (file.path, format_gigabytes(file.size)))
    success = network.download_url(
        url = get_file_url(plan, file),
        output_file = path,
        options = network.DownloadOptions(resume = True),
        flags = flags)
    if not success:
        return False
    if not is_file_intact(path, file, flags = flags):
        logger.log_error("Downloaded file does not match its checksum: %s" % file.path)
        fileops.remove_file(path, flags = flags)
        return False
    return True

# Whether the disk has room for what is left to download, logging when it has not
def has_room_for_plan(plan, staging_dir):
    staged_size = sum(
        paths.get_file_size(path) for path in
        (paths.join_paths(staging_dir, file.path) for file in plan.files) if paths.is_path_file(path))
    needed = plan.get_size() - staged_size
    free = paths.get_free_space(staging_dir)
    if needed <= free:
        return True
    logger.log_error("Not enough room in %s for %s: %s needed, %s free" % (
        staging_dir, plan.repository, format_gigabytes(needed), format_gigabytes(free)))
    return False

###########################################################
# Archiving
###########################################################

# Name of the record kept beside an archived model; it is written last, so its presence
# means the rest is there
def get_record_filename(plan):
    return "archive-%s.json" % plan.label

# A model's folder in the given locker
def get_archive_dir(plan, locker_type = None):
    return paths.join_paths(environment.get_locker_development_models_root_dir(locker_type), plan.repository)

# Whether the locker already holds the model at this quantization
def is_model_archived(plan, locker_type):
    record_path = paths.join_paths(get_archive_dir(plan, locker_type), get_record_filename(plan))
    return locker.does_path_exist(record_path, locker_type)

# Where a model came from, its terms and its files' checksums
def build_archive_record(plan):
    return {
        "source": "%s/%s" % (modelcatalog.HUGGINGFACE_URL, plan.repository),
        "revision": plan.revision,
        "quantization": plan.label,
        "license": plan.license,
        "base_models": list(plan.base_models),
        "files": [dataclasses.asdict(file) for file in plan.files]}

# Download a plan's files into the staging folder and write the record beside them; False at
# the first failure
def stage_model(plan, staging_dir, flags = runoptions.CallFlags()):
    for file in plan.files:
        if not download_model_file(plan, file, staging_dir, flags = flags):
            return False
    record_path = paths.join_paths(staging_dir, get_record_filename(plan))
    return serialization.write_json_file(record_path, build_archive_record(plan), flags = flags)

# Back the staged files up to each locker, the record last; False at a locker's first failure
def back_up_model(plan, staging_dir, locker_types, flags = runoptions.CallFlags()):
    archive_dir = locker.convert_to_relative_path(get_archive_dir(plan))
    all_success = True
    for locker_type in locker_types:
        success = all(
            locker.backup(
                src = paths.join_paths(staging_dir, filename),
                dest_rel_path = paths.join_paths(archive_dir, filename),
                locker_type = locker_type,
                transfer_options = fileops.TransferOptions(show_progress = True, skip_identical = True),
                flags = flags)
            for filename in [file.path for file in plan.files] + [get_record_filename(plan)])
        all_success = all_success and success
    return all_success

# Download, check and back up one model to the lockers without it. What was downloaded is
# kept on failure for the next run to carry on from.
def archive_model(plan, locker_types, flags = runoptions.CallFlags()):
    missing_from = [locker_type for locker_type in locker_types if not is_model_archived(plan, locker_type)]
    if not missing_from:
        logger.log_info("Already archived: %s" % describe_plan(plan))
        return True
    if flags.pretend_run:
        logger.log_info("Would archive to %s: %s" % (", ".join(str(name) for name in missing_from), describe_plan(plan)))
        return True
    logger.log_info("Archiving %s" % describe_plan(plan))
    staging_dir = paths.join_paths(environment.get_cache_models_dir(), plan.repository)
    if not has_room_for_plan(plan, staging_dir):
        return False
    return (
        stage_model(plan, staging_dir, flags = flags)
        and back_up_model(plan, staging_dir, missing_from, flags = flags)
        and fileops.remove_directory(staging_dir, flags = flags))

# Archive each plan to the locker, or every configured one for ALL, going on past a failure
# unless told to exit on one; True when all are archived
def archive_models(plans, locker_type, flags = runoptions.CallFlags()):
    locker_types = locker.get_configured_lockers() if locker_type == config.LockerType.ALL else [locker_type]
    all_success = True
    for plan in plans:
        if archive_model(plan, locker_types, flags = flags):
            continue
        logger.log_error("Unable to archive %s" % plan.repository, quit_program = flags.exit_on_failure)
        all_success = False
    return all_success

# List what the selection picks, or archive it after an optional preview; False when a
# repository could not be read or archived
def run_model_action(
    action,
    catalog,
    selection = ModelSelection(),
    locker_type = config.LockerType.LOCAL,
    show_preview = True,
    flags = runoptions.CallFlags()):
    plans, all_planned = plan_selection(catalog, selection)
    if not plans:
        logger.log_warning("No models found to archive")
        return False
    if action == config.ModelActionType.LIST:
        for line in describe_plans(plans):
            logger.log_info(line)
        return all_planned
    if not prompts.confirm_preview(not show_preview, "Archive models to %s" % locker_type, describe_plans(plans)):
        return True
    return archive_models(plans, locker_type, flags = flags) and all_planned
