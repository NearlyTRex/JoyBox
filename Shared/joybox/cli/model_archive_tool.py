# Imports
from joybox import arguments
from joybox import config
from joybox import logger
from joybox import modelarchive
from joybox import modelcatalog
from joybox import runoptions
from joybox import setup
from joybox import system

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "model_archive_tool")
    budget = modelcatalog.GpuBudget()
    selection = modelarchive.ModelSelection()
    parser.add_enum_argument(
        args = ("-a", "--action"),
        arg_type = config.ModelActionType,
        default = config.ModelActionType.LIST,
        description = "Show what would be archived, or archive it")
    parser.add_group("Selection")
    parser.add_enum_argument(
        args = ("-s", "--presets"),
        arg_type = config.ModelPresetType,
        default = list(selection.presets),
        allow_multiple = True,
        description = "Kinds of model to pick")
    parser.add_string_list_argument(
        args = ("-m", "--models"),
        several_per_flag = True,
        description = "Hugging Face repositories to use instead of the presets, as `<owner>/<name>`")
    parser.add_integer_argument(
        args = ("-n", "--limit"),
        default = selection.limit,
        description = "Most models each preset picks")
    parser.add_group("Hardware")
    parser.add_integer_argument(args = ("-g", "--gpus"), default = budget.gpus, description = "Cards to size models for")
    parser.add_integer_argument(args = ("-G", "--max_gpus"), default = budget.max_gpus, description = "Cards to allow a model too large for `--gpus`")
    parser.add_integer_argument(args = ("-V", "--vram_gb"), default = budget.vram_gb, description = "Memory on each card, in GiB")
    parser.add_group("Output")
    parser.add_enum_argument(
        args = ("-l", "--locker_type"),
        arg_type = config.LockerType,
        default = config.LockerType.LOCAL,
        description = "Locker to archive the models to")
    parser.add_common_arguments()
    return parser

# List the open-weight models the presets pick for the given cards, or archive them into the locker
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)
    if min(args.limit, args.gpus, args.vram_gb) < 1:
        logger.log_error("--limit, --gpus and --vram_gb must be at least 1", quit_program = True)

    # List or archive the models
    success = modelarchive.run_model_action(
        action = args.action,
        catalog = modelcatalog.ModelCatalog(modelcatalog.GpuBudget(args.gpus, args.max_gpus, args.vram_gb)),
        selection = modelarchive.ModelSelection(
            presets = tuple(args.presets), repositories = tuple(args.models or ()), limit = args.limit),
        locker_type = args.locker_type,
        show_preview = not args.no_preview,
        flags = runoptions.CallFlags.of(args))
    if not success:
        logger.log_error("Not every model could be handled", quit_program = True)

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
