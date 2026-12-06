# Imports
from joybox import config
from joybox import system
from joybox import discdump
from joybox import arguments
from joybox import setup
from joybox import logger
from joybox import prompts

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "dump_disc")
    parser.add_string_argument(args = ("-d", "--device"), default = "/dev/sr0", description = "Optical drive holding the disc")
    parser.add_output_path_argument(default = ".", description = "Folder the image is written to; made when missing")
    parser.add_string_argument(args = ("-n", "--disc_name"), default = "", description = "Image file name without extension; defaults to the disc's volume name")
    parser.add_enum_argument(
        args = ("-f", "--dump_format"),
        arg_type = config.DiscDumpType,
        default = config.DiscDumpType.AUTO,
        description = "`Auto` picks `ISO` for a lone mode 1 data track and `BinCue` for anything else; `ISO` copies 2048-byte data sectors; `BinCue` reads every track raw")
    parser.add_integer_argument(args = ("-r", "--retry_passes"), default = 3, description = "Times an ISO dump goes back over sectors it could not read")
    parser.add_common_arguments()
    return parser

# Dump the disc in an optical drive to an ISO or BIN/CUE image
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)

    # Work out the format and image paths
    plan = discdump.plan_disc_dump(
        device = args.device,
        output_dir = parser.get_output_path(check_exists = False),
        disc_name = args.disc_name,
        dump_type = args.dump_format)
    if not plan:
        logger.log_error("Unable to dump the disc in '%s'" % args.device, quit_program = True)
    dump_type, dump_files = plan

    # Show preview
    if not prompts.confirm_preview(args.no_preview, "Dump disc in %s as %s" % (args.device, dump_type.val()), dump_files):
        return

    # Dump disc
    success = discdump.dump_disc(
        device = args.device,
        dump_type = dump_type,
        dump_files = dump_files,
        retry_passes = args.retry_passes,
        verbose = args.verbose,
        pretend_run = args.pretend_run,
        exit_on_failure = args.exit_on_failure)
    if not success:
        logger.log_error("Dumping the disc in '%s' failed" % args.device, quit_program = True)

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
