# Imports
from joybox import config
from joybox import environment
from joybox import runoptions
from joybox import system
from joybox import network
from joybox import arguments
from joybox import setup
from joybox.github import repos

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "github_tool")
    parser.add_group("GitHub")
    parser.add_enum_argument(
        args = ("-a", "--action"),
        arg_type = config.GithubActionType,
        default = config.GithubActionType.ARCHIVE,
        description = "What to do with each repository: back it up as a zip, sync a fork with upstream, list its running and waiting jobs, or turn its Actions on or off")
    parser.add_string_argument(args = ("-u", "--github_username"), description = "GitHub user whose repositories are used; the one `gh` is signed in as when omitted")
    parser.add_group("Output")
    parser.add_string_argument(
        args = ("-d", "--archive_base_dir"),
        default = environment.get_locker_development_archives_root_dir(),
        description = "Locker directory the archives go under, as `<dir>/<user>/<repo>/`; used by `Archive` only")
    parser.add_group("Selection")
    parser.add_string_argument(args = ("-i", "--include_repos"), default = "", description = "Comma-separated repository names to use, ignoring all others")
    parser.add_string_argument(args = ("-e", "--exclude_repos"), default = "", description = "Comma-separated repository names to leave out")
    parser.add_enum_argument(
        args = ("-k", "--repo_kind"),
        arg_type = config.GithubRepositoryKind,
        default = config.GithubRepositoryKind.ALL,
        description = "Use every repository, only your own, or only forks")
    parser.add_group("Archive")
    parser.add_boolean_argument(args = ("-f", "--force"), description = "Not used by any action")
    parser.add_boolean_argument(args = ("-r", "--recursive"), description = "Clone submodules too (`git clone --recursive`)")
    parser.add_boolean_argument(args = ("-c", "--clean"), description = "Leave the `.git` folder out of the zip")
    parser.add_enum_argument(
        args = ("-l", "--locker_type"),
        arg_type = config.LockerType,
        default = config.LockerType.ALL,
        description = "Locker to back the zips up to")
    parser.add_common_arguments()
    return parser

# After a preview, run the chosen action on the user's GitHub repositories
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)

    # Get archive base directory
    archive_base_dir = ""
    if args.action == config.GithubActionType.ARCHIVE:
        archive_base_dir = parser.get_checked_path("archive_base_dir")

    # Run the action
    return repos.run_github_action(
        action = args.action,
        github_username = args.github_username,
        repository_filter = network.RepositoryFilter(
            include_repos = repos.split_repository_names(args.include_repos),
            exclude_repos = repos.split_repository_names(args.exclude_repos),
            exclude_forks = args.repo_kind == config.GithubRepositoryKind.OWN,
            exclude_own = args.repo_kind == config.GithubRepositoryKind.FORKS),
        archive_options = repos.ArchiveOptions(
            base_dir = archive_base_dir,
            clone = network.CloneOptions(recursive = args.recursive, clean = args.clean),
            locker_type = args.locker_type),
        show_preview = not args.no_preview,
        flags = runoptions.CallFlags.of(args))

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
