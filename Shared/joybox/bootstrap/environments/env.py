# Local imports
from joybox import runoptions
from joybox import logger
from joybox import runtime
from joybox import settings

# Base for a machine bootstrap manages: holds its installers by component name
# and runs an action over the ones selected
class Environment:
    def __init__(
        self,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        self.flags = flags.copy()
        self.options = options.copy()
        self.components_to_process = None
        self.available_components = {}
        self.connection = None

    # Open the connection to the machine, when there is one
    def connect(self):
        if self.connection:
            self.connection.setup()

    # Close the connection to the machine, when there is one
    def disconnect(self):
        if self.connection:
            self.connection.teardown()

    # Record the environment type in the UserData.General settings
    def set_environment_type(self, environment_type):
        settings.set_value("UserData.General", "environment_type", environment_type)

    # The environment type recorded in the UserData.General settings
    def get_environment_type(self):
        return settings.get_value("UserData.General", "environment_type")

    # The ports the components open to the public; none unless the environment serves something
    def get_public_ports(self) -> list[str]:
        return []

    # Limit processing to the named components, None for all; quits when a name is unknown
    def set_components_to_process(self, components):
        if components is not None:
            available = set(self.get_available_components())
            specified = set(components)
            invalid = specified - available
            if invalid:
                logger.log_error(f"Invalid components specified: {', '.join(sorted(invalid))}.")
                logger.log_error(f"Available components: {', '.join(sorted(available))}")
                runtime.quit_program()
        self.components_to_process = components

    # The component names this environment knows, in processing order
    def get_available_components(self):
        return list(self.available_components.keys())

    # Whether a component is selected; every component is when no selection was made
    def should_process_component(self, component_name):
        if self.components_to_process is None:
            return True
        return component_name in self.components_to_process

    # Call the named action on each selected installer. Unless forced, installs already done
    # only update the component and uninstalls of absent ones are skipped; False when any fails
    def process_components(self, action_method_name, reverse_order = False, force = False, continue_on_failure = False):
        self.connect()
        component_items = list(self.available_components.items())
        if reverse_order:
            component_items = reversed(component_items)
        processed_count = 0
        skipped_count = 0
        failed = []
        for component_name, installer in component_items:
            if not self.should_process_component(component_name):
                continue
            if not force and self._is_action_already_done(component_name, installer, action_method_name):
                skipped_count += 1
                if action_method_name != "install" or installer.update():
                    continue
            else:
                logger.log_info(f"Starting {action_method_name.title()} of {component_name}")
                if getattr(installer, action_method_name)():
                    processed_count += 1
                    continue
            if not continue_on_failure:
                return False
            logger.log_error(f"{action_method_name.title()} of {component_name} failed, continuing")
            failed.append(component_name)
        self._log_component_counts(processed_count, skipped_count)
        if failed:
            logger.log_error(f"{len(failed)} component(s) failed: {', '.join(failed)}")
            return False
        return True

    # Log how many components were skipped, or that the names selected match none
    def _log_component_counts(self, processed_count, skipped_count):
        if processed_count == 0 and skipped_count == 0 and self.components_to_process is not None:
            logger.log_warning("No components were processed. Check component names.")
        elif skipped_count > 0:
            logger.log_info(f"Processed {processed_count} components, skipped {skipped_count} components")

    # Whether an install finds the component present or an uninstall finds it absent, logging the skip
    def _is_action_already_done(self, component_name, installer, action_method_name):
        is_installed = installer.is_installed()
        if action_method_name.lower() == "install" and is_installed:
            logger.log_info(f"Skipping {component_name} - already installed")
            return True
        if action_method_name.lower() == "uninstall" and not is_installed:
            logger.log_info(f"Skipping {component_name} - not installed")
            return True
        return False

    # Each selected component's name, installed state and package status, as dicts
    def status(self):
        self.connect()
        results = []
        for component_name, installer in self.available_components.items():
            if self.should_process_component(component_name):
                is_installed = installer.is_installed()
                package_status = installer.get_package_status()
                results.append({
                    "name": component_name,
                    "installed": is_installed,
                    "package_status": package_status
                })
        return results

    # Refresh the apt package lists when aptget is selected, ahead of any install
    def refresh_package_lists(self):
        if self.should_process_component("aptget"):
            logger.log_info("Updating package lists for AptGet")
            self.available_components["aptget"].update_package_lists()

    # After a clean pass with aptget selected, autoremove unused packages when
    # --autoremove asks for it; the pass's result, False when autoremove fails
    def finish_with_autoremove(self, success):
        if self.flags.autoremove and self.should_process_component("aptget") and success:
            logger.log_info("Auto-removing unused packages")
            if not self.available_components["aptget"].auto_remove_packages():
                return False
        return success

    # Install the components; the base does nothing and returns False
    def setup(self) -> bool:
        return False

    # Uninstall the components; the base does nothing and returns False
    def teardown(self) -> bool:
        return False

    # Back up every selected component, carrying on past failures
    def backup(self):
        return self.process_components("backup", continue_on_failure = True)

    # Restore every selected component, stopping at the first failure
    def restore(self):
        return self.process_components("restore")
