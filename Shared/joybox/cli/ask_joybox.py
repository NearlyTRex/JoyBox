# Imports
from joybox import arguments
from joybox import runoptions
from joybox import setup
from joybox import system
from joybox.agents import session

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "ask_joybox")
    parser.add_words_argument("request", description = "What you want done, in your own words; asks for requests one by one when omitted")
    parser.add_group("Agents")
    parser.add_string_argument(args = ("-a", "--agent"), description = "Use this agent instead of letting the model pick one")
    parser.add_string_argument(args = ("-m", "--model"), description = "Ollama model to use; `[Tools.Ollama] ollama_agent_model`, or the smallest installed one, when omitted")
    parser.add_boolean_argument(args = ("-l", "--allow_local"), description = "Use Ollama on this computer when the configured server is down, starting it if needed")
    parser.add_boolean_argument(args = ("--list",), description = "List the agents, what they can do and sample requests, then exit")
    parser.add_boolean_argument(args = ("--test",), description = "Check that the model picks the right agent and tool for the sample requests and for others it is not shown, running none of them")
    parser.add_group("Run")
    parser.add_boolean_argument(args = ("-p", "--pretend_run"), description = "Show what would be run without running it")
    parser.add_boolean_argument(args = ("-v", "--verbose"), description = "Enable verbose mode")
    return parser

# Hand a plain-words request to the agent the local model picks for it, or list or test the agents
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)

    # Run the session
    return session.run_session(
        options = session.SessionOptions(
            request = " ".join(args.request),
            agent = args.agent,
            model = args.model,
            allow_local = args.allow_local,
            list_agents = args.list,
            test_agents = args.test),
        flags = runoptions.CallFlags(verbose = args.verbose, pretend_run = args.pretend_run))

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
