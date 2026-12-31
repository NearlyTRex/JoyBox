# Agents

[← Documentation index](../README.md)

`ask_joybox` lets you ask for a job in your own words instead of remembering its command:

```bash
ask_joybox find videos for my missing switch games
ask_joybox update my steam and gog games
ask_joybox --list
```

A small model on your Ollama server picks the agent for the request, and the agent works on it.

| Agent | What it does |
|-------|--------------|
| `media` | Finds games missing a video or artwork, and fetches it with you choosing |
| `collection` | Updates game JSON and metadata from stores or local files, and signs in to stores |
| `upkeep` | Updates emulators and tools |

## What agents may do

- An agent only has the tools in its definition, with the values the definition allows. Each call is
  checked in code before it runs, whatever the model asked for.
- A tool that changes something shows you exactly what it will run and waits for a yes.
- An agent's functions make requests to other sites one at a time, spaced by
  `[UserData.Scraping] page_load_interval_seconds`, up to `max_site_requests` in a run. A JoyBox
  command an agent starts keeps its own pace.
- No agent has a tool that deletes files.

## Choosing the model

The smallest chat model installed on the server is used unless `[Tools.Ollama] ollama_agent_model`
or `-m` names one. Check a model against every sample request, without running anything:

```bash
ask_joybox --test -m qwen2.5-coder:7b
```

## Adding an agent

Add a file to `Shared/joybox/agentdata/`; its name is the agent's name.

```toml
description = "What it is for, which is how requests are matched to it."
guidelines = ["Advice for the model."]
max_steps = 4

[tools.update_tools]
description = "What the tool does"
command = ["setup_tools", "-f", "--no-preview"]

[tools.update_tools.params.names]
kind = "choice"
description = "Tools to update"
flag = "-k"
values = "tools"
several = true
required = true

[[samples]]
request = "update ludusavi"
tool = "update_tools"
arguments = { names = ["Ludusavi"] }
```

| Tool setting | Meaning |
|--------------|---------|
| `command` | A JoyBox command and the arguments it always gets |
| `function` | A function registered in `joybox/agents/functions.py`, instead of a command |
| `changes` | `false` for a tool that only reads, which then runs without asking; `true` when omitted |
| `sites` | The sites a function uses, which are shown before it runs and paced |
| `max_calls` | How often it may be used in one request; 3 when omitted |

| Parameter setting | Meaning |
|-------------------|---------|
| `kind` | `choice`, `text`, `number` or `yes_no` |
| `values` | A list of choices, or `platforms`, `assets`, `tools` or `emulators` |
| `flag` | The option a command takes it with |
| `several` | Takes a list, passed to a command separated by commas |
| `minimum`, `maximum` | The range of a number |
| `when_omitted` | What leaving it out means, shown before the tool runs |

A mistake in a definition stops `ask_joybox` with a message naming it.
