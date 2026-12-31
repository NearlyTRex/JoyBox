# Agents

[← Documentation index](../README.md)

`ask_joybox` lets you ask for a job in your own words instead of remembering its command:

```bash
ask_joybox find videos for my missing switch games
ask_joybox update my steam and gog games
ask_joybox where are my 2023 taxes
ask_joybox open my newest resume
ask_joybox --list
```

A small model on your Ollama server picks the agent for the request, and the agent works on it. When
it finds none, it names the closest one and asks whether to try that.

| Agent | What it does |
|-------|--------------|
| `media` | Finds games missing a video or artwork, and fetches it with you choosing |
| `collection` | Updates game JSON and metadata from stores or local files, and signs in to stores |
| `upkeep` | Updates emulators and tools |
| `locker` | Finds, counts, opens, copies, moves, renames and recycles files in the lockers, and puts unencrypted copies in `Public` |
| `backup` | Checks and runs backups, brings back files only the remote locker has, and encrypts folders |

## What agents may do

- An agent only has the tools in its definition, with the values the definition allows. Each call is
  checked in code before it runs, whatever the model asked for.
- A tool that changes something shows you exactly what it will run and waits for a yes.
- An agent's functions make requests to other sites one at a time, spaced by
  `[UserData.Scraping] page_load_interval_seconds`, up to `max_site_requests` in a run. A JoyBox
  command an agent starts keeps its own pace.
- No agent has a tool that deletes files. Getting rid of one moves it to `.recycle_bin`.

## Managing your files

Run `ask_joybox` alone for a conversation. The agent remembers the last list, so you can go on
from it:

```text
you> how many years of taxes do i have
you> find my resume
you> open the second one
you> show me where it is in the file explorer
you> put a copy on my desktop
you> whats taking up space in .temp
you> get rid of the first two
you> do i have any duplicate photos
you> move 1 and 3 into Photos/Sorted
you> are all my files backed up
```

- Files open in their usual application. One that could run as a program, such as a script, is only
  shown in the file manager.
- Copies and zip files go to `Desktop` or `Downloads`, and never replace a file there.
- A recycled file can be put back, on this computer; the next backup sends it to the remote locker
  again.
- Counting by year goes by the years in folder and file names, not by when a file was changed.
- Files are searched for in the Local locker, along with JoyBox's saved record of what the remote
  one holds, so looking around never contacts Hetzner. Checking a backup downloads that record again
  when it is over a day old.
- Moves, renames and recycling happen in every configured locker, and update the hash list. Before
  you say yes you see the number of files, the total size and up to 20 of the files and folders
  chosen. A change to a remote locker is one transfer for
  each source folder, not one for each file.
- When a search finds five or fewer, it gives each file's `.enc` name, to look for in FileBrowser.
- Files are only ever named by their number in a list JoyBox made, so the model cannot make up a
  path.
- `Backups`, `.ssh` and the snapshots cannot be listed or changed. `Public` can be listed, and take
  unencrypted copies ("decrypt my resume and put it in public"), which never replace a file there.
  To take one out again, delete it in [FileBrowser](../remote-server/private-files.md).
- No agent decrypts a file where it is: `Public` is the only place for unencrypted ones.
- To rename a game, use [`rename_game`](../reference/man/rename_game.md), which also updates its
  saves, artwork and metadata.

## Choosing the model

The smallest chat model installed on the server is used unless `[Tools.Ollama] ollama_agent_model`
or `-m` names one.

When the configured server is off or cannot be reached, `ask_joybox` stops and says so. Add `-l`
(`--allow_local`) to use Ollama on this computer instead, starting it if needed; the server is still
used when it is up. If `ollama_agent_model` is not installed here, the smallest chat model that is
gets used, so pull one to have ready: `ollama pull qwen2.5-coder:7b`.

Check a model against every request below, without running anything:

```bash
ask_joybox --test -m qwen2.5-coder:7b
```

It has to get every sample request right, and most of the unseen ones: requests in
`Shared/joybox/agentparts/unseen.toml` that the model is never shown.

## When a request goes wrong

Add it to `unseen.toml` with the agent and tool it should lead to, then fix the cause in general
rather than with a sample for that one request:

- **Wrong agent, or none:** say in the agent's `description` what it covers, in broad terms.
- **Wrong tool:** make the tools' descriptions differ more, or add a guideline saying which kind of
  question each is for.
- **Wrong answer from the right tool:** give the job to a function. Small models choose well but
  count and compare badly.
- **Too many tools:** split the agent. `backup` was once part of `locker`, and both do better apart.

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

Parameters and tools that several definitions need are in `Shared/joybox/agentparts/`:

```toml
use_tools = ["find_files"]                                      # whole tools, from tools.toml

[tools.count_missing_media.params]
asset = "asset"                                                 # a parameter, from params.toml
platform = { use = "platform", description = "Only this one" }  # the same with something changed
```

A function that changes things can have a second one in `PREVIEWS`, which returns the lines the
person sees before saying yes.

A mistake in a definition stops `ask_joybox` with a message naming it.
