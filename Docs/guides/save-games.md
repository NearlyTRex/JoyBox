# Save Games

[← Docs index](../README.md)

`save_game_tool` captures, restores, and archives game saves. The operation is chosen with
`-a, --action` (default `Pack`).

## Back up saves from a store game (Steam, Epic, …)

For **store** games the saves live in the store's own on-disk folders, not in the locker. Use
`--action Export`: it pulls the *live* save files, archives them to a timestamped zip, and backs
that up to the locker(s).

```bash
# Dry run first — see which Steam saves would be captured
save_game_tool --action Export -c Computer -s Steam --pretend_run --verbose

# Do it for real (backs up to all lockers by default)
save_game_tool --action Export -c Computer -s Steam

# A single game, to one locker (plus the local copy that is always kept)
save_game_tool --action Export -c Computer -s Steam -n "Hollow Knight" -l Local
```

`--action Pack`, by contrast, archives the save folder JoyBox keeps for a game it runs itself —
it won't pull fresh files from the store. So for "grab from Steam → archive → onto backups",
`Export` is the one.

How each save location is worked out, and what happens automatically around a launch:
[How Save Files Are Found](../reference/save-paths.md).

## Other actions

| Action | What it does |
|--------|--------------|
| `Export` | Store games: pull live saves → archive → back up. Non-store games: pack the existing save dir. |
| `Pack` | Archive the game's live save folder in the cache, including saves a computer game keeps in its install folder (timestamped, deduplicated). |
| `Unpack` | Extract the latest packed archive back into the live save directory (won't overwrite a non-empty one). |
| `Import` | Unpack the latest archive into place. For installed Epic, GOG and Amazon games, put back only the files that are missing. The same for Steam games without cloud saves; others are left to Steam Cloud. |
| `ImportSavePaths` | Store games: derive save paths from packed archives and merge them into the game's JSON. |

## Key flags

| Flag | Default | Meaning |
|------|---------|---------|
| `-a`, `--action` | `Pack` | `Export`, `Pack`, `Unpack`, `Import`, `ImportSavePaths` |
| `-l`, `--locker_type` | `All` | Destination besides the local copy that is always kept: `All`, `Local`, `Hetzner`, `Gdrive`, `External` (used by `Pack`/`Export`) |
| `-c` / `-s` / `-n` | — | Standard game selection (see [Using the Tools](using-the-tools.md)) |

> Packs are timestamped, so each export produces a new historical archive rather than
> overwriting prior ones. This can be long-running and network-heavy when uploading to
> Hetzner/Gdrive — run it in a terminal rather than backgrounding it.

## Reference

- [`save_game_tool`](../reference/man/save_game_tool.md) — full breakdown of every action and flag
