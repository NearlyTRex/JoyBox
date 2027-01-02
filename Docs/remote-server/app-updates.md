# App Updates

[← Docs index](../README.md)

New versions of the server's apps reach it in two steps, and merging a pull request is your approval:

1. **On GitHub, each Monday,** Update Apps looks for newer versions, installs and starts every app
   at them, and opens a pull request with the release notes.
2. **On the server, each night** at `update_time`, the `updates` component's timer moves each app to
   the versions merged into `main`. It needs no passwords, and your computer can be off.

Ubuntu, Docker, Cockpit and Tailscale are not part of this; the server's system updates cover them.

## What happens to an app

One app at a time:

1. The new image is downloaded or built while the app runs on.
2. The app stops, and its data is copied to a volume beside it.
3. It starts at the new version, and has 5 minutes to start working: every container healthy, its
   page answering, and both still so 30 seconds later.
4. If it does not, the old version **and its data from before** are put back. That version is tried
   again a week later, or as soon as a different one is merged.

Apps built on the server (`fitlog` and `oscar`) are also built again each week, for fixes to the
images they are built from.

An update cut short by a power cut is undone the next night, unless the app works, which it then
keeps. Nothing is updated after a night whose backup failed.

## What waits for a deploy

- A new major version, such as 2.x to 3.x.
- A version merged with changes to how JoyBox sets the app up, such as a new setting. Any change to
  the app's installer since the last deploy counts.
- An app deployed before the `updates` component existed, until it is deployed again.

Read the release notes, then deploy the app from an up-to-date checkout:

```bash
git pull
python3 bootstrap.py -a setup -t remote_ubuntu -s hetzner --components kanboard -f
```

The nightly updates can leave the server ahead of your checkout. A deploy that would take an app
back to an older version stops and asks for a `git pull`, since the older version may not be able to
read the newer one's data.

## Checking on it

[`verify_server`](../reference/man/verify_server.md) fails when the last run did, and lists what is
waiting. On the server:

```bash
systemctl --user list-timers joybox-update.timer   # when it next runs
systemctl --user start joybox-update.service       # run it now
journalctl --user -u joybox-update                 # what it did
```

To keep an app on one version, set its pin under
[`[UserData.Images]`](../reference/configuration.md#container-image-pins) and deploy it.
