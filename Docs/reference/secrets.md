# Secrets

[← Docs index](../README.md)

`~/JoyBox.ini` holds passphrases, API keys and tokens. A file like that is read by accident more
often than it is read on purpose — a log line, a screenshot, a backup of the home directory, a
command run while looking at something else, an editor session shared over a call.

Any field can hold a **reference** instead of the secret. The file then names where the secret
lives, and the secret is fetched from 1Password at the moment that field is actually used.

```ini
[UserData.Protection]
general_passphrase = op://Private/JoyBox/general_passphrase
locker_passphrase  = op://Private/JoyBox/locker_passphrase

[UserData.FileBrowser]
filebrowser_admin_pass = op://Private/JoyBox/filebrowser_admin_pass
```

Anything that does not start with `op://` is used exactly as written, so this can be adopted one
field at a time.

## What this does and does not protect against

**It protects against a secret being read by accident.** There is nothing in the file worth
stealing, so the copy in your backups, the one in a screenshot and the one an editor left in a
swap file are all worthless.

**It does not protect against a program running as you reading one on purpose.** Anything that
can run `op` can resolve a reference — that is the same authority it would have had over a plain
file, and no file format, encrypted mount or permission bit changes it. What changes is that
reading a secret becomes a deliberate act rather than a side effect of reading a config file.

The unlock prompt is where that distinction is worth something: with the desktop app integration
below, a read your vault is not already unlocked for puts a prompt on your screen, which you can
refuse. JoyBox keeps what it has read for a while, so that prompt comes less often; see
[How long an approval lasts](#how-long-an-approval-lasts).

## Setting it up

Install the tool — the JoyBox 1Password installer now does both halves:

```bash
sudo apt install 1password-cli
```

Then turn on the desktop integration in **1Password → Settings → Developer → Integrate with
1Password CLI**. The tool asks the app to unlock; nothing is stored in a file.

### On a new machine

1. Install the app and the tool with the bootstrap's `onepassword` component.
2. Open the app and sign in to your account. The Secret Key is in your Emergency Kit, or in the
   app on a machine that is already signed in, under your account's settings.
3. Turn on **Settings → Developer → Integrate with 1Password CLI**.
4. Check it: `op vault list` should list your vaults after the app asks you to approve.

If `op` asks **"Do you want to add an account manually now?"**, answer no. That is the other way
to sign in, without the app, and it ends by printing a line like this:

```text
export OP_SESSION_ABCDEFGH="..."
```

That is a session token for the shell you are in. **Don't put it in `.bashrc`**: it stops working
after 30 minutes of not being used, and until then it is a secret sitting in a file. With the
desktop integration there is nothing to export. Without the app, run `eval $(op signin)` in each
shell before the JoyBox commands instead.

JoyBox itself never lets `op` prompt: with no account set up it says so once and treats every
reference as unresolved for the rest of that run.

A **service account token** in `.bashrc` is the other way to authenticate, and it is worse for a
workstation: the token is itself a secret sitting in a file, it opens every vault it is scoped
to, and it never prompts. It belongs on a headless machine that has to run unattended, scoped to
a single vault, and nowhere else.

## Where to keep them

One item holding a concealed field per setting, rather than an item per secret. A **Secure Note**
suits it better than a Password item, which has a password field you would leave unused.

```text
Vault:  Private
Item:   JoyBox
Fields: general_passphrase, locker_passphrase, filebrowser_admin_pass, ...
```

Give each field the **Password** type rather than Text. A text field resolves the same, but it is
shown in the clear in the app and by `op item get`, which defeats the point as soon as you open
the item to check a label. Name the fields after the ini keys and avoid spaces.

A field inside a **named section** carries the section in its reference:

```text
op://Private/JoyBox/FileBrowser/filebrowser_admin_pass
```

Fields outside one skip that segment. Grouping is worth it for a long note, but renaming a
section breaks every reference beneath it. The app's right-click → **Copy Secret Reference** gives
the exact string, including any section — worth using once to confirm the shape.

Add fields for secrets you already have in the app rather than with `op item edit`, which puts
the value in shell history and in a command line readable from `/proc`. For a secret being made
fresh, the tool is better, since the value is never typed:

```bash
op item create --category="Secure Note" --title=JoyBox --vault=Private \
  --generate-password=letters,digits,symbols,32
```

Check a reference resolves before putting it in the file:

```bash
op read 'op://Private/JoyBox/locker_passphrase' | wc -c
```

A byte count says it resolved and that the length looks right, without putting the secret on the
screen or in the scrollback.

## Which fields are references

Every login, password and API key in a new `~/JoyBox.ini` is already a reference, to a field of
the same name in the section it is filed under:

```text
op://Personal/JoyBox/UserData.Kanboard/kanboard_admin_pass
```

This secret is optional and starts out empty. Use a reference if you fill it in:

| Section | Fields |
|---------|--------|
| `UserData.Autoinstall` | `autoinstall_password_hash` |

## Keeping a login in one place

You may already have a normal 1Password login for something JoyBox also needs. Rather than copy
the password, put a reference to that login in the JoyBox field. This suits a website's login
that your browser fills in too, such as FileBrowser's or OSCAR's:

1. Open the login, click the arrow beside its password and choose **Copy Secret Reference**.
2. Paste it as the value of the JoyBox field in 1Password, such as `filebrowser_admin_pass`:
   `op://Personal/FileBrowser/password`.
3. Do the same for the username, if JoyBox has a field for it.

Change the password in the login from then on, and JoyBox uses the new one. `JoyBox.ini` does not
change. This works for every field, and [a server's SSH key](configuration.md#a-key-that-stays-in-1password)
is found the same way. If a name in the reference has characters `op` refuses, use the item's id.

A field can lead to a login, but that login must hold the secret itself, not another reference.
For an authenticator secret such as `fitlog_totp_secret`, keep the secret as text: a login's
one-time password field gives a setup link instead.
JoyBox does not write to a field that holds a reference, so it never replaces one with a copy.

A locker's `auth` is a reference to a field that holds its whole login as JSON:

```ini
[UserData.Share]
locker_hetzner = jsonencode({
    "type": "sftp",
    "name": "Hetzner",
    "auth": "op://Personal/JoyBox/UserData.Share/locker_hetzner_config",
    "encryption": {"encrypted": true}
    })
```

The values in that JSON can be references in turn, so the field can point at the Storage Box's own
1Password item and no password is written twice:

```json
{"host": "op://Personal/Storage Box/host", "user": "op://Personal/Storage Box/username", "pass": "op://Personal/Storage Box/password"}
```

## How long an approval lasts

1Password asks again in each new terminal, and after 10 minutes without use. On Linux, JoyBox keeps
each secret it has read for 8 hours, so later commands use it without asking, in any terminal:

```ini
[UserData.Protection]
secret_cache_minutes = 480
```

Set it to `0` to be asked each time. Forget everything now, such as after changing a password in
1Password, with:

```bash
password_tool -f
```

They are held by the kernel's keyring, in memory only, and are gone after a restart. **Until their
time is up, any program running as you can read them without a prompt**, even with 1Password
locked. Lower the setting if that matters more to you than the prompts.

Only secrets JoyBox has used are kept. Nightly jobs, which go without secrets, do not use them.

## How it behaves

A secret is fetched the first time its field is read and kept in memory. Fields that are never read
are never fetched, so one command does not unlock the whole file.

A field can hold a reference to another item instead of the secret, and JoyBox follows it, once.
See [Keeping a login in one place](#keeping-a-login-in-one-place).

A secret with a **line break** in it stops the command with an error that names the field. It is
nearly always a slip in pasting, and a password sent with one is a wrong password. SSH keys and
JSON objects are meant to span lines, so they are allowed to.

A reference that cannot be resolved — tool missing, vault locked, item renamed — reads as
**nothing**, with an error naming the reference. It deliberately does not fall back to the
reference string: a passphrase of `op://...` would encrypt an archive to a value nobody knows
they are using.

Writing settings back out keeps the reference. The secret never returns to the file.

A resolved secret does not reach the logs. Command logging already masks the values after
`--passphrase`, `--password`, `--token` and `--secret`.
