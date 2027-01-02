# Testing the Remote Server

[← Testing](README.md)

Rehearses the whole `remote_ubuntu` stack on a throwaway KVM virtual machine, so a
change can be proven before it touches a real server.

The VM is treated as **just another server entry**. There is no separate
environment type and no per-installer branching — the same installers run the same
way they would against Hetzner. That is the point: a pass here is evidence about
the real path, not about a parallel one. The steps mirror
[Remote Server Setup](../setup/remote-server.md).

## Quick steps

```bash
# Once: tooling for the guest
python3 bootstrap.py -a setup -t local_ubuntu --components aptget python

# Add the guest as server vm in ~/JoyBox.ini (see below), then:
provision_server --server vm
```

That builds the guest, provisions it exactly as a real server is provisioned, and ends
with the hardening checks. Run it again after a change: finished stages confirm
themselves, so `--stages deploy verify` is the usual loop.

## The server entry

Add the guest as its own server entry next to the real one:

```ini
[UserData.Servers]
server_vm_host = 192.168.122.10
server_vm_port = 22
server_vm_user = <you>
server_vm_key = op://Personal/JoyBox/UserData.Servers/server_vm_key
server_vm_vm = joybox-test
server_vm_tailscale_auth_key = op://Personal/JoyBox/UserData.Servers/server_vm_tailscale_auth_key
```

- `server_vm_vm` is what makes this entry a test guest: the `vm` stage builds or starts
  `joybox-test`.
- `server_vm_key` is a [key that stays in 1Password](../reference/configuration.md#a-key-that-stays-in-1password);
  a new guest is given its public half. To use a file instead, leave it empty and set
  `server_vm_key_filepath`.
- `192.168.122.10` is reserved for the guest's fixed MAC on libvirt's default network, so
  it survives rebuilds and reverts and the entry never needs editing.
- The guest joins the tailnet as `joybox-test`, beside the real server rather than in place of it, so
  its services are at `https://joybox-test.<your-tailnet>.ts.net`. The auth key has to be reusable.
  Before rebuilding or reverting the guest, delete `joybox-test` on Tailscale's **Machines** page, or
  the new one joins as `joybox-test-1`.
- Leave the `storage` fields out: `init_localstorage.sh` creates the same `/mnt/storage`
  tree a Storage Box would, so `navidrome_music_dir`, `audiobookshelf_audio_dir` and
  `backup_root` are already right.

## What the guest starts as

`testvm create`, which the `vm` stage runs, makes the guest look like a freshly ordered
server: root reachable with your key and no account of your own. Provisioning then
creates your account with only the sudo a real server grants it, so a deploy that
needs more fails here rather than on the real host.

It is 2 vCPU / 4 GB / 20 GB, close enough to a CX22 for the stack to behave the same way.

## Recovery

The `sshd` stage turns off root and password SSH. It proves your key login before and
after, and snapshots the guest as `pre-sshd` first, reverting to it if your key login
is lost. Two more ways back in, neither of which depends on sshd:

```bash
# Serial console - works even with sshd completely broken.
# Log in as root with the console password, joybox.
testvm console

# Roll back to a snapshot - seconds, rather than a rebuild.
testvm snapshots
testvm revert --snapshot provision-fresh
```

`provision-fresh` is the guest just after first boot, before anything was provisioned.

## Prerequisites

The workstation tooling is declared in the `local_ubuntu` package lists:

```bash
python3 bootstrap.py -a setup -t local_ubuntu --components aptget python
```

That installs `virtinst`, `qemu-system-x86`, `cloud-image-utils` and `age`, the
`paramiko` SSH library, and the `provision_server` and `testvm` commands.

`testvm` runs as you and asks sudo only to write guest images under
`/var/lib/libvirt/images`. It talks to the
system libvirt directly, which needs membership of the `libvirt` group (`groups`
lists yours). If it is missing, add it and log in again:

```bash
sudo usermod -aG libvirt "$USER"
```

Without a `server_vm_key`, you also need an SSH keypair. If `~/.ssh/id_ed25519` does not exist:

```bash
ssh-keygen -t ed25519
```

## Smaller loops

`--components` limits the deploy, the same as for `bootstrap.py`:

```bash
provision_server -s vm --stages deploy verify \
    --components cockpit filebrowser navidrome oscar
```

Those four are the smoke set, chosen for code-path diversity rather than count:
`cockpit` is not a Docker app, `filebrowser` covers writing to the storage mount,
`navidrome` covers the storage path, and `oscar` is built from source and served as raw TCP.

`verify_server --server vm` runs the checks on their own. It exits with the number of
failed checks, and every check tests the effect rather than the configuration: it reads
live socket state to confirm nothing but SSH is listening on `0.0.0.0`. Each check is a function
in `Shared/joybox/hardening.py`.

## Backups

The encrypted backup path is worth exercising locally before it holds real data. Point `backup_key`
at a throwaway SSH key made for the test, [as described
here](../remote-server/backup-restore.md#encryption), then round-trip it:

```bash
python3 bootstrap.py -a backup  -t remote_ubuntu -s vm --components kanboard
python3 bootstrap.py -a restore -t remote_ubuntu -s vm --components kanboard --confirm restore
```

Archives land as `.age` files. During restore the private key is staged on
`/dev/shm` (RAM) and removed afterwards, so it never reaches the server's disk.

Use a throwaway key here, not the one guarding real backups.

## Fidelity gaps

Stated rather than papered over:

- **No sshfs.** `/mnt/storage` is a plain directory on the VM, not a Storage Box
  over FUSE. Mount flags, `idmap=user`, `_netdev` ordering and off-box durability
  are not exercised. Nothing under test depends on those semantics.
- **NAT, not a public address.** The VM is not reachable from the internet, so
  real-world scanning and abuse traffic are not part of the picture.
- **Root's first key comes from cloud-init**, not the provider's control panel. The
  `login` stage that follows is the same.

## Teardown

```bash
testvm destroy
```

Then remove the `server_vm_*` entry from `JoyBox.ini`, or leave it for next time; the
next `provision_server --server vm` builds a fresh guest at the same address.
