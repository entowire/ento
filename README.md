# ento

A private WireGuard network that governs itself.

## 1. What ento is
Devices connect directly to each other over WireGuard, with post-quantum keys on top.
There is no control server to trust: admins sign every change, a few of your own devices (the
nodes) put the changes in order, and every device checks the signed ledger for itself.

One static binary, `ento`, does all of it on Linux (amd64, arm64 and armv7), in userspace.
It also runs [on Windows](#13-windows), and [an app](#12-android) makes an Android phone a device of the network.
The protocol is in [protocol/protocol.md](protocol/protocol.md), also at
https://entowire.com/protocol. This is its reference implementation, in Rust.

No one outside the project has audited it yet.

Install it with `curl -fsSL https://entowire.com/dist/install.sh | sh`. There are packages for Debian 12,
Ubuntu 22.04, Fedora, RHEL, AlmaLinux and Rocky Linux 8, and later versions of them. The installer also adds
their repository, so that updates come with the system's (`ENTO_NO_REPO=1` prevents that). To do it by hand:

```sh
# Debian, Ubuntu
sudo curl -fsSLo /etc/apt/sources.list.d/ento.sources https://entowire.com/dist/ento.sources
sudo apt update && sudo apt install ento

# Fedora, RHEL, AlmaLinux, Rocky Linux
sudo curl -fsSLo /etc/pki/rpm-gpg/RPM-GPG-KEY-ento https://entowire.com/dist/ento.asc
sudo curl -fsSLo /etc/yum.repos.d/ento.repo https://entowire.com/dist/ento.repo
sudo dnf install ento
```

An update restarts the networks that run as services. Or take a single package or binary from
`https://entowire.com/dist/VERSION/`, where `https://entowire.com/dist/latest.txt` names the newest version:

```sh
sudo dpkg -i ento_VERSION-1_amd64.deb            # or arm64, armhf
sudo dnf install ./ento-VERSION-1.x86_64.rpm     # or aarch64
```

### Signed releases
`ento-VERSION.release` names every file of a release by its SHA-256 and is signed with a
release key. There are two release keys, one in use and one kept apart, and either is enough. Each is a
P-521 key and a FIDO2 key on one hardware security key: both must sign, and the second takes a touch.

Every `ento` has the two public keys built in, so an installed one can check a newer release:

```sh
ento release verify ento-VERSION.release ento_VERSION-1_amd64.deb
```

The installer does this too. On a first installation nothing on the machine knows the keys yet, so
that one relies on the site and its HTTPS certificate. The keys are in `src/release.rs`.

The package repositories have signed indexes, which hold the SHA-256 of every package. Their keys are in
`packaging/ento.asc`.

## 2. Quick start
`up` needs root. It stays in the foreground.

Run `init`, `up`, and `invite` on the server. Run `join` and `up` on the laptop.

On the server:

```sh
ento -d ./net init --address 203.0.113.10:7777
ento -d ./net up
```

In another terminal on the server:

```sh
ento -d ./net invite --key ./net/admin.key
```

On the laptop:

```sh
ento -d ./other join --name laptop 'ento://203.0.113.10:7777/...'
ento -d ./other up
```

A network has a fixed IPv4 range, and the number of a removed device is not used again. The default /20 is
enough for 4094 joins in the life of the network. If you expect more, choose a larger range with `init --ipv4`.

ento gives its interface an IPv4 and an IPv6 address. If the system turns IPv6 off for new interfaces
(`net.ipv6.conf.default.disable_ipv6`), ento turns it on for its own one only. If it is off for `all`, ento
leaves it off and uses IPv4.

Check the server with:

```sh
ento -d ./net status         # --json for scripts
```

Afterwards, move `admin.key` and `recovery.key` off the server. To never have them there, start
[from a laptop](#3-starting-from-a-laptop) instead.

### Who may reach what
A new network lets every device reach every other one, unless `init` had `--default-deny`. Rules name
devices, address ranges or tags. A device gets its tags with the invite (`--tags`), or later:

```sh
ento policy                                        # the rules and their numbers
ento tag set --key admin.key laptop staff          # names, numbers and tags are in `ento status`
ento allow --key admin.key --from tag:staff --to device:server --ports tcp:22,icmp
ento policy remove --key admin.key RULE_NUM
```

## 3. Starting from a laptop
Use a separate directory for the server's state. Keep the admin and recovery keys outside it.
Never copy `admin.key` or `recovery.key` to the server.

Do not pass `--tpm` to `init` here: TPM-sealed device keys are hardware-bound to the machine
that seals them and cannot be moved to another host. Seal on the target server with
`keys seal` after copying if it has a TPM, and use `--tpm` when joining the laptop itself.

```sh
# on the laptop
ento -d ./vps init --address SERVER:7777 \
  --admin-key ./secure/admin.key --recovery-key ./secure/recovery.key
ento -d ./vps invite --key ./secure/admin.key --out first.prop
ssh root@SERVER mkdir -p /var/lib/ento
scp vps/chain.bin vps/identity.json root@SERVER:/var/lib/ento/
scp first.prop root@SERVER:
# on the server: start it, then in a second terminal print the invite
ento up
ento submit first.prop
# on the laptop, as root
ento join --name laptop 'ento://...'
ento up
```

Delete `./vps` on the laptop once the server runs: one identity must never run in two places.
If `admin.key` or `recovery.key` are in there, move them out first.

## 4. Admin and recovery keys
The key files are encrypted with a passphrase. Use `--passphrase-file FILE` or `ENTO_PASSPHRASE` for passphrase input.

`init` uses keys you already have when `--admin-key` or `--recovery-key` names an existing file. It
needs both keys, because both sign the first block:

```sh
ento admin keygen admin.key
ento admin keygen recovery.key --role recovery
ento init --address SERVER:7777 --admin-key admin.key --recovery-key recovery.key
```

For automated deployments, `--no-passphrase` (with `init` or `admin keygen`) leaves a new admin key
unencrypted. Whoever can read that file controls the network. The recovery key always has a passphrase,
which `init` can take from `ENTO_RECOVERY_PASSPHRASE`. Add, change or remove a passphrase at any time;
the network needs no change, because the key stays the same:

```sh
ento admin passphrase admin.key                    # asks for the new passphrase
ento admin passphrase admin.key --no-passphrase    # removes it (admin keys only)
```

Keep admin keys off nodes. Keep at least two offline copies of the recovery key.

For several admins, create a proposal with `--out`. Then sign and submit it:

```sh
ento admin keygen ./a2.key --role admin
ento -d ./net admin add --key ./a1.key --threshold 2 --out change.prop ./a2.key
ento sign --key ./a2.key change.prop
ento -d ./net submit change.prop
```

FIDO2 uses its own PIN prompt. Never reuse another key's passphrase as its PIN.

## 5. TPM
Use `--tpm` with `init` or `join`. Use `keys seal` for existing device keys.

```sh
ento keys seal
```

`--tpm-pcrs` is optional. With PCR binding, a firmware update or changed boot settings can lock the device out.

TPM protects keys if the state directory is copied or the disk is stolen.

It does not protect keys from root on the running machine, or from physical bus tapping on a discrete TPM chip.

If the TPM is cleared, the device must join again.

## 6. FIDO2 keys
Key creation tested on a Nitrokey 3 (firmware 2.0.0). Unlocking and signing in a separate run is not yet tested on real hardware.

```sh
ento fido2 check
ento admin keygen test.key --fido2
```

`fido2 check` is read-only. A lost security key cannot be replaced from the file.

Keep a second admin key.

## 7. Nodes
Any device except a phone can become a node later, while it runs, and a device again:

```sh
ento node add --key admin.key DEVICE HOST:7777    # its name or number in `ento status`
ento node remove --key admin.key DEVICE
```

`HOST:7777` is where the other devices reach it. The node listens on that UDP port on all its addresses, so
it can also be behind a router that forwards the port, under the same number. With firewalld, as on
Fedora, RHEL, AlmaLinux and Rocky Linux, open the port first:

```sh
sudo firewall-cmd --permanent --add-port=7777/udp && sudo firewall-cmd --reload
```

`ento node add` then waits for the new node and tells you if it does not answer. `ento status` marks such a
node with `no answer`.

Changes need more than half of the nodes. Every device regularly asks all of them whether its ledger is
current, and stops passing traffic after an hour without an answer from more than half. `ento status` warns
half an hour before. So make nodes of machines that are always on, and go from one to three: two nodes are
no better than one, because both must be up.

### When nodes are lost
Back up `chain.bin` regularly.

After recovery, point the other devices at a current node:

```sh
ento node use HOST:PORT/WG_KEY_HEX
```

Recover once, from the newest copy. If a network was recovered twice from the same point, devices that meet
both stop. To go on, recover once more from the `chain.bin` you want to keep, and point the devices there.
Devices that are only in the other one must join again.

The recovery command can use an existing node or a new server:

```sh
ento -d /var/lib/ento-new recover --key RECOVERY.KEY \
  --chain /backup/chain.bin --new-node NAME=HOST:PORT
```

## 8. Layer 2 between two sites
On site A, use your existing LAN bridge as `br0`:

```sh
ip link add l2 type gretap local 100.111.0.1 remote 100.111.0.2 nopmtudisc ignore-df
ip link set l2 mtu 1500
ip link set l2 master br0    # br0 is your existing LAN bridge
ip link set l2 up
```

On site B, swap `local` and `remote`. Both sites then share one LAN, with full 1500-byte frames.

- **Access:** the tunnel is GRE, which only `--ports all` allows. If your rules do not cover it yet, add both directions:
  ```sh
  ento allow --key admin.key --from device:SITE_A --to device:SITE_B --ports all
  ento allow --key admin.key --from device:SITE_B --to device:SITE_A --ports all
  ```
- **DHCP:** run only one DHCP server on that LAN, or keep DHCP inside each site, on both sides:
  ```sh
  nft add table bridge l2
  nft add chain bridge l2 dhcp '{ type filter hook forward priority 0; }'
  nft add chain bridge l2 dhcp_out '{ type filter hook output priority 0; }'
  nft add chain bridge l2 dhcp_in '{ type filter hook input priority 0; }'
  nft add rule bridge l2 dhcp iifname l2 udp dport 67-68 drop
  nft add rule bridge l2 dhcp oifname l2 udp dport 67-68 drop
  nft add rule bridge l2 dhcp_out oifname l2 udp dport 67-68 drop
  nft add rule bridge l2 dhcp_in iifname l2 udp dport 67-68 drop
  ```
- **One link only:** never join the same two LANs by a second tunnel or cable at the same time. That is a loop, which
  floods both.
- **After a restart:** these commands do not last. Add them to your system's network setup. The tunnel may exist before
  ento runs, and works again by itself when ento restarts.

Each device now also has an address in the LAN of the other. ento never uses such an address for its direct path if it
leads through this tunnel, so the tunnel cannot end up inside itself.

## 9. Next to Tailscale
Tailscale can drop other traffic from `100.64.0.0/10`.

The fix is on Tailscale's side. Use `--netfilter-mode=nodivert`, or its `disable-linux-cgnat-drop-rule` setting.

Do not change ento's address range to work around Tailscale.

## Device names
Use `--name-as LABEL` with `up` to publish device names under `LABEL.internal`.
Use `--hosts` to force `/etc/hosts` instead of `systemd-resolved`; it requires `--name-as`.

```sh
sudo ento -d ./net up --name-as home
ping laptop.home.internal
```

## 10. Run as a system service
The packages contain the units. Without a package, install the binary as `/usr/local/bin/ento`,
copy the unit files and reload systemd:

```sh
sudo cp systemd/ento.service systemd/ento@.service /etc/systemd/system/
sudo systemctl daemon-reload
```

Enable and start the default network or a named instance:

```sh
sudo systemctl enable --now ento.service
sudo systemctl enable --now 'ento@home.service'
```

For example, `/etc/default/ento` can contain:

```sh
ENTO_UP_ARGS="--name-as home"
```

The template reads `/etc/default/ento-%i`.

Two devices keep a direct path as long as they use it. After two minutes without traffic, `ento status` shows
`idle`; the next packets go through a relay until there is a direct path again, normally within a second.
For a direct path it shows the address and the echo time: `[direct 198.51.100.7:41641, 12 ms]`.

Direct paths need a network with an MTU of at least 1340, which nearly all have. If the MTU of a device's network
interface is set to less, its traffic uses the relays, and `ento status` and the log say so.

On Linux, open connections through the network survive a restart and an update of ento. After a crash or a power cut, ento
no longer knows them: where the rules only allow one direction, they continue when the side that opened them sends
something.

The template uses `/var/lib/ento-%i`. Run `init` or `join` with `-d /var/lib/ento-NAME` first. The service is skipped until that directory contains `identity.json`.

## 11. Containers
`packaging/container/` has an image with only the static binary, and a `compose.yaml` that puts the
services of a project on the network as one device. See the `README.md` there.

## 12. Android
Every release has `ento-VERSION.apk` for Android 10 or later on 64-bit ARM phones. Open it on
the phone to install it, and again for a newer version; Android itself only accepts an update with the
same signing key.

`ento invite` in a terminal also shows a QR code: scan it in the app, press Join, and allow the VPN. The
app then shows the devices, and can send the phone's internet traffic through a device that is an exit.
With a name for the network, such as `home`, the phone finds `laptop.home.internal`; it then asks ento
about all names, and ento passes the others on to the phone's own DNS servers, also while an exit is in use.

- The phone's device keys are encrypted with a key that stays in the phone's key storage, so they work
  only there. They are not in backups.
- The app is a device only: administration, nodes and exits stay on the other systems.
- To save the battery, ento falls silent when the phone's apps have not used the network for two minutes. The first
  packet of an app connects it again. Until then, other devices cannot reach the phone. On a charger, it stays
  connected. An app that keeps a connection through the network open keeps ento awake, and so does an exit.
- To start ento with the phone, turn on "Always-on VPN" for it in Android's VPN settings.
- Android runs one VPN at a time, so ento and another VPN app exclude each other.
- With an exit in use, the phone's local network (such as a printer) is not reachable.

## 13. Windows
Every release has `ento-VERSION-windows-amd64.msi` for 64-bit Windows 10 (version 1803) or later. Open it to
install ento, and again for a newer version. It has no Windows code signature, so Windows warns about an
unknown publisher; [the release's own signature](#signed-releases) covers it. It puts `ento` on the `PATH` and adds the service `ento`. Then,
in a terminal that runs as administrator:

```powershell
ento join --name laptop 'ento://203.0.113.10:7777/...'
ento service install --name-as home      # starts it, now and with Windows; takes the options of `up`
ento status
```

- The commands are the same as on Linux, and so are the messages. The state is in `C:\ProgramData\ento`,
  which only administrators can read, and the service writes to `ento.log` there (rotated at 5 MiB to `ento.log.1`). Removing ento leaves it.
- With `--name-as`, Windows asks ento only about the names of the network. Where an organisation manages
  these rules, ento uses the `hosts` file.
- The clock must be right to within five minutes, or no traffic passes; ento warns about it.
- Windows Firewall treats the network like any other, and blocks ping and most services by default. A node
  also needs its port open:

  ```powershell
  New-NetFirewallRule -DisplayName 'ento node' -Direction Inbound -Protocol UDP -LocalPort 7777 -Action Allow
  ```
- With an exit in use, the local network stays reachable, and Windows may still send DNS queries to local LAN DNS servers directly.
- When ento stops, also for an update, Windows closes the open connections through the network.
- As an exit, or as the way into another network, use a Linux device.
- Admin and recovery keys are files with a passphrase: security keys and the TPM cannot be used on Windows.

The tunnel uses the [Wintun](https://www.wintun.net) driver, which the installer brings along, as signed by its authors.

## 14. Building and testing
```sh
cargo build --release                       # needs a C compiler and cmake
cargo test
check/build-static.sh OUT                   # static binary, in a container
sudo unshare -nm --propagation private --pid --fork --kill-child bash check/smoke.sh "$PWD/OUT/ento"
```

`check/` has the lab tests: each script says at its top what it does. They use throwaway network
namespaces or containers. `protocol/vectors/vectors.json` was written from the protocol's text alone
by `check/make_vectors.py`, a second implementation of its encoding and ledger rules, so it also
serves to test other implementations. `protocol/model/` has the TLA+ model of the ledger.

`android/build.sh OUT.apk` builds the app: `android/native/` is ento as a library, `android/app/` the app
around it. With `--debug` it also runs in the emulator.

`packaging/windows/build.sh OUT.msi` builds the installer for Windows, in a container on Linux. What depends on
the system is in `src/sys/`, once for Linux and Android and once for Windows.

`packaging/release.sh` builds and signs a release and `packaging/publish.sh` publishes it.

## 15. License
Copyright 2026 Marius David.

- **Implementation:** GNU General Public License, version 3 or later (`GPL-3.0-or-later`). See `LICENSE`; `NOTICES` has the licenses and source locations of the third-party software it contains (including `musl` for the static Linux binaries and `mingw-w64` for Windows). Every release ships `LICENSE` and `NOTICES` alongside the binaries; packages install them in `/usr/share/doc/ento/` and `install.sh` puts them in `/usr/local/share/doc/ento/` on other distributions. An additional permission allows combining `ento` with the Wintun driver on Windows: see `packaging/windows/WINTUN-PERMISSION.txt` (contributions to `ento` are licensed under `GPL-3.0-or-later` with this permission). The driver itself is under WireGuard LLC's own license, which the installer includes.
- **Protocol (`protocol/protocol.md`):** Creative Commons Attribution 4.0 International (`CC BY 4.0`).
- **Test vectors and formal model:** `CC0 1.0` (public domain).
