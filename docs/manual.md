# ento manual

Everything ento does and how to run it: installing agents, running control nodes, enrolling devices,
policies, routes, exits, DNS, device posture, the admin web interface, single sign-on, operators and
linked networks. The overview is the [README](../README.md); the architecture and security model,
"Not yet" lists where ento does not follow it yet).

## Install

Linux and macOS:

    curl -fsSL https://entowire.com/install.sh | sudo sh

Windows (PowerShell as Administrator; nothing to install first):

    [Net.ServicePointManager]::SecurityProtocol = 'Tls12'; irm https://entowire.com/install.ps1 | iex

The commands people use on their own device need no `agent` (0.58): `ento login`, `logout`,
`status`, `whoami`, `join`, `leave`, `up`, `down` and `exit` are `ento agent login` and so on, which
still work (scripts, and devices of older versions). Texts the control nodes send devices (the
dashboard, the sign-in pages) still say `ento agent ...`, which every version understands.

Two WireGuard clients on one machine (since 0.38.2): if the agent's UDP port (51830) is taken, by
another network's agent or wg-quick, it takes the next free one and logs it, instead of failing to
start. The port only serves direct connections; peers learn it from the control nodes.

Windows and WSL together (0.56.5): inside WSL the agent's default port is 51880, not 51830, also for
an agent installed earlier with 51830 in its service, so that the ento on Windows and the one in
WSL never share a port. With WSL's mirrored networking (`networkingMode=mirrored` in `.wslconfig`;
its sign is a `vEthernet (FSE HostVnic)` adapter) Windows and Linux share one port space, yet
neither lists the other's sockets as in use: on canti a Windows laptop whose WSL already ran ento
sent its handshakes on 51830 and never got an answer (the replies most likely went to WSL), and in the lab the
Windows agent could not bind 51830 at all and stopped. Two more safeguards came with it:
where WireGuard runs in the agent (Windows, macOS, `--userspace`), a port that cannot be bound is replaced by the
next free one (logged) instead of stopping the agent; and when the relay port (3479 on the overlay
address) is held elsewhere, as by the other side of mirrored WSL, the agent runs without relaying
(logged: peers without a direct path are then not reachable) instead of exiting and being restarted
for ever.

On Linux the installed service gets the TPM's group (`/dev/tpmrm0`, usually `tss`) as a
supplementary group, so its hardware key can open the TPM despite the service's narrow capability
set (0.38.2; before, `ento status` showed `hw key: unusable: ... permission denied`). Run
`sudo ento agent install` once to rewrite the unit of an agent installed before.

On Linux the agent is a systemd service, and nothing else: on a system without systemd (QNAP's
QTS, Alpine, OpenWrt; `/run/systemd/system` is missing) `ento agent install` refuses before it asks
for the words or reads the token, and changes nothing (0.56.6); `install.sh` with `ENTO_JOIN` or
`ENTO_TOKEN_FILE` stops there before downloading. Before, install stopped only at writing the unit
(`open /etc/systemd/system/ento-agent.service: no such file or directory`), after the words had been
typed; found on a QNAP NAS (QTS 5.2), whose root file system is also rebuilt at every boot and whose
kernel has no nftables, which the inbound filter needs with the kernel's WireGuard.

Help: `ento` alone lists what a device's person and an administrator need most; `ento help` shows
every command, and `ento help agent`, `admin`, `control` or `update` (or `ento agent` alone, and so
on) one part.

Uninstall (Linux and macOS; asks you to type `delete` first):

    curl -fsSL https://entowire.com/uninstall.sh | sudo sh

It runs `ento agent uninstall --purge`, removes what that leaves (the agent's nftables tables, an
exit's routing rules and table, `ento*` interfaces and namespaces), the state and the binary. The
device stays listed in its network until an administrator deletes it (`ento admin peers`, or the
admin page). Windows: `ento.exe agent uninstall --purge` as Administrator, then delete
`C:\Program Files\ento`.

The installers verify each release's SSH signature (`ssh-keygen -Y verify`, namespace
`ento-release`) against the release key pinned in the script (`release-signing.pub`), then its
SHA-256, before installing. Where OpenSSH is older than 8.1 and cannot verify signatures (Debian 10,
for example), `install.sh` checks a second signature with OpenSSL instead (`<file>.p256.sig`,
ECDSA P-256 over SHA-256, key `release-signing-p256.pem`, also pinned in the script); with neither
tool it stops without downloading. `install.ps1` (Windows) checks the P-256 signature with Windows'
own .NET (since 0.60.3; before, `ssh-keygen -Y verify`, which needed the OpenSSH client and the file
on its input, which PowerShell passed as text: every check of a zip failed, or without a console
never returned). Both keys sign every release file. Each release also has a
manifest (`releases/manifest.json`, the current one's): its version, release time and every file's
SHA-256 and size, signed with both keys (namespace `ento-manifest`). `ento update check` (from 0.36)
checks it with the keys built into the installed binary, never with keys fetched beside it, and
never takes an older version as an update (`internal/update`; `ento update keys` prints the keys'
fingerprints). From 0.37 on, control nodes with `--updates-dir` offer their own release (from 0.58.2, a
build after a release tag, `X.Y.Z-N-gHASH`, offers release X.Y.Z; before, it offered nothing) to the
network's devices (`ento admin updates`), and Linux and macOS agents install it themselves, checked
the same way, with a rollback if it does not come up. `sudo ento update` (0.58) updates now, whatever
the network's rollout says: the newest published release, checked the same way and only if newer,
over the running binary (the previous one kept for `ento update rollback`), then the agent's service
started again with it (Linux and macOS; on Windows it says to run the installer again). On Linux that takes the service of 0.50 or
later: `ento agent install` keeps the binary in `/usr/local/lib/ento/` (root's alone, which the
service may write) with `/usr/local/bin/ento` a link to it; older services kept it read-only, so
their agents could never update themselves. A device installed before 0.50 updates once by hand
(the installer below, or `sudo ento agent install` from the new release), which also updates its
service. It then installs `/usr/local/bin/ento` (Windows: `C:\Program Files\ento`, with
`wintun.dll` and `ento-tray.exe`, see [Signing in on Windows](#signing-in-on-windows)). With `ENTO_JOIN=<domain>` they also install the agent service and enroll with the
words an administrator reads out (see Enrollment by words); `install.sh` also takes
`ENTO_TOKEN_FILE=/path/to/token`. Where `sudo` is sudo-rs (Ubuntu since 25.10), a script read
from a pipe never gets what is typed, so `install.sh` with `ENTO_JOIN` installs ento and then
shows the one command that joins, `sudo ento agent install --join <domain>`, instead of waiting
for words that never arrive (found with nJoy, on Ubuntu 26.04). Then `ento agent install --join <domain>` or, Linux and macOS
only, `ento agent install --token-file <token>` (root or Administrator), and `ento login`.
Phones and Windows take words only (0.23.3): they are people's devices, and a token is a file that
lingers; tokens are for Linux and macOS machines that automation enrolls (servers, prepared
images). An enrollment only takes on a device that is not enrolled yet: on an enrolled device
`install` refuses it (0.10.1), and `install --force` forgets the old enrollment (as
`uninstall --purge`) and enrolls anew; to be in another network as well, `ento join DOMAIN`
(Linux, see [Several networks on one device](#several-networks-on-one-device-051-linux)). State: `/var/lib/ento` (Linux), `/Library/Application Support/ento`
(macOS), `C:\ProgramData\ento` (Windows, SYSTEM and Administrators only). Logs: the journal (Linux,
`journalctl -u ento-agent`), `/Library/Logs/ento-agent.log` (macOS), `C:\ProgramData\ento\agent.log`
(Windows, since 0.32.1, `Get-Content C:\ProgramData\ento\agent.log -Tail 50` as administrator; the
previous 5 MB in `agent.log.1`). Running `ento.exe agent run` by hand on Windows fails at WireGuard's
control pipe (only SYSTEM may own it): read the service's log instead.

`ento down` turns the tunnel off: the service stops and stays off, across reboots and
re-installs too, and on Linux the kernel's WireGuard interfaces (the device's own and those of
linked networks) are removed. `ento up` turns it on again. Merely stopping or restarting the
service leaves a kernel interface in place, working with its last configuration, so that restarts
and upgrades interrupt no connection; `down` is what closes it (elsewhere the interface lives in
the agent and goes away with it). `ento agent run` runs the agent in the foreground instead of as
a service (`up` with a token does the same, as it always did); `down` stops that one too (Linux,
macOS).

On Linux with NetworkManager (desktops), `ento agent install` writes
`/etc/NetworkManager/conf.d/90-ento.conf` (0.22.1; `uninstall` removes it): interfaces named
`ento*` are left unmanaged, so they are not listed in the desktop's network menu. Before that, its
Disconnect took the interface's address away and the device reached nothing until the agent
restarted. The agent also checks its interface every 5 seconds and puts a removed address back, or
brings it up again, whoever changed it (logged as `... had lost its address ...`).

Android: install `ento-android-<version>.apk` from the release (check its signing certificate
first, see below), join with the domain and the words your administrator reads out (the only way
since 0.23.3), or **Scan the QR code** of both their admin page shows (0.30; the app looks the
domain's record up as for typed words and refuses it unless its fingerprint is the code's, then
shows **Join DOMAIN**), **Connect** (Android asks once to allow the VPN), then **Sign in** if
the deployment uses single sign-on (0.55.1: there whenever the phone is connected and no one is
signed in, highlighted while the device waits for approval or its sign-in has ended; **Sign out**
once someone is; 0.56.1: someone is signed in while their layer is open, so Sign in returns right
after Sign out, and Advanced shows whose phone it stays). Since 0.56 the sign-in page opens in the browser and, once the person has signed
in, returns to the app by itself: no code to type (see Single sign-on, apps). Only the network's own range goes through
the VPN; the phone's other traffic is untouched. Always-on VPN (Android settings) works too.
Since 0.60 the phone can be in several networks at once: **Join another network** (under
**Advanced** since 0.61), then the QR code or the domain and words of that network (see Several
networks on one device).

## Android app

`android/` is a small Java app: `EntoVpnService` creates the VPN interface with the device's
address and the network's route (every network's, 0.60) and hands its file descriptor to the agent; `MainActivity` enrolls
with the QR code of the domain and the words an administrator's admin page shows (`ScanActivity`),
or with both typed (**Type the domain and the words instead**), connects, and signs in or out.
After joining with words it connects and starts signing in by itself (0.57: for an invited
account, the sign-in is its setup).
Since 0.55.1 the main screen holds only what a person needs; since 0.61 every network the phone
is in alike: a card per network, with its domain and, while connected, only what it needs of the
person (**Sign in to continue**, waiting for approval, a check the device fails and why; no
"Connected": **Disconnect** says it). The card tapped is outlined in the accent, and the buttons
below it are that network's: **Sign in** or **Sign out**, the exit its administrator offers, the
admin page on admin and operator devices, and **Remove network** in red (asked once more). A
sign-in's outcome shows below the buttons only when it adds something: a failure, or groups that
give the device no access. At the bottom, **Connect** or **Disconnect**, the phone's (one VPN for
every network), then **Advanced**, a small link. The technical details are on `AdvancedActivity`:
the phone's (the agent, routes, DNS server, the exit in use and its network, last error, the
agent's and the app's versions), then each network's under its domain (address and range, whether
it runs, who is signed in, approval, groups, role, peers with their last handshakes, exits offered,
posture, failing checks, attestation); then **Join another network** and **Send logs**. The screens use the website's colours, light or dark as the
phone is (`res/values/colors.xml`, `res/values-night/`). Its one library is ZXing's core (0.30, a single jar without
dependencies), which decodes the camera's frames; the camera code is the app's own (Camera2, no
`androidx`), and the camera permission is asked for when someone scans. Every artifact
Gradle downloads, the build plugin included, is checked against the SHA-256 in
`android/gradle/verification-metadata.xml` (after changing a dependency:
`gradle --write-verification-metadata sha256 assembleDebug assembleRelease`, then review the diff). The agent is the same Go code as on the
other platforms, bound with gomobile (`mobile/`, pinned in `go.mod`):

- enrollment runs WireGuard on a network stack inside the agent (no interface needed);
- the running agent drives wireguard-go on the VPN's interface (`agent.RunOnTUN`); WireGuard's own
  sockets are exempted with `VpnService.protect`, so endpoints inside the network's range (carrier
  NAT uses 100.64.0.0/10) never loop into the tunnel;
- several networks (0.60): Android gives an app one VPN interface, so every network the phone is in
  shares it. The interface carries each network's address and range and their routes; the agent
  runs one WireGuard per network and hands each packet the system sends to the network whose range
  or routes hold its destination (the network whose exit is in use takes the rest, else the
  first), and writes what
  every network sends back to the one interface (`internal/agent/muxtun.go`). Android picks one
  source address whatever the destination, often the first network's: a packet for another
  network leaves with that network's own address, and its answers get the address the program used
  back (addresses and checksums rewritten; flows kept 3 minutes idle, TCP 2 hours). The VPN's one
  DNS server is a network's resolver (the one whose exit is in use, else the first running one's
  that can answer every name, 0.61), which hands the names another network holds (its domain,
  fixed names, forwarded zones) to that network's resolver. Joining another network runs
  its enrollment on a network stack of its own, its sockets protected, and the VPN is created
  again with the new address; approvals come from every network, each notification naming its
  network. `test/e2e-mobile-networks.sh` tries it on Linux, `test/mobilehost` playing the app (0.61:
  also another network's exit, and removing the first network);
- the service starts the agent only once Android reports the VPN network: sockets opened before
  would reach the control nodes outside the tunnel;
- while the tunnel is up, the app shows a notification for each sign-in approval waiting for the
  phone's person (`Approvals`, no push service): since 0.34 the network map says how many wait
  (the phone's map long poll returns early when that number changes) and the app fetches them only
  then, so the phone keeps one request open instead of two (against older control nodes it long
  polls the approvals itself);
  `ApprovalActivity` offers the three numbers and confirms with the platform's BiometricPrompt
  (fingerprint, or the screen lock; Android 8 and 9: the screen lock), with no added library;
- every posture report carries the phone's key attestation (`Attest`, 0.30): a key the Keystore
  made in the phone's secure hardware for a challenge derived from the device's WireGuard key,
  its certificate chain, and its signature of the report's time (see Device posture);
- logs (0.30.3): the agent's and the app's lines go to Android's log and to `files/logs/ento.log`
  in the app's storage (rotated at 1 MiB, one older file kept); a Go panic writes its report to
  `crash-go.txt` (`debug.SetCrashOutput`), a Java crash to `crash-java.txt`, and at each start the
  app records why its previous runs ended as Android says (`ApplicationExitInfo`, Android 11 and
  later: crash, native crash, not responding with its trace, low memory, killed) in `exits.txt`.
  **Send logs** shares all of it, with the device's description and the agent's status, as one
  file through Android's share sheet (`LogsProvider`, no library); nothing leaves the phone
  otherwise (both under Advanced, with the app's version);
- Android fixes a VPN's routes and DNS server when it is created, so the service creates it again
  when the agent wants others (an exit, a route, its resolver as DNS server). Since 0.30.5 it starts
  with the routes and DNS server of this enrollment's last session, so a connection no longer comes
  up, drops and comes up again a few seconds later; only the first one after enrolling, or a real
  change, recreates the VPN. Since 0.63.3 the agent's resolver answers from the start, before any
  control node has answered (with control nodes out of reach, the phone could not resolve any name
  until Disconnect), and an exit's 0.0.0.0/0 is never taken from the last session (until the map
  names the exit, the VPN would swallow all the phone's traffic); it comes with the map;
- starting, stopping and creating the VPN again run one at a time, off the main thread (0.63.3):
  stopping waits for the agent, and a Disconnect that waited on the main thread (up to 30 s while
  no control node answered: the agent's retry did not notice it was stopped) made Android end the
  app as not responding. Nothing creates the VPN again once Disconnect is tapped;
- battery (0.34): every packet wakes a phone's radio, which then stays on for seconds. Phones are
  quiet: their agent sends no WireGuard keepalives (other devices send one every 25 s to each
  peer), every other agent and the control nodes send them none either (the map marks phones,
  `quiet`), and the map's long poll every 25 s is what keeps the phone's way through its NAT
  to a control node open. An idle peer without a session is not counted as a failed direct path:
  a peer is relayed only when something was sent to it and no handshake followed within 20 s. A
  phone that has not spoken to a peer for a while is reached through a fresh handshake, which costs
  the first packet a round trip, or the relay when its NAT refuses the peer;
- the launcher icon (0.55.1) is entowire's mark, the E with three dots of `site/favicon.svg`, in
  the logo's ink (#262626) on white, an adaptive icon drawn as a vector (`res/drawable/
  ic_launcher_foreground.xml`, also the themed icon of Android 13 and later).

Build (toolchain pinned in `scripts/android.env`: JDK 21, Android SDK 36, NDK, Gradle):

    scripts/android-toolchain.sh        # once: ~/opt/android (or $ANDROID_TOOLCHAIN)
    scripts/build-android.sh            # dist/ento-android-<version>.apk

Without settings the APK is debug-signed, for testing only. With `ENTO_ANDROID_RELEASE=1` the
release APK is built unsigned and signed afterwards with apksigner (key `ento`, PKCS#12, from
`ENTO_ANDROID_KEYSTORE_B64` and `ENTO_ANDROID_KEYSTORE_PASSWORD`; entowire's `publish-site.sh` does
it with the keystore in memory only); the build refuses to run with a key in its environment, so no
build step, plugin or module ever sees it. Android
only accepts updates signed with the same key. The published APK's certificate SHA-256 is in
`android-signing.sha256`; check it before installing:

    apksigner verify --print-certs ento-android-<version>.apk | grep SHA-256

## Build and release

    scripts/build.sh linux/amd64 linux/arm64 darwin/arm64 windows/amd64   # dist/, static, with the pinned toolchain

Windows builds are zips (`ento.exe`, `wintun.dll` and Wintun's licence); the DLL is the official,
signed build pinned by version and SHA-256 in `scripts/wintun.env`.

Releases are tags `ento-vX.Y.Z` on a clean tree, annotated and signed. The entowire repository
publishes them with `scripts/publish-site.sh ento-vX.Y.Z`, which refuses a tag that is lightweight,
not signed by a key it allows or not on its main branch, asks for confirmation, then builds with
no key loaded (the APK unsigned: `ENTO_ANDROID_RELEASE=1 scripts/build-android.sh`), then loads the
keys and signs (the APK with apksigner, its keystore only in /dev/shm), signs (the key never touches the disk: it is loaded into
ssh-agent from SOPS; the P-256 key only in /dev/shm while signing), checks both signatures with the keys embedded in the installer, and deploys
`https://entowire.com/releases/<version>/`. The release includes the Android APK, signed with the app
key and, like every other file, with the release key (`.sig`) and a `.sha256`.

Upgrade agents (and the Android app) before control nodes, at least across 0.11: agents sign their
calls from 0.11 on and work with older control nodes, but control nodes from 0.11 on refuse
unsigned calls, so an older agent can no longer sign in (once its SSO session ends it loses access)
or renew its linked networks (they lapse within the link's TTL), an older CLI cannot administer,
and each refusal from an admin device is audited as `unsigned_call`. In linked networks, upgrade
the home network's devices before its control nodes; the linked network's control nodes can follow
in any order. Posture checks (0.13) need every control node and agent of a network at 0.13 or later
before a policy requires one (see Device posture). From 0.15 the control nodes' plain API answers
only requests addressed to an IP address with JSON bodies (DNS rebinding), which is how agents
call it.

## Run a control plane

Each control node needs a WireGuard key, a public UDP port and access to a shared PostgreSQL
database. Control nodes run unprivileged (userspace WireGuard, no TUN, no capabilities).

    ento genkey > control.key && chmod 600 control.key
    export ENTO_DATABASE_URL='postgres://ento:...@db1:5432,db2:5432/ento?target_session_attrs=read-write'
    ento control run --name ctl-1 --key-file control.key \
      --listen-port 51821 --endpoint 203.0.113.10:51821 --network 100.64.0.0/16

Run as many nodes as you like against the same database; each gets its own overlay address
(`100.64.0.1`, `100.64.0.2`, ...), and agents fail over between them.

### Control nodes that move

Devices hold the control nodes' keys, endpoints and overlay addresses, and learn changes from the
network map, which only a control node gives. If every control node gets a new public address at
once (rebuilt somewhere else) while a device is away, the device has nowhere to fetch that map
from. So (0.29) give the control nodes the domain that publishes the network record (see
[Enrollment by words](#enrollment-by-words)):

    ento control run ... --record-domain example.com

The network map names the domain, and devices keep it. A device that has reached no control node
for 5 minutes looks up `_ento.<domain>` (then every 10 minutes while that lasts) and takes the
endpoints it gives for the keys the device already trusts. Keys and overlay addresses never change
this way: a forged record only sends the device's handshakes where nobody holds a control node's
key. Moving control nodes is then: start them at their new endpoints, publish the record again
(`ento admin record` or `ento control record` prints it; its fingerprint covers the keys only, so
it stays the same), and devices find them within about 15 minutes. An agent that no control node
has answered since it started looks at its first request that fails (a phone's: 5 seconds after
it connects), then every minute (0.63.3 waited 20 seconds more; 0.63.4), and a lookup without an
answer (the phone's network not up yet) is tried again at the next failed request: a phone's agent
runs only while it is connected, and nobody waits in front of a phone that reaches nothing. Each control node checks at its
start and every hour that the record names it at its endpoint, and logs when it does not
(`network record _ento.example.com names this node at ..., not ...`). In the Android app the
record is looked up through the DNS servers of the phone's network, as when joining with words
(IPv4 and IPv6 since 0.63.3: a mobile network may name only IPv6 servers).
Not for linked networks: a device's membership in another network is renewed through its home
network instead.

### Without the control nodes (0.64)

The devices talk to each other directly: while no control node answers, a running agent keeps
its tunnels, its rules and the person signed in on it, as the last map said; what needs the control
nodes stops (signing in, approvals, administration, new devices, key changes, linked networks'
credentials). Each map an agent gets is kept in its state directory (`map.json`, readable by the
agent alone, with the tunnels' preshared keys in it), and an agent that starts applies it at once,
until a control node answers, if it is no older than 7 days: a device that restarts during an
outage comes back with what it had (constitution 2.7). Before 0.64 it came back with its control
nodes as its only peers. `ento status` then says `WARNING: no control node has answered since the
agent started: it uses the network map it kept from TIME`.

When only the agent restarted (an update, `ento down` and `ento up`), the person signed in stays
signed in. When the machine restarted (another boot), their rights ended (see the person layer,
below): the agent keeps the device's own and drops what only its person's would allow, in the
kernel's table or its own WireGuard, until a control node answers; an exit only the person may use
stays unused. The devices it reaches end that person's rights on it when they hear their control
nodes; until then they would still let it in, so this is the one place where ento relies on the
sending side holding back.

There is no break-glass key that every device accepts (2026-11-28): a device that restarts
during the outage would not know it, the ones still running need none, and it would be a key
without a person that cannot be withdrawn while the control nodes are down. A spare admin device
kept apart is in every map like any other, and reaches what its rules allow during an outage.

### Rights decided on the device (0.65)

Each map also says what its peers' rights were decided from: the device's groups, its peers'
groups, the rules that name it and (0.66) the routes through it or its peers. The agent decides
them itself, with the control nodes' own code (what each peer may open, the routes and exits it
may use, what it forwards as a gateway, and that each peer is in its map for a reason), and
compares: where it differs, its log says `rights decided here differ from the network map vN:
...` (once, when it changes; `... agree with the network map vN again` when it ends), its check-ins
say it, and the control node's log says `rights decided on DEVICE differ from its map: ...`. It
changes nothing the device does; it is the first step towards rights that the network's
co-signers sign and devices check themselves (constitution 8.3). A device thereby learns the groups
of the devices in its map and the rules that name it.

### People's SSH keys (0.69)

A person signs changes of the network's rights with one of their keys (constitution 2.1, 8.4): a
passkey, or an SSH key, so that a machine without a browser (a server, a workstation over SSH)
signs as its administrator through ssh-agent. Full administration adds and removes them:

    ento admin person key add ann@example.com ~/.ssh/id_ed25519_sk.pub
    ento admin person key list
    ento admin person key remove ann@example.com 'ssh-ed25519 AAAA...'

The person is named by their e-mail, user name or subject, as a device they signed in on knows
them: a person's key is added once they have signed in somewhere. A key on a hardware key
(`sk-ssh-ed25519`, `sk-ecdsa`: a FIDO key) signs only with a touch; one in a file is taken too, with
a warning, as anything that reads the file signs as that person. Each key added or removed is
audited (`person_key_added`, `person_key_removed`) and is a change of rights: it goes into the
signed rights, which the co-signers check people's signatures against.

With a key of theirs in ssh-agent (`SSH_AUTH_SOCK`; keep it through `sudo` with `sudo
--preserve-env=SSH_AUTH_SOCK`, or run `ento admin` with `SSH_AUTH_SOCK=... sudo -E`), every
`ento admin` command that changes rights signs the change: rules (`allow`, `disallow`, `policy`),
devices (`groups`, `approve`, `suspend`, `resume`, `role`, `delete`), routes and exits, people's
keys. It shows what it signs (`signing with ssh-ed25519 ...: add rule admins -> device:servers
tcp/22`; a security key asks for a touch), and the control node makes it only if the signature
holds. A key on a security key is used from OpenSSH's own ssh-agent (`eval $(ssh-agent)`, `ssh-add`
its file, or `ssh-add -K` for keys kept on the security key): desktop agents (GNOME's, gpg-agent)
refuse such keys.

Without a key of theirs in ssh-agent (0.70), `ento admin` has the person's passkey sign the change:
it prints a link to a page on the device's own sign-in, which shows the change and signs it with the
passkey, and goes on once it is signed (Ctrl-C: nothing is changed). That is also how a person's
first SSH key is signed. Where the network's sign-in is not the control nodes' own, the change is
made unsigned, and `ento admin` says so; for now the co-signers only log what was not signed.

### Co-signers, in shadow (0.67)

A network's co-signers sign its rights; for now they sign what the control nodes propose, and
devices only compare. A co-signer runs on a machine of its own, or in a container of its own:

    ento cosign run --network example.com --listen 10.0.0.5:5801 --state-dir /var/lib/ento/cosign

`--network` is the network's record domain (the control nodes' `--record-domain`; its range when it
has none). On first start it makes its key in its state directory, where it stays: `ento cosign key
--network example.com` prints the public half. Only the network's control nodes should reach its
port. The control nodes get every co-signer's URL and key, in the same order:

    ento control run ... --cosigners http://10.0.0.5:5801,http://10.0.0.6:5801,http://10.0.0.7:5801 \
        --cosigner-keys KEY1,KEY2,KEY3

They have a majority sign the network's rights at each change (their log says when a co-signer
does not answer, or the rights are not signed), and each map carries the device's part, which the
agent checks: where it differs, its log and the control node's say so as above
(`signed rights N: ...`); `signed rights N: signed by a majority of the co-signers` when a new one
checks.

Co-signers are nodes of the network too (0.72; constitution 8.6). Each gets an address in the
network's first /24, from `.241` on (control nodes take theirs from `.1`), and a public UDP port
for its tunnels with the network's devices; it makes a WireGuard key of its own on first start,
which `ento cosign key --wireguard --network example.com` prints:

    ento cosign run --network example.com --listen 10.0.0.5:5801 --state-dir /var/lib/ento/cosign \
        --peers KEY1,KEY2,KEY3 --address 100.64.0.241 --wireguard-port 53001

The control nodes put them in the signed rights, each as WIREGUARD-KEY@ADDRESS@ENDPOINT in the
order of `--cosigner-keys`, and the interval after which a device asks them itself:

    ento control run ... --cosigner-nodes WG1@100.64.0.241@203.0.113.5:53001,WG2@...,WG3@... \
        --fresh-minutes 30

Every 5 minutes the control nodes have each co-signer sign that the rights it signed last are still
the newest (`--peers` lets a co-signer tell that a majority signed them), and every map carries
that freshness. A device keeps a tunnel to each co-signer the signed rights name, whatever else the
map says: it sends nothing through it and lets nothing in from it but answers. When a majority's
freshness of the rights it holds is older than the network's interval (`--fresh-minutes`, 30
unless set, and at least twice the 5 minutes), the device asks the co-signers themselves, at most
every 5 minutes: rights they still call the newest count as fresh again; newer ones that a majority
of them answered with are taken at once where the network enforces its signed rights (what they
remove is gone; what they add comes with the control nodes' next map, which carries the plumbing).
Stale rights stay in use; the device logs `WARNING: signed rights N: not said to be the newest by a
majority of the co-signers within ...` and says so at its check-ins, so the control nodes log it
as a rights check (`rights decided on peer ...`). The co-signers log each device that asks (`...
asked for its rights: rights N`).

The dashboard lists the co-signers among the devices, after the control nodes (0.72.1; filter
"Co-signers"): `Co-signer 1` to `3` in the order of their addresses, each with its address,
endpoint, signing and WireGuard keys, and when it last signed freshness for the control node
answering the page ("signing" while that was within 15 minutes); the Overview says how many are
signing. `ento status` names their tunnels `co-signer 1` to `3` in the same order (from the map the
device keeps), where before they were plain `peer (direct)` rows.

## Enroll the first administrator

The first token is created directly in the database:

    ento control token --admin --approve --groups admins --ttl 15m --out admin.token

Other bootstrap operations work the same way, on a control node with `ENTO_DATABASE_URL`, for
deployments that are set up by automation before any administrator has a device:

    ento control allow servers servers
    ento control allow --ports tcp/443 msp:operators servers   # one way (0.52), these ports (0.19.1)
    ento control authority add msp --key entoa1:... --groups operators > msp.token
    ento control admin ops-laptop          # put a device in admin (--off takes it out)

Each of these (`token`, `allow`, `authority`, `admin`, and `groups` and `person`) logs what it changed to the system log, as the
control nodes log theirs (0.35): `audit: action=control_cli by="<user behind sudo> (cli)" from=local
target="ento control ..." result=ok|failed`, so a change made around the control nodes is recorded
too. A device refused a linked network's credential because the person who may join is no longer
signed in on it (their session ended) is logged as such (0.35): `target="link <name>: no person
signed in on this device (their session ended)"`; a device whose groups may never join, as before,
`target="link <name>"`.

On the administrator's machine (root):

    ento agent install --token-file admin.token   # enrolls, then runs as a service

With an identity provider, the first administrator also needs their account there, which the
command line makes too (0.49): with the control nodes' own provider (0.57, below),

    ENTO_ID_KEY=... ento control person --id id.example.com --groups admins admin@example.com

With `--reset`, a person who exists loses every way in first (passkeys, password, app) and gets a
new link: the recovery of an account whose person lost them, from the control nodes alone.

It prints a one-time link to set up the account's passkey (open it on the administrator's device,
once it has joined: the provider is reached through the tunnel); then `sudo ento login`
signs them in on that device, and the dashboard opens with **Sign in** (Admin web interface). From
then on that device administers while they are signed in on it (Roles take a person and a device,
0.54); with nobody signed in, it administers nothing. Run
again for a person who has not set up their account yet, it gives a new link (the first lapsed); for
one who has, it refuses, so it never takes over an account. Logged like the commands above (`ento
control person`).

## Add devices

From a device in admin with an admin signed in on it (or any device in admin, where the network has
no identity provider), as root (on Windows, in a PowerShell run as administrator):

    ento admin token --groups servers --ttl 1h --out server.token
    # on the device:
    ento agent install --token-file server.token

### Enrollment by words

Where a file is awkward to hand over (someone on the phone, a laptop being set up), an
administrator can read out a domain and five words instead (0.20):

    sudo ento admin token --name laptop-7 --words      # five words, single use, 1 h (--ttl up to 24h)
    # on the device (Windows: an administrator's PowerShell, without sudo):
    sudo ento agent install --join example.com         # shows the network and its fingerprint, asks for the words
    curl -fsSL https://entowire.com/install.sh | sudo ENTO_JOIN=example.com sh   # the same, installing ento first

The installation and every join wait for the network (0.56.2): `ento agent install` with words or a
token stores the invitation for the service, which redeems it, and shows `joining network
<domain>...` until the agent has its address (`joined network <domain> as <address>: complete`), or
stops with the agent's reason (`joining network <domain> failed: ...`: an invitation refused is used
up or withdrawn, new words are needed; any other failure the agent retries by itself), or, after 90
seconds, says that it keeps trying; `ento join` (another network, below) does the same. Before,
the installers said `Enrolled.` as soon as the service started, and an `ento status` in the
next seconds answered `not enrolled`; while the invitation is pending it now says `joining`, with
the last attempt's error (the file `enroll.error` beside `enroll.token`), and without root, that
the state is root's. A join that fails still leaves ento installed: on Windows `install.ps1` adds it
to PATH and starts the tray program before it reports the failure (0.56.3; in 0.56.2 it stopped
first, so `ento` was not found), and the hints name `ento status` in an administrator's
PowerShell there, not `sudo`. Every failure of `install.ps1` ends the script with an error and
leaves the window open with its message (0.60.3; before, it called `exit`, which, run through
`irm | iex` closed the Administrator window as soon as anything failed, message and all).

The domain publishes the network's record, the TXT record `_ento.<domain>`, as `ento admin
record` prints it (on a control node: `ento control record`):

    _ento.example.com. TXT "ento1 net=100.64.0.0/16 c=<public key>,<endpoint>,<overlay address> c=..."

It names the overlay range and every control node (public key, public UDP endpoint, overlay
address): what every enrolled device holds already. Publish it again when a control node is added
or its key or endpoint changes; words made before a key changes stop working. With
`--record-domain`, devices that lose their control nodes look for them there
([Control nodes that move](#control-nodes-that-move)). `--record TEXT`
gives the record directly where there is no DNS. The admin page makes words too (**Add a device**, **Five words**).

The control node draws the words from the EFF large wordlist (7,772 words, leaving out the four
with a hyphen: 64.6 bits; the list is embedded unchanged, CC BY 3.0 US, Electronic Frontier
Foundation) and stretches them with Argon2id (256 MiB, 8 passes, about a second; salt: SHA-256 of
the label `ento-words-v1`, the range and the control nodes' keys) into the token secret, from which
the temporary WireGuard key, the preshared key and the enrollment address derive as for any token.
It stores what a token stores, never the words. The device reads the record, asks for the words
(any case, any separator; from the terminal, or a line of stdin; never from the command line),
derives the same secret and enrolls as with a token: the control plane only, approval and groups
come from the token's options or the sign-in. The fingerprint (16 hex digits of the same hash)
lets the person check the record against what the administrator sees.

What protects the words:

- Guessing online is hopeless: each guess costs an Argon2id, and a handshake with a wrong key gets
  no answer at all.
- Offline, only whoever answers the device's first handshake (with a forged record naming their
  server) gets something to test guesses against: the temporary public key in that handshake. Each
  guess still costs a 256 MiB Argon2id, against 2^64.6 words, before the words expire (1 hour by
  default, a day at most).
- A forged or stale record only keeps the device from enrolling: without the preshared key, which
  comes from the words, no other server completes the handshake. Even a device enrolled somewhere
  else would sign in there with passkeys bound to the real identity provider's name, which fail.
- In a DNSSEC-signed zone, a validating resolver refuses a forged record.

In the Android app (0.21.1; since 0.55.1 **Type the domain and the words instead**): the domain, **Find the network** (it shows
the fingerprint), then the words and **Join**. Go cannot find Android's DNS servers by itself, so
the app passes those of the phone's active network (`agent.ResolverVia`); the phone's resolver, not
the app, decides whether DNSSEC is checked, so the fingerprint is the check there.

With the phone in front of the administrator, a QR code saves the typing (0.30): the admin page
shows one beside the words (for its own domain, the page's name without `net.`), and so does

    sudo ento admin token --words --qr [--domain example.com]   # default: the control nodes' --record-domain
    ento control token --words --qr --domain example.com          # on a control node

(the terminal only: never into a file or a pipe). It holds a join code, the domain, the record's
fingerprint and the words in capitals (QR alphanumeric mode, a small code):
`ENTO1:EXAMPLE.COM:8A4D-0034-38BF-6588:ABACUS ZOOM GUMDROP DROPBOX SNOWDROP`. **Scan the QR code**
in the app reads it with the camera, looks the domain's record up as for typed words, and refuses a
record whose fingerprint is not the code's ("do not join"); otherwise it fills in the words and
offers **Join DOMAIN**, so the person sees which network they join. The code is as secret as the
words (single use, an hour by default): shown on a screen to the person holding the phone, never
sent as a picture, which would put the words in writing. Tokens never come as QR codes.

A new device reaches nothing until it is approved and a policy allows it:

    ento admin peers
    ento admin approve 2
    ento admin allow admins servers            # admins, from any device, open connections to servers

Control nodes know a device by its overlay address, which proves the device but not the program on
it: every process, container or app there shares the address. Calls that act with the device's
rights (administration, sign-in, credentials for linked networks) are therefore also signed with
the device's key, which only the agent, root or an administrator can read (X25519 between the
device's key and the control node's, HKDF, HMAC-SHA256 over the request; package `reqsig`). An
unsigned call is refused and audited as `unsigned_call` with the device's role. A signed call sent
twice (the same nonce) is refused too and audited as `signed_call_repeated` (0.28.1): it carries the
device's own signature, as when an HTTP client resends a request on a dropped connection, so it is
no program without the key.

Other commands: `ento admin tokens` (tokens that can still be used, with who created them),
`revoke ID` (a token), `suspend ID` / `resume ID` (a suspended device is removed from the control
nodes' WireGuard altogether: it reaches nothing, not even the control plane or the identity
provider, and no approval or sign-in restores it until it is resumed), `groups`, `delete`,
`policies`, `disallow`.

### Direction and ports

connections to the devices of its destination, which answer them, and nothing the other way. For
the other way, add the reverse policy. A policy can be limited to ports (0.19):

    sudo ento admin allow operators servers --ports tcp/22,tcp/443,icmp
    sudo ento admin allow servers monitoring --ports tcp/9100   # the other way is a policy of its own
    sudo ento admin policy 3 --ports tcp/22                     # an existing policy
    sudo ento admin policy 3 --ports all                        # back to every port

Policies made both ways before 0.52 are split when a control node starts, so that every device
reaches what it reached before: a group to itself is made one way (the same thing), `A <-> B`
becomes `A -> B` and `B -> A` with its ports (merged into an existing `B -> A`), each step in the
node's log. One that requires posture checks stays both ways (its checks apply to whichever side
opens, which no pair of one-way policies says), and so does one whose reverse requires checks of
its own: `ento admin policies` and the admin interface show it as an old rule both ways, and
changing its ports (`policy ID --ports`, or **Make one way**) makes it one way. `--one-way` is
still accepted (every policy is), `--two-way` is refused, and an older `ento admin` asking for both
ways gets one way.

Port rules are `all` (the default), `tcp`, `udp`, `tcp/22`, `tcp/8000-8100`, `udp/53` and `icmp`
(echo requests: ping), at most 64 per policy. Several policies between the same devices add up.
Answers always pass: a device that opens a connection gets its answers (TCP: every segment but an
opening SYN; UDP: datagrams from the address and port it sent to, until 2 minutes after its last
one; ICMP other than echo requests: replies and errors). Traffic from the control nodes (the
control plane, relayed packets) always passes. A host firewall of the device's own (ufw,
firewalld) is another matter: it may drop what reaches the ento interface, ento's filter cannot
let through what it drops, and connections from peers to the device pass only where it allows
them. Relayed packets pass it anyway since 0.59: every agent but a phone's sends each control node
an empty relay frame every 20 s from its relay port (UDP 3479 on its overlay address), so a
stateful firewall takes what the control nodes relay as answers. Before, a device whose firewall
drops incoming connections (ufw's default) received nothing from peers that reached it only
through the relay, and could not reach them either (found on md: SSH from a laptop with ufw to a
server behind a NAT that changes ports, until `ufw allow in on ento0`).

The device that receives a connection enforces the rule, so a peer whose own agent is modified
gains nothing. The control node sends each device, for every peer in its map, what that peer may
open on it, and the agent drops the rest of what arrives through the tunnel: with Linux kernel
WireGuard in an nftables table of its own, `inet ento-filter` (a prerouting chain that judges only
packets arriving on the ento interface, accepts established connections, and is put back within a
minute if something removes it; it runs before the system's own DNAT, so a port the system
redirects, as a firewall that sends 443 to a proxy's port, is judged as the 443 the peer opened;
since 0.20.1, before that an input chain matching conntrack's original port, whose rules made the
firewall fact unknown); in the agent's own WireGuard (macOS, Windows, Android, Linux with
`--userspace`) in the packet path. The system's firewall still applies to what the filter lets
through. Both devices of a policy are in each other's map (one has to answer the other).

What the filter refuses is dropped silently unless the agent runs with `--log-drops` (0.29; `ento
agent install --log-drops` keeps it in the service, and on Linux later installs keep it until
`--log-drops=false`): each new connection refused (TCP: an opening SYN; anything else that is not
an answer) is logged, at most 20 a minute, so a device probing others' ports leaves a trace. With
kernel WireGuard the kernel logs it (two rules before the chain's final drop, `limit rate
20/minute burst 20 packets log prefix "ento-filter drop: " level info`), in the kernel's usual
format:

    ento-filter drop: IN=ento0 OUT= MAC= SRC=100.64.1.5 DST=100.64.1.3 LEN=60 ... PROTO=TCP SPT=40312 DPT=22 ...

(the kernel logs it only from the host's network namespace, unless `net.netfilter.nf_log_all_netns`
is 1); with the agent's own WireGuard, the agent writes the same fields:

    ento-filter drop: IN=ento0 SRC=100.64.1.5 DST=100.64.1.3 PROTO=TCP SPT=40312 DPT=22

Agents older than 0.19 do not enforce direction or ports: they accept everything from the peers in
their map, as before. Adding or changing a policy answers with a warning naming the devices that
its direction or ports rely on and that run an older agent or have never reported. Control nodes
older than 0.19 do not know the rules: they add the policy both ways and for every port, and
`allow` then fails, saying so and how to remove it; `policy ID --ports` changes nothing and says
the control plane is too old. `ento admin policies` shows `->` and the ports (`<->` for an old rule
both ways); in the admin interface, adding a rule has a ports field, and each rule has **Ports**.
Operators may change the ports of a policy that requires no posture checks; changes are audited as
`policy_rules` with what the policy was, and `policy_added`/`policy_deleted` lines carry the
direction and ports.

### Who, on which devices (0.53)

everyone signed in or nobody signed in, on a device group or any device. A person's groups count only
while they are signed in on that device (they leave with the sign-in), a device's groups whoever is
on it:

    sudo ento admin allow engineers servers --on laptops --ports tcp/22   # engineers, on laptops
    sudo ento admin allow '*signed-in' wiki --on laptops                  # anyone signed in on a laptop
    sudo ento admin allow '*nobody' backup --on servers                   # a server with nobody on it
    sudo ento admin allow servers monitoring                              # anyone or nobody, on servers

Who is a people group, `*signed-in` (everyone signed in), `*nobody` (nobody signed in) or `*`
(anyone, signed in or not); `--on` names a device group (its name, or `device:NAME`), and without it
the rule holds on any device. A device group alone as the source means anyone on its devices, as
before 0.53, and a people group alone its people on any device. `ento admin policies` writes a rule
of people on devices as `WHO@DEVICES` (`engineers@laptops`), which `allow` takes as well; the API
keeps the source as one string (`engineers on device:laptops`) and gives `who` and `on` apart.
A control node older than 0.53 matches no device with such a source, so it lets less through,
never more; `allow --on` says so when the control plane ignored it.

The destination is devices (a device group or `*`), a route (`route:NAME`, below) or a forwarded
service (`service:NAME`, see Forwarded services), never who is signed in. Several rules add
up; a rule that requires posture checks still leaves out each of its source devices that fails one.
Operators may not add a rule that reaches the same devices as one with checks without them: a rule
of people on devices counts as reaching the devices of any rule its people and its devices may
share (a people group and everyone signed in may; nobody signed in and a people group may not).

On the Access page the builder reads **Let** who **on** which devices **reach** what **ports**,
with a sentence under it saying what the rule will allow; each rule is shown the same way.

### Routes (networks behind a gateway)

A route makes a network that has no ento agent on its machines, such as an office LAN, reachable
through one device on it, its gateway (0.24): the classic VPN to the office, with policies.

    # on a Linux machine in the office (a small box or a VM): join like any device
    sudo ento agent install --join example.com
    # an admin, once:
    sudo ento admin route add office 192.168.10.0/24 --via office-gw     # several networks: a,b
    sudo ento admin allow staff route:office --ports tcp/445,tcp/3389    # who, and on which ports
    sudo ento admin routes | route delete office

The devices a policy lets reach `route:NAME` get the gateway as a peer that carries the route's
networks, and their agents route those networks into the tunnel (on Android the VPN is created
again when they change). The gateway forwards what each of them may open there and nothing else,
under its own LAN address (masquerade: the office router needs no route back), and the LAN only
answers: it opens nothing into the network, even with a route to it. Nobody reaches a route without
a policy to it: a policy between groups, `*` included, never does, and a route is never a source.
Ports, posture checks and the admin page (**Routes**, **Allow…** to make the policy) work as for
any policy. A device that is itself on a network overlapping a route (in the office) leaves the
route out and reaches the LAN directly; `ento status` shows the routes a device uses
(`routes:`) and those it serves (`gateway of:`).

The gateway runs Linux with the kernel's WireGuard (not `--userspace`); its agent turns on IPv4
forwarding and keeps the forwarding rules in its own nftables table (`inet ento-filter`: a
postrouting masquerade and a forward chain beside its input filter). A firewall on the gateway that
drops forwarded traffic (firewalld does by default) must let traffic from the ento interface out to
the LAN. Routes are for admins; adding and deleting them is audited (`route_added`,
`route_deleted`). Gateways older than 0.24 forward nothing, and routes list a warning until theirs
runs 0.24. A route's networks are IPv4, may not overlap the network's range or another route, and a
route to everything (all traffic through a gateway) is not a route: it comes as an exit.

Groups whose devices must never be gateways (0.41): `ento control run --no-gateways servers`. Then a
route or exit through a device of such a group is refused, a route that already goes through one
(or whose gateway joins such a group later) is never handed to devices, and the dashboard leaves those
devices out of its gateway list. For the operator's own machines enrolled in a network they serve,
such as a provider's infrastructure in a customer's network.

### Exits (all internet traffic through a gateway)

An exit is a route without networks (0.25): the devices a policy lets use it may send all their
internet traffic through its gateway, as OpenVPN's `redirect-gateway` does, for example so that it
leaves from the office's address.

    sudo ento admin route add internet --exit --via office-gw            # --default: used unless turned off
    sudo ento admin allow staff route:internet                           # who (--ports: only those)
    sudo ento exit internet      # on a device: use it; off: none; default: the one used by default
    sudo ento exit               # the choice, and the exits offered

Each device decides: an exit is offered to the devices the policy names, and used once the device
chooses it (`ento exit NAME`, or the button in the Android app), or, for an exit added with
`--default`, unless it turns it off (`ento exit off`). In use, everything but the device's
own networks (its LAN stays reachable directly) goes into the tunnel to the gateway, and names are
resolved there: the gateway answers DNS on its overlay address, passing queries to its own resolver
(a firewall on the gateway that drops input must accept TCP and UDP port 53 on the ento interface:
the agent's filter already lets only the exit's devices reach it; otherwise traffic flows through
the exit but no name resolves).
IPv6 is blocked while an exit is in use, since it would leave beside it. A device that is an exit
uses none.

The gateway forwards to public addresses only: never into private, shared or special ranges
(`10/8`, `172.16/12`, `192.168/16`, `100.64/10` (the network itself), `169.254/16` (link-local,
a cloud's metadata endpoint), multicast, ...), nor to its own addresses; a private network takes a
route of its own, with its policy. The gateway's requirements are a route's (Linux, kernel
WireGuard, ento 0.25 or later; a firewall that drops forwarded traffic must let it out); its
traffic leaves masqueraded behind the gateway's address.

On the device: Linux and Android (0.25). Linux marks WireGuard's own packets and adds two routing
rules and a table (`ip rule` priorities 31770 and 31771, table and mark 30835, as wg-quick does,
with other numbers), and points systemd-resolved at the gateway for every name (routing domain `~.`
on the interface; without systemd-resolved, names go where they went before, which the agent logs).
macOS and Windows leave an offered exit unused for now, with a log line. It is no kill switch:
while the agent is stopped or restarting, traffic takes its normal path; a captive portal (a hotel's
sign-in page) needs the exit off. `ento status` shows the exits offered (`exit:`, which one is
in use) and, on a gateway, `exit for:`.

### Plain WireGuard peers (0.62)

A device that only speaks WireGuard (a router's own client, MikroTik, OPNsense, the official
WireGuard apps) joins with a standard configuration whose one peer is a gateway: a Linux device with
the agent and the kernel's WireGuard (Constitution 6). It is a device like any other: its own address
and name, device groups that rules name (never `admin` or `operator`), in `ento admin peers` with
`via GATEWAY` and `PSK plain`. Full administration adds one:

    sudo ento admin plain add printer --via office-gw --groups printers --out printer.conf   # --qr: for the apps
    sudo ento admin allow laptops printers               # who reaches it
    sudo ento admin allow printers servers --ports tcp/631   # what it reaches, as for any device

Without `--public-key`, the key pair is made there and its private half is in that configuration
only, nowhere else; with `--public-key KEY` (made on the device: `wg genkey | wg pubkey`), the
configuration leaves its private key to the device. The configuration's `Endpoint` is the gateway as
the control nodes last saw it (`--endpoint HOST:PORT` for another: the gateway's WireGuard port must
be reachable from the device; `sudo wg show ento0 listen-port` on the gateway says which it is, and
from 0.62.2 an agent keeps its interface's port across restarts, so it stays), its `AllowedIPs` the network's range, its `PresharedKey` the key of
its tunnel with the gateway (Constitution 9.3): it changes only with a new configuration.

The gateway forwards its traffic: what it opens is judged where it arrives, as anyone's (a device's
own filter, the control nodes' calls); what others open on it, and what the gateway itself opens on
it, the gateway judges by its rules, since it cannot. Devices a rule lets reach it have the gateway as
their peer for it, the relay included, even with no rule between them and the gateway. Only agents
from 0.62 on reach it: an older one (an Android app or a Windows agent not updated yet) takes its
entry for a peer of its own, which it cannot reach. It reaches its
control nodes and forwarded services by the same rules, through the gateway. Deleting it (`ento admin
delete ID`) cuts it off at once. It is online (a green dot on the admin page) while it has handshakes
with its gateway, which reports them every minute (0.62.1; with a gateway or control nodes on 0.62.0
it shows as never seen).

A gateway of plain peers keeps its WireGuard key (their configurations name it): with a hardware key
bound, its daily change is refused while it carries any. A plain peer is a device without people
(6.1): nobody signs in on it, it has only what its device groups give it, and a forwarded service
that needs a person refuses it. Not yet: names (it has no DNS server in its configuration: devices by address),
networks behind other gateways, plain peers of one gateway reaching those of another, adding one from
the admin page, and new configurations for one that exists (delete it and add it again).

### Internal DNS (names for devices and office machines)

With a domain (0.26), devices resolve each other by name, `NAME.example.internal` (their device
names), and the names administrators add. Admins set or change the domain on the **Names** page or
with `ento admin dns domain NAME` (0.55); it is stored with the network, so every control node uses
it at once, and every device's name moves to it with its next map (the added names, relative to
it, move along). The control nodes' `--dns-domain` (the same on each) is only where it starts. Any
well-formed name of at least two labels will do: one under `.internal` never collides with a public
name; a domain of the company's own (`office.example.com`) works too, answered only inside the
network, where it hides the public names it shares from the devices (no proof of ownership is
asked, as it is published nowhere). Not within a zone forwarded to other name servers. A device in
several networks answers a domain for the first network that has it and logs the others' as left

    sudo ento admin dns domain corp.internal                 # set or change the domain
    sudo ento admin dns add nas.office 192.168.10.5          # nas.office.example.internal
    sudo ento admin dns forward office.example.com 192.168.10.1   # names in a zone: the office's own DNS
    sudo ento admin dns                                      # the domain, names and zones
    sudo ento admin dns delete nas.office | dns unforward office.example.com

Each device resolves what it can reach: itself, the devices in its network map, and an added name
when it reaches the address (a device it reaches, a network behind a route it reaches, or an
address outside the network and its routes); a forwarded zone when it reaches one of its servers
(an office DNS server takes a policy to its route that allows `udp/53`). An added name wins over a
device's name (0.50; before, the device's won, so renaming a device took the name over), and only
admins rename a device to or from a name that an added name or a route's gateway uses, or name a
new device so (operators get 403, audited as `peer_renamed` or `token_created`, denied); a rename
that changes a route's gateway is audited as `route_gateway_changed`. Names under `.internal` (reserved for private use) never collide with public ones.

Every agent answers them itself, on its overlay address, port 53: names in the domain from its
network map, forwarded zones from their servers through the tunnel, the names the control nodes
serve (the identity provider's and the admin interface's, 0.30.1, also before approval and without
a domain), and, while an exit is in use, every other name through the exit's gateway. On Linux, systemd-resolved sends it the domain and the
forwarded zones (routing domains on the interface; every name while an exit is in use); without
systemd-resolved the agent logs what to set. On Android the VPN names the agent as its DNS server
(an address no device gets, x.x.0.255, answered inside the agent, since apps cannot listen on port
53), and the agent asks the DNS servers of the phone's other network for every other name; Private
DNS in strict mode bypasses it. macOS and Windows: not yet. Linked networks get the names in their
namespace's hosts file. `ento status` shows `dns:` when the device answers them.

Setting the domain, adding and deleting names and zones is for admins and audited
(`dns_domain_changed`, `dns_record_added`, `dns_record_deleted`, `dns_forward_added`,
`dns_forward_deleted`); the admin page's **Names** page
lists every name devices resolve (devices' names, read-only, then the added ones) and changes them.

### Device posture

A policy can require checks of the devices it comes from: disk encryption, a firewall, Secure Boot
(on phones: an attested verified boot, 0.30), a
minimum system version, a recent security patch (phones, 0.30, `--max-patch-age`), and a recent report. A source device that fails one of them is left out
of that policy until it passes again (fail closed: no report, a report older than the check
allows, or a fact the device could not find out all count as failing). Devices that no such policy
comes from are not affected, and existing policies require nothing.

    sudo ento admin posture add laptops --disk-encryption --firewall \
      --min-os linux=6.1,windows=10.0.22631,darwin=14.0,android=13 --max-age 30m
    sudo ento admin allow laptops servers --posture laptops      # a new policy
    sudo ento admin policy 3 --posture laptops                     # an existing one (none: no checks)
    sudo ento admin posture                                        # list; posture delete NAME

Agents (0.13 and later) report what they find out about the device when they start, when it changes
(they look every minute) and every 10 minutes, in a call signed with the device's key, to every
network the device is in (linked networks too: a network an authority admits devices into can
require checks of them). Collecting never holds up the tunnel; it runs fixed commands only, each
with a timeout:

| Fact | Linux | macOS | Windows | Android |
|---|---|---|---|---|
| system version (`--min-os`) | kernel release (`/proc/sys/kernel/osrelease`), distribution from `os-release` | `sw_vers -productVersion` | 10.0.build.revision (`RtlGetVersion`, registry `UBR`); Windows 11 is 10.0.22000 and later, so `windows=10.0.22631` (23H2), never `windows=11` (refused) | release and SDK level (the app) |
| disk encryption | the file system at `/` is on a device-mapper device that encrypts (`/sys/block/*/dm/uuid` `CRYPT-LUKS1/LUKS2/PLAIN/BITLK/...`), directly or under LVM (found through `mountinfo`); on ostree systems (Fedora Silverblue and Kinoite, CoreOS), where `/` is a composefs overlay, the file system at `/sysroot` (0.19.3); dm-verity and dm-integrity protect integrity only and do not count | `fdesetup status`: FileVault is On | BitLocker protection of the system drive (WMI `Win32_EncryptableVolume`, else `manage-bde -status`) | storage encryption with the user's key (`ACTIVE_PER_USER`, or full-disk `ACTIVE`) |
| firewall | an nftables base chain at the input hook that drops by default, or whose last rule drops or rejects everything (firewalld; iptables-nft and ufw set the policy); else legacy `iptables -S INPUT` read the same way. Rules that drop some packets only (fail2ban's, `ct state invalid drop`) in a chain that accepts the rest do not count, nor do chains at other hooks; a chain google/nftables cannot decode (rules with `ct original`, as firewalld's rich rules with a port) is read with `nft -j` (0.20.1, noted in the agent's log and `ento agent posture`) | `socketfilterfw --getglobalstate` enabled | every profile (domain, private, public) on, group policy first | unknown |
| secure boot | the `SecureBoot` EFI variable; no EFI: off | unknown | registry `UEFISecureBootEnabled` | Android Verified Boot as the phone's secure hardware attests it (0.30, below): on for a verified boot (the system its maker signed) with the bootloader locked; never what the app says |
| security patch (0.30, `--max-patch-age`) | not reported | not reported | not reported | the oldest of the system's, vendor image's and boot image's patch levels the hardware attests; without an attestation that counts, the app's `SECURITY_PATCH` |
| screen lock | unknown | unknown | unknown | a screen lock is set (reported, not checked yet) |

Anti-malware is neither reported nor checked (0.17 to 0.62 had it; removed 2026-11-27): a device
check made with it by an older control node no longer requires it.

Versions compare numerically, part by part (`6.10` is newer than `6.9`; `6.8.0-142-generic` is
6.8.0); systems a check does not name are not limited by its `--min-os`. `--max-age` is 15 minutes
to 30 days (default 30 minutes). `ento agent posture` prints what this device reports, collected
now (`--json` as sent); `ento status` shows the last report the network took and the checks
the device fails; `ento admin peers` has a posture column (`enc+ fw+ sb? linux 6.8.0-142-generic (2m ago)`)
and one for the checks a device fails; for a linked network, `ento status` lists the checks
the device fails there under the linked networks. The Android app shows the failing checks ("This device needs
attention: disk not encrypted"). In the admin interface, devices show their report and each check
(solid where a policy requires it), the **Access** page's **Device checks** add and delete checks (and shows which
policies and links require each), and policies and links show and set theirs (a link also lists
the devices that would be refused now).

A device left out of a guarded policy can still be connected by another policy, so **any other
policy that connects the same devices without the checks makes them moot**, whoever added it: the
same groups in the other order (`allow servers laptops` beside `allow laptops servers --posture
enc`), or `*` on either side, also when written the other way (`device:laptops` for `laptops`: a
plain name matches the device group of that name, 0.51). Adding or changing a policy answers with a warning for each such pair
(the CLI prints it, the admin interface shows it), going by group names: a device that is in
several groups can still be let through by a policy of another of its groups. The warning counts
every policy as connecting its groups both ways and on every port: a connection carries data both
ways whichever side opened it, and agents older than 0.19 enforce neither.

Checks, and attaching them to policies, are for admins: operators list checks, add and remove
policies without checks, but neither change a policy's checks, nor remove a policy that has some,
nor add a policy that would connect a guarded policy's devices without its checks (refused and
audited as `policy_added ... (would bypass policy N)`, `result=denied`). Operators can still change
the groups of ordinary devices, and so move one into a group an unguarded policy lets through.

Checks that policies require do not cover the device's memberships in linked networks. A **link**
can require checks of its own: the home network then issues or renews a credential for that linked
network (and, to a device joining, its enrollment token) only while the device passes every one of
them, evaluated as for policies (fail closed: no report or one older than the check allows is
refused; where a policy requires the same check, a failure it still holds counts too):

    sudo ento admin link create acme --groups operators --grant operators --posture laptops
    sudo ento admin link update acme --posture laptops,boot        # none: no checks
    sudo ento admin links                                          # POSTURE column

A refused device is told which checks it fails and why; `ento status` shows them under its
linked networks (`link acme: FAILS check laptops: disk not encrypted, which this network's link
requires`), and the agent keeps asking (every 30 seconds while joining, every minute while renewing;
within seconds, after reporting at once, when the only reason is a missing or old report). Right
after it starts, the agent waits up to 15 seconds for the home network to take its first report
before asking, so a device that was off longer than its credential lasted is not refused at boot.
Credentials already issued are not withdrawn by the home network: they expire (renewed at half
their lifetime: 10 minutes for devices signed in with SSO, else the link's `--ttl`), and the linked
network then sets the device back to pending. The device does not wait for that (0.35.1): when the
home network refuses a renewal, its agent drops its peers in that linked network at once and asks
the linked network's control nodes to withdraw its approval (`credential_ended` in their audit), and
a renewed credential brings it back. Each change of a check's outcome is audited once, whichever control node
the device asks, as for policies: `link_posture_failed` (`target="peer 7 laptop-1 100.64.1.9
link=acme check=laptops reason=disk not encrypted"`, `result=denied`) when a check starts failing
over the device's facts (also after it failed for want of a report, and for each further check that
starts failing); `link_posture_stale` (`reason=no report in 30m`, `result=ok`) when it fails only
for want of a recent report; `link_posture_passed` when it passes again; `link_posture` when an
admin changes a link's checks (with what they were), `link_created` carries them. Only admins set a
link's checks (like links themselves); a check a link requires cannot be deleted. Links without
checks behave as before. Each linked network can also require its own checks of the devices its authority admits
(agents report there too).

Control nodes evaluate the checks each device must pass when it reports, when policies change and
every 10 seconds (reports age), store the results, and change the network maps only when a result
does. A device reports at most every 30 seconds (later reports are refused with 429, whichever
control node they reach), and a device that starts failing a check over its facts keeps failing it
for at least 2 minutes, even if it reports passing facts meanwhile: a device that flips a fact on
every report cannot make the whole network fetch new maps. An agent whose network map says the
network holds no recent report (after the device slept) reports again at once.

Each change is audited once: `posture_failed` (`target="peer 7 laptop-1 100.64.1.9 check=laptops
reason=disk not encrypted"`, `result=denied`) when a required check starts failing over the
device's facts; `posture_stale` (`reason=no report in 30m`, `result=ok`) when it fails only
because there is no recent report (a laptop asleep, an agent older than 0.13; not for a device
enrolled a moment ago that has yet to report), so that alerts on `posture_failed` are about devices
out of policy; `posture_passed` when it passes again; `posture_check_added`,
`posture_check_deleted`, `policy_posture` (with what it was), and `policy_added`/`policy_deleted`
carry the policy's checks.
Upgrade every control node and agent before requiring checks: an agent older than 0.13 reports
nothing, so its device fails every check, and a control node older than 0.13 ignores checks (it
builds network maps as if policies had none; `ento admin allow --posture` first asks the control
plane whether it knows posture checks, and adds nothing when it does not). The same for links: a
control node older than 0.14 issues link credentials without looking at the link's checks (it keeps
them when it imports the link's token), so upgrade every control node of the home network before
requiring checks of a link; `ento admin link create --posture` says so when the control plane
created the link without them (it first asks whether the control plane can require checks of
links, and creates nothing on an older one), and `link update` is refused by older ones. Until every
home control node runs 0.14, an older one can also delete a check a link requires (it only looks at
policies): the link's devices are then refused with `no such check` until an admin updates the
link. Agents older than 0.14 are refused all the same; they only log why instead of showing it in `ento status`. The facts are the device's own word: they keep honest devices from drifting out of policy, and do
not stop a device whose owner (or an attacker with root on it) reports what they like. Phones'
verified boot and patch levels are the exception (below).

#### Attested facts on Android (0.30)

    sudo ento admin posture add phones --secure-boot --max-patch-age android=90d --disk-encryption

Every posture report of the Android app carries a key attestation: the app asks the Keystore for a
P-256 key made in the phone's secure hardware (the trusted execution environment, or StrongBox),
with an attestation challenge derived from the device's WireGuard key (`attest.Challenge`); the
hardware certifies the key with a chain that ends at Google's attestation root and writes into the
certificate the verified boot state, whether the bootloader is locked, the patch levels and the app
that asked. The report also carries the key's signature of the report's time, so the attestation
cannot be copied: a copy of the device's state on another phone has the WireGuard key but not the
hardware key. The app makes the key again for a new enrollment, after a system update and weekly.

The control node that takes the report verifies it (`internal/attest`) and stores what it found
(`attested` in the facts; the chain itself is not kept): each certificate signed by the next, the
last one carrying a key of Google's roots (embedded, as `android.googleapis.com/attestation/root`
lists them), none but the root outside its validity, none on Google's list of revoked attestation
certificates (keys leaked from phones), the attestation only in the leaf (the app's own key could
sign a forged one placed in front), made in secure hardware (not software) for this device's key,
the key generated there (not imported), the signature of a time within 10 minutes, and, with
`--android-apps PACKAGE:SHA256` on the control nodes, made by that app. On Android, Secure Boot is
then on only for `boot_state=verified` with the bootloader locked, and the patch level is the oldest
attested one; what the app says of either is ignored. A report without an attestation, or with one
that does not count, fails a check that needs Secure Boot, with the reason (`verified boot not
attested: certificate 1 is revoked (a leaked or flawed key)`); `self-signed` (a custom OS such as
GrapheneOS, signed with its own key) fails too (`verified boot: a system its maker did not sign`).
`--max-patch-age` takes days, at least 45 (patch levels name a month); systems that do not report a
patch level cannot be limited.

Revocations: control nodes fetch Google's list (`--attestation-revocations`, default
`https://android.googleapis.com/attestation/status`) once the first attestation arrives, then every
6 hours (every 15 minutes while that fails, logged); networks without phones never ask. With no
list fetched in 3 days, no attestation counts. `--attestation-revocations off` checks none, which
leaked keys make unsafe: only for networks that cannot reach Google, knowingly.

What it does not prove: anything about software running on the phone now (the boot state is the
one it started with), or about a phone whose own hardware key leaked before Google revoked it.
Older apps send no attestation; control nodes older than 0.30 drop it (fail closed: Secure Boot
stays unknown on Android). `ento admin posture add --max-patch-age` refuses to leave a check
without its patch age on an older control node.

### Device names

Every device has a unique name in its network, at most 32 characters of `a-z`, `0-9` and dashes:
the name other devices see in their hosts files, audit lines and the admin interface. It is given
in one of three ways:

- **by the token**: `ento admin token --name web-1` reserves `web-1` for the device that enrolls
  with it. For servers and anything else whose destination is known. The token is refused if the
  name is taken, unless `--replace` lets the new device take over the name (and address) of the
  device that has it when it enrolls: re-enrolling a rebuilt server;
- **by the device**: otherwise it is named after the host name it reports, as `z-<host name>`
  (lowercase, first label only, anything but letters and digits turned into dashes, `-1`, `-2`, ...
  on conflicts). Administrators' names never start with `z-`, so no device can make itself look
  like one an administrator named; `z-` also sorts these devices last;
- **by an authority** (linked networks): a device admitted by an authority is named after it and
  its name at home, `<authority>-<name>`, as its groups are.

The host name a device reported is kept next to its name (`ento admin peers`, last column; the
admin interface, under the name). An administrator can confirm it, which drops the `z-` in one
step (`ento admin confirm-name ID`), or choose any other name (`ento admin rename ID NAME`). A
name does not follow later changes of the device's host name. Devices enrolled before 0.9.0 kept
their names, cleaned up and made unique.

### Admin web interface

`ento control run --admin-ui net.example.com --admin-ui-cert FILE --admin-ui-key FILE` serves a web
interface on port 443 of each control node's overlay address, for that name (point it at the
control nodes' overlay addresses in DNS; the certificate is read again when the file changes): the
network's dashboard (0.39, rebuilt from scratch). It has these pages:

- **Overview**: the control nodes and whether they were heard from lately (each records itself in
  the store every minute, 0.41.2; before, only when it started), counts (devices, people,
  devices waiting for approval, devices failing a check), the devices waiting (approve or remove them
  there), what needs a look (copied identities, failing checks, names to confirm), open invitations,
  the latest activity (0.53).
- **People**: everyone who signed in on a device, from what the devices know (their groups from
  sign-in, their devices and whether they are signed in now); suspend or resume every device of a
  person at once, sign them out of one device. With the control nodes' own provider (`--id`), everyone
  in it too: invite a person (the page shows their setup link, to hand over), change their
  groups, see and remove their passkeys (a lost key: remove them all, then a new setup link),
  disable or enable them, delete them. Everyone changes their own password, passkeys and
  authenticator app on the identity provider's account page, which their name at the bottom of
  the dashboard's side bar opens (after a full sign-in there, and none that would leave them
  without a way to sign in their groups allow).
- **Devices**: every device with its state, checks, last contact and the ento version it reported
  (0.58; marked **old** when older than the control node's, **update failed** with the reason its
  agent gave at its last check-in (0.58.2; also audited as `update_failed` when it changes; before
  0.59.6 a release's download was cut off after 40 s, the agent's limit for any request, so a
  device on a slower connection failed with "context deadline exceeded ... while reading body"
  and stayed behind until updated by hand: downloads now have 10 minutes), and
  **update by hand** on Windows and Android, which do not update themselves yet; searchable), filtered (online, waiting,
  failing a check, suspended, admins, control nodes) and searched. The network's control nodes are
  listed too, first, as what they are (0.63.1): they are part of the network everyone in it should
  see, though not devices (no groups, rules or approval apply to them, so nothing there changes them);
  a control node's panel shows its overlay address, its public endpoint (as the network's record
  gives it), whether it answers, and the version of the one that served the page. A device's panel shows its groups, its posture
  report and each check, and does what the admin commands do: approve and unapprove (**Sign out**
  for a device bound to a person, who gets it back by signing in again; **Unapprove** for others),
  suspend and resume, rename or confirm the reported name, groups (picked as tags, with the
  network's groups suggested; groups that come from sign-in or from an authority are marked, since a
  change would last only until the next one), role, release the hardware key, delete. **Add a
  device** (a dialog over the darkened page, from the Overview too) makes an invitation (an enrollment token: **Five words**, with the QR code for phones,
  or a **Token file**), shown once, with only the groups (picked from the network's) and how long
  it lasts: the device joins named after its host name and waits for approval (0.42.1; a name,
  approval at once, admin rights and replacing a device stay with `ento admin token`); open
  invitations are listed and revoked there, authorities' reusable ones too.
- **Groups** (0.45.3, its own page): people groups and device groups, their members, add and
  remove them, a new group, delete one.
- **Access**: the rules (policies, written as "Let WHO on DEVICES reach WHAT, PORTS", 0.53: who is a
  people group, everyone or nobody signed in, or anyone; devices a device group or any device; what
  devices, a route or a forwarded service), with the device checks they require, and the device
  checks themselves (posture checks: which rules and links require each, how many devices pass).
- **Routes**, **Names** (internal DNS) and **Linked networks** (grouped by the network they lead to,
  with the devices that may join and the checks the link requires; authorities).
- **Activity** (0.53): the network's audit (below), newest first, searched and filtered by result
  (done, refused, failed) and kind, 50 entries a page with **Newer** and **Older** between pages
  (0.57; before, older entries were added below the first 100), each with its date and time, and
  **Export CSV** of what matches. A refresh updates the first page only, so a page being read stays put.
  On a phone's screen (narrower than 700 px) each entry, here and in the Overview's latest activity,
  puts its time and outcome on one line and what happened below it at full width (0.61.1; before,
  the Overview squeezed what happened into a narrow column beside a stretched outcome).

Group names are checked wherever they are set: 1 to 64 characters, no commas or control
characters, `*` only in rules. The page carries the version of the control node that served it and
says so when the control plane runs another (reload it then); browsers revalidate its files every
time (0.23.2). It is plain HTML, CSS and JavaScript embedded in `ento` (about 130 KB besides its fonts, no framework,
nothing loaded from anywhere else: its fonts, Archivo and IBM Plex Mono, are embedded with their OFL
licences), follows the system's light or dark mode, and works down to a phone's width. Commands to
run have a copy button, and their `$` prompt is never selected or copied (0.41.1).

Only approved admin and operator devices get answers (operators see only what they may do, see
Operators below), the page itself included, known by their overlay address as for the admin API
(every enrolled device can reach the control nodes): for the others the interface is not there, their
connection ends before TLS, without its certificate (0.40.2; with sign-in by the device, which shares
the name and serves every device, they get a plain 403 instead). Its API answers
only in a session of that same device: the page shows a code (`K7QM-4TZP`, valid five minutes), and
the session opens when the device approves it with a call signed with its key:

    sudo ento admin ui        # opens the page in your browser, then asks for the code it shows
    sudo ento admin ui CODE   # approves a page you opened yourself

On a device in several networks the code is looked for in each (0.60.3): without `--network`,
first in the network commands act for, then in every other one the device joined, and the page is
approved in the network that shows it, the command saying which. A code says nothing of whose page
it is, and before, the code of another network's page went to the default one only, which refused
it (`no admin page on this device shows this code`). With `--network` or `--link`, only that
network is asked.

Where the network has an identity provider (`--oidc-issuer`), the page can also be opened by signing
in (0.49): **Sign in as NAME** on the page goes to the provider's sign-in (authorization code with
PKCE, the control nodes' own client, which needs the redirect address
`https://<admin-ui>/ui/callback` and the authorization code flow besides the device flow), and the
session opens only for the person signed in on that device in ento right now (the page names them;
with nobody signed in there it says to sign in first), when that person is an admin, an operator or
a viewer by their own groups, on a device that may administer; anyone else is refused (audited as
`admin_ui_signin`, denied). The session has what that person has on that device (0.54: a role takes
both; from 0.50 to 0.53 it had the person's rights alone, and before, a person without a role on an
admin device administered as the device). Each time it
asks the provider for a new sign-in (`prompt=login`, `max_age=0`), not its open session, and checks
the ID token's signature, its nonce and that its `auth_time` is not older than the page's request;
a provider that does not honour them is refused. It lasts as the approved one does (8 hours, 30
minutes unused) and also ends as soon as that person is no longer signed in on the device in ento.
A program on the device that reaches the page from its address lacks the browser's sign-in, and a
new one takes the person's passkey.

On a device that keeps the device's own sign-in to itself (0.57, The network's own identity
provider), **Sign in** goes there instead: anyone with an account signs in with their passkey, is
signed in on the device as they go (whoever was signed in on it is signed out; `binding=changed`),
and the dashboard opens with that same sign-in, through a ticket for that device that is used once
within two minutes (`/ui/here`). It still opens only for a person who is an admin, an operator or a
viewer, on a device that may administer. So a device with nobody signed in opens it too, without a
command first.

(Code approval: Windows: in a PowerShell run as administrator; Android: **Open the admin page**, then **Approve** with
the code, in the app, for admin and operator devices; opened on an Android phone, the page shows these steps first
and the commands for computers below them. While it waits for the approval it shows only the code.) Nothing secret goes to the browser, so a
program on the device without its key can neither get its own page approved nor race the browser
for one. The session (an `HttpOnly`, `SameSite=Strict` browser-session cookie) opens administration
only, never sign-in or credentials for linked networks, and ends after 8 hours, after 30 minutes
unused, when it is closed (the button beside the device's name), or as soon as the device is no longer an approved admin or operator. It is
as safe as the browser holding it: a program that reads that browser's cookies could use it from
the device while it lasts; for such a device, use the command line (signed) and sign out.
The interface accepts a change only with its own request header, from its own origin
and for its own name, so other web pages open on an admin device cannot act through it; the plain
API on port 80 refuses browsers, except that a page opened by name there (someone typing
`http://net.example.com`, or a browser trying http first) is redirected to the same address over https. Connections to port 443 for the provider's name go to
the control nodes' own provider (`--id`), those for any other name to an outside provider
(`--oidc-connect-to`), untouched.

People in the identity provider (0.40; the control nodes' own since 0.57): the dashboard's
**People** page manages them, in process. Every change is audited (`person_added`,
`person_changed`, `person_deleted`, `person_passkey_deleted`, `person_setup_link`). New people and
people without a way in get a setup link the dashboard shows once (the provider sends no mail):
whoever opens it first sets up the account, so hand it over the way you trust. Groups missing in
the provider are made there first.

With the control nodes' own provider, the network's groups are one kind, kept in it (0.42): a group
named for a device, an invitation or a rule is made there too, and the **Groups** page lists the
provider's groups with their devices and their people, adds and removes either, makes a group (empty,
if need be) and deletes one that nothing uses (no rule, device, invitation, link or person; audited
as `group_added` and `group_deleted`), never a built-in one (`admin`, `operator`, `isolated`,
`admins`, `operators`, `viewers`, and the groups the control nodes' flags name for roles, viewing and
approval: 409, 0.50). Inviting a person preselects `users` where the network has it.

### The audit (0.53)

that did it, as before,

    audit: action=policy_added by="laptop (ana@example.com)" from=100.64.1.2 target="policy 9 engineers on device:laptops -> device:servers" result=ok

and the same entry in the network's database, which all its control nodes share (table `ento_audit`:
when, the node, the action, the device and the person signed in on it, its overlay address, the
target and the result: ok, denied or failed). Entries are only ever added: the database refuses to
change, delete or truncate them (a trigger), which the database's owner could still remove; that
and the database's backups are the limits of this record. An entry the database does not take (it
does not answer, 3 seconds at most) stays in the journal, with a second line saying so. The control
nodes' command line (`ento control ...`) writes its line to the system log and the database as well,
unless the database cannot be reached.

Admins, operators and viewers read it (viewing reads the network and its audit, 4.7): the dashboard's
**Activity** and the Overview's latest entries, and

    sudo ento admin audit                         # the latest 50
    sudo ento admin audit --result denied --since 24h
    sudo ento admin audit --action policy_added --search laptops
    sudo ento admin audit --csv > audit.csv       # every matching entry (at most 100 000)

The API is `GET /v1/admin/audit` with `before` (an entry's ID: older ones), `limit` (up to 1000),
`action`, `result`, `q` (text in any field, any case), `since` (RFC 3339) and `format=csv`; an
export is itself audited (`audit_exported`). The audit is kept as long as the database; nothing
removes old entries yet.

### Device groups and people groups (0.44)

Groups are of two kinds, never mixed: **people groups** hold people (their identity provider's
groups, which devices take while their person is signed in) and **device groups** hold devices (a
device's own groups, given by its invitation or an administrator). A device group's name is stored
with the prefix `device:` (in ento's store and in the identity provider, where each group also
carries `meta: {"kind": "devices"|"people"}`); the dashboard and the CLI never show it, so a people
group and a device group can share a name. Invitations and a device's groups take device groups
only (a plain name gets the prefix; a name that is only a people group is refused); a person's
groups take people groups only. A rule can join either kind: from the CLI a plain name means the
device group when only that exists, `device:NAME` names it explicitly where both do, and a rule
written with a plain name matches both. Built-in device groups: `isolated`, `admin` and `operator`
(a device's role; `--admin-groups` and `--operator-groups` name others); people's roles come from
the identity provider's groups (`--oidc-admin-groups`, ...). A control node of 0.44 gives the
devices' own groups of an older network their prefix once, at start; `--no-gateways` takes device
groups.

Where people are managed here, the identity provider is the only source of groups (0.45): the
dashboard lists only its groups, a device group it does not have is refused (make it first: Access,
**New group**), a rule must name one of its groups, and a device group deleted there is taken off
every device within 30 seconds (audited as `groups_synced`; a device left without groups keeps its
approval and reaches only what rules on its person's groups give). The built-in device groups are
made there whenever missing. `ento control groups NAME GROUP...` sets a device's own groups straight
in the database (recovery; out of `isolated` means approved).


A device's own groups decide whether it is in and what role it has; there is no separate approval
or role to set:

- **isolated**: a device in it reaches nothing and nothing reaches it, whoever signs in on it (it
  counts as not approved, with no role and none of its person's groups, and isolating a device ends
  its person's session there: 0.50; before, a person signed in on it gave it their rights back, so
  it could still administer, get linked networks' credentials and relay). A new device whose invitation names no groups lands in it; giving it groups
  (**Let in…** on the dashboard) lets it in, **Isolate** puts it back. `PATCH approved` does the
  same for older clients.
- the device groups **admin** and **operator** (`--admin-groups`, `--operator-groups`) make a device
  an admin or an operator, and nothing else does (0.47): a device's own role is only ever its
  groups. A person's role comes from their people groups, and lasts while they are signed in on the
  device. Only admins put devices in them or take them out; `ento admin role`, `ento control admin`
  and an administrator token or words put the device in that group, even when the token names other
  groups too. A control node of 0.47 puts a device that was an admin or operator by an older flag
  alone in that role's group once, at start (audited as `device_roles_from_groups`).
  in admins signed in on a device in admin; operation, a person in admins or operators on a device
  in admin or operator; viewing, a person in admins, operators or viewers on any device. Either
  alone is no administration: a device in admin with nobody signed in administers nothing (its
  calls are refused with "sign in first"), and an admin person on a laptop outside admin only views
  there. The dashboard shows each layer's role apart: the device's group with a device icon
  (**admin**, **operator**) and the signed-in person's with a people icon (**admins**,
  **operators**); the device has the role when both show (0.54.1), and the People page shows a
  person's role and groups with the same icons (0.54.2). Operators change only devices
  with no role in either layer (neither in admin or operator, nor bound to a person in admins or
  operators). Automation
  administers through `ento control` on a control node (4.6). Where the network has no identity
  provider, nobody can sign in, and a device in admin or operator has that role alone.

  From 0.47 to 0.53 a device left admin when an admin person signed in on it, and an admin or
  operator person administered on any device. A control node of 0.54 keeps each of them where it
  was, once, at start: a device whose person has a role is put in that role's device group (not an
  isolated or suspended one, nor an authority's; audited as `device_role_kept`, and remembered by
  the setting `roles_need_people`, so a removal made afterwards stays).
- **viewers** (`--viewer-groups`, people groups) open the dashboard and the admin API read-only,
  for the people signed in on a device.

Where people are managed here (`--people`), the dashboard refuses to disable, delete or take the
admin group from the only admin who can sign in (enabled, and their account set up), or from your
own account (known by the provider's subject), and asks twice (a confirmation,
then the e-mail address typed) before disabling, deleting or suspending every device of a person.
**Made by** on invitations names the person who made it, or the device when nobody was signed in.
No admin takes another person's account over (0.50): a setup link is made only for an account with
no way to sign in yet (no password, passkey or authenticator app; 409 otherwise), an admin's
passkeys are removed only by an admin signed in on their device (not by a device with nobody signed
in), nobody removes their own, and the last passkey of the only admin who can sign in stays; each
refusal is audited (`person_setup_link`, `person_passkey_deleted`, denied). A person who lost their
passkey: an admin removes their passkeys, then makes the setup link (an account with a password
needs it removed at the identity provider first).

### Sign-in policies (0.46)

Where people are managed here (the control nodes' own provider), the network allows some ways of signing
in: `passkey` (passkey only), `password+passkey` and `password+totp` (a password, then a passkey or an
authenticator app); a password alone never. The default (all three unless changed) applies to people
groups without their own; a people group may have its own (`admins`: passkey only, say), and someone
in several groups may use only what all of them allow. Kept in the network's database (the
default a setting, a group's with the group), enforced by the provider at every sign-in. Always consistent: changing a policy is
refused while anyone would be left without a way in (the refusal names them), and so is putting a
person in a group whose policy their ways of signing in do not meet (a setup link adds one; it also
finishes an unfinished setup or replaces a lost second factor). The dashboard edits the default
(Groups) and each people group's methods, and shows a person's: what they have, what they may use
and what they can use now. API: `GET`/`PUT /v1/admin/signin`.

A setup link starts with the first way the person's policy allows (a passkey, by default); where
it also allows `password+totp`, the page offers it under the passkey button ("No passkey? Use a
password and an app", 0.59.3; the app is an authenticator app), for someone without a device that can hold a passkey,
or whose security key cannot make one.

### Single sign-on

With an OpenID Connect provider, access follows identity instead of manual approval. The control
nodes act as a confidential client using the device authorization grant (RFC 8628):

    export ENTO_OIDC_CLIENT_SECRET=...
    ento control run ... --oidc-issuer https://id.example.com/realms/team \
      --oidc-approve-groups staff --oidc-operator-groups engineers --oidc-admin-groups admins

On an enrolled device:

    ento login        # opens the sign-in page in your browser (or prints the link and a code)

The person types the code the device shows on that page (0.50): control nodes no longer pass on
the provider's link with the code in it, and the control nodes' own provider approves at once only a code typed
on its page; one that came in a link (anyone can send a person a link with their own device's
code) gets a page saying a device asks to sign in as them, to accept or decline.

On Linux, run with sudo, `ento login` opens the page as the person who ran it, in their desktop
session: since 0.59.2 with that session's desktop and application paths too (`XDG_CURRENT_DESKTOP`,
`XDG_DATA_DIRS`, ...) and `/snap/bin`, so `xdg-open` finds their browser even when it is a snap
(Ubuntu's Firefox); without them it fell back to fetching the page and opening its HTML in a text
editor (Ubuntu 26.04).

**Apps sign in without a code** (0.56). An app on the device (the Android app) starts the sign-in
with the address it catches (RFC 8252, e.g. `com.entowire.ento://signed-in`), and where the control
node allows that address (`--oidc-app-redirects`, comma-separated; registered with the provider for
the same client) the sign-in is an ordinary one: the provider's page opens in the browser (the
authorization code grant with PKCE and a nonce), the person signs in, and the provider sends the
browser back to the app, which hands the code to its control node (`POST /v1/login/code`). The
verifier stays on the control node and the state is bound to the device that started the sign-in,
so a link someone else's device started ends in the person's own app and is refused there (409,
audited as `login` denied), and a code is used once. A provider's open session in that browser
signs the person in at once. Elsewhere (an older control node, or the address not allowed) the app
gets a device sign-in and its code, as before.

Run with sudo from a desktop session, the agent opens the page as the user who ran sudo, in that
user's graphical session; without one (SSH, servers) it only prints the link.
On Windows no administrator is needed (0.35, [Signing in on Windows](#signing-in-on-windows)).
`ENTO_NO_BROWSER=1` disables it.
On a terminal it also draws the link as a QR code (0.32.2; `--no-qr` leaves it out): the sign-in can be
finished on a phone, or any device that has the person's security key or passkey, while this one
waits, so a computer without a port for the key, or without a passkey, still signs in. The link
carries the code the device shows, which the identity provider asks to confirm.

A device must reach the identity provider to sign in, before it is approved to reach anything.
Control nodes therefore pass TCP port 443 on their overlay address through to the provider (the
`--oidc-connect-to` addresses; TLS stays end to end): point the provider's name at the control
nodes' overlay addresses. Since 0.30.1 devices do not depend on that DNS record: every device's
network map, approved or not, gives the provider's name (and the admin interface's, `--admin-ui`)
with the control nodes' overlay addresses, and the agent's resolver answers it itself (Linux:
systemd-resolved sends it that name; Android: the VPN names the agent as its DNS server). DNS that
drops answers pointing at private or shared addresses (rebinding protection in home routers and
filtering resolvers) had kept phones from signing in (`DNS_PROBE_FINISHED_NXDOMAIN` for the
provider's name). An identity provider that devices reach directly (no `--oidc-connect-to`) keeps
its own addresses. The same goes for the network's other services whose public names point inside
it (a chat, a SIEM): list them with `--service-names chat.example.com,siem.example.com` (0.30.2) and
the control nodes resolve them with their own DNS every 5 minutes and give every device the
addresses inside the network's range (others are left out: a control node never points a name
anywhere the network itself does not); a name that stops resolving keeps its last addresses. Only enrolled devices get through: holders of enrollment tokens are
refused (audited `idp_connection … result=denied`), and suspended devices reach nothing at all.
A connection must send within 10 seconds, may stay silent for at most 10 minutes and last at most
an hour, and one device may hold 32 at a time (more are refused and audited).

The device is bound to the user; its groups become the user's groups from the ID token, it is
approved if the user is in an approve group, an admin if in an admin group, and an operator if in
an operator group (and not an admin).

The device knows whom it is bound to (0.22): its network map carries the person's username at the
identity provider (`preferred_username`) and readable name, `ento status` shows them, and
`ento whoami` prints the username for scripts (as root: it reads the running agent's state,
which only root can): exit 0 signed in, 2 when the session ended (the device stays bound to that
person, and the name is still printed), 1 bound to nobody (nothing printed); `--json` gives
`user`, `user_name` and `session_active`. It is the control plane's word, received through the
tunnel, so a device can rely on it for decisions such as who owns it.

Each sign-in is audited with whose device it was (`binding=new` for a device signed in on for the
first time, `changed` for another person's, `same`; 0.18): a new binding that makes an admin device
is what a phished sign-in looks like (someone signing in with a link another device asked for), so
alert on it.

Only devices that need a person's sign-in can sign in (0.15): a device approved without one (by a
token, or by an administrator) keeps the rights of that approval, and one admitted through a linked
network those its authority gave; to bind such a device to a person, an administrator withdraws its
approval first. A device starts at most one sign-in every 5 seconds. The agent opens only plain
https sign-in links (anything else a control node sends is printed, not opened), and strips control
characters from what it prints.

### The network's own identity provider (0.57)

The control nodes can be the network's identity provider themselves, instead of one run beside
them (`internal/id`):

    export ENTO_ID_KEY=$(openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -outform DER | base64 -w0)
    export ENTO_OIDC_TOKEN_KEY=$(openssl rand -base64 32)   # both the same on every control node
    ento control run ... --id id.example.com --id-cert id.crt --id-cert-key id.key --id-title Example \
      --oidc-approve-groups staff --oidc-admin-groups admins

- **Where.** `https://id.example.com`, on port 443 of each control node's overlay address (the name
  resolves there, as the dashboard's does), TLS ending at the node with `--id-cert` (read again
  when it changes). Only enrolled devices that are not suspended get a connection, at most 32 at a
  time each (a refusal is audited as `id_connection`); nothing of it is reachable from outside the
  tunnel.
- **Ways of signing in** (Sign-in policies, above): `passkey` (a passkey with user verification),
  `password+passkey` (the password, then a passkey), `password+totp` (the password, then a code
  from an authenticator app: RFC 6238, SHA-1, 6 digits, 30 seconds, each code once; the app names
  it by the network's domain and the person's address, `md.example.com` and `ann@example.com` (the
  title before 0.60.2)), `provider`
  (an outside provider, below). Every
  sign-in asks again: the provider keeps no session. A new passkey must verify the person (a PIN,
fingerprint or the device's own lock): a security key with no PIN set answers with a touch only and
is refused, and since 0.59.2 the page says so (set a PIN on the key, or use another device) and the
audit log names the check that failed; before, the page cleared its message at once, so a touch
seemed to do nothing (found with nJoy, 2026-11-25). The passkeys' relying party is the name
  (`id.example.com`); no WebAuthn extension is asked for, and one a passkey manager returns unasked
  (Android's always adds `credProps`) is ignored, not refused. A passkey that fails in the browser
  before anything comes back (`The passkey was not used`) is told to the provider since 0.72.2: the
  page adds what the browser said and how long it took (`The browser said: NotAllowedError: ...
  (N ms)`), and the control node logs `identity provider: a passkey (signin|account|setup|sign)
  failed in the browser after N ms: NAME: MESSAGE (page focused|NOT focused, visible|hidden; the
  browser)`. Passwords: at least 12 characters, kept as Argon2id hashes (any PHC Argon2id
  hash is taken as it is); after 10 wrong passwords or codes in 15 minutes an account takes no more passwords
  until they have passed (its passkeys still work). App secrets are sealed with a key derived from
  `ENTO_ID_KEY`.
- **The account page** (`https://id.example.com/account`, linked from the dashboard's side bar): after
  a full sign-in, for 15 minutes, people add and remove passkeys, set, change or remove their
  password, and set up, replace or remove their app. A change that would leave them no way in
  their groups allow is refused.
- **Kept in the network's database** (tables `ento_id_*`): people, groups, passkeys, and every
  short-lived record (authorization requests, codes, passkey ceremonies, setup links, refresh
  grants), so either control node answers any step. Secrets are kept by their hash. ID tokens are
  signed with ES256 by `ENTO_ID_KEY`, which is not in the database.
- **The control nodes sign their devices in with it** unless `--oidc-issuer` names another
  provider: the client `ento` is built in (its secret derived from `ENTO_ID_KEY`, so nobody keeps
  it), with the dashboard's callback, `--oidc-app-redirects` and the device grant, and the control
  nodes ask the provider in process, not over the network. `--oidc-*` group flags, sessions and the
  refresh check work as with any provider.
- **The dashboard manages its people** unless `--people` names another provider (People and
  Groups, provider `ento`). Changes take effect at once: disabling or deleting someone ends their
  refresh tokens there, so the next check (`--oidc-refresh-interval`) withdraws their devices.
- **Setup links** (`https://id.example.com/setup#SECRET`): the secret is in the fragment, which
  browsers never send, and reaches the provider only in the page's own call. Once, for 24 hours; a
  new link replaces the last; only for an account that cannot sign in yet (never a way into an
  account in use). The person sets up the first way their groups allow: a passkey, or a password
  and then a passkey or an app. A failed attempt leaves the link usable.
- **Devices** (`ento login`) show `https://id.example.com/device` and a code: typed on that
  page, it is approved with the sign-in; a code that came in a link is shown, and after the
  sign-in the person accepts or declines it. A device that keeps its own sign-in to itself (next)
  gets that instead, when a browser opens on it.
  the provider served a second time, on port 4443 of each control node's overlay address, with the
  same name, certificate and passkeys (the relying party stays `id.example.com`; the page is a
  second origin of it). A person who signs in there is signed in on the device their browser runs
  on, as with a device code, but with nothing to type and nothing that could be sent to someone
  else: the browser being on the device is the proof. That is the agent's to keep: it drops
  everything it forwards to port 4443 of its control nodes (from containers, virtual machines, a
  network behind it; on Linux with the kernel's WireGuard, a rule in the forward chain of `inet
  ento-filter`) and says so at every check-in (`here_guard`). A device that has not said so in the
  last 20 minutes (an older agent, macOS, Windows, Android and Linux with `--userspace` so far) gets
  a page saying to sign in with `sudo ento login`, and a device code there. Any person may
  sign in on any device this way (the one before is signed out, `binding=changed`), except on a
  device invited for another account. `ento login` (directly, or through the running agent
  for a person without sudo) asks for it when it can open a browser on the device (a desktop
  session; not over SSH), opens it and waits (no QR code: a phone cannot use it); an invited
  device's setup link is then on port 4443 too, and setting the account up signs the person in on
  the device. Audited as `id_here`, and the sign-in as `login ... on the device's own sign-in`.
  Microsoft Entra ID, Okta or any OpenID Connect provider instead of a passkey here. Full
  administration names them (`ento admin providers set NAME --title TITLE --issuer URL --client-id
  ID [--domains D,D]`, the client secret asked for or piped in; or the dashboard's Groups page,
  **Sign-in providers**), and every page then offers "Continue with TITLE" above the passkey. ento
  id stays the network's identity provider: people, their groups and roles stay here (the
  dashboard), so a provider that sends no groups (Google) works; devices, apps, the dashboard and
  the device's own sign-in all sign in as before, one more way being offered on the page.
  - **At the provider**: a web application client (confidential), with
    `https://id.example.com/upstream/callback` and `https://id.example.com:4443/upstream/callback`
    as where it sends people back (`ento admin providers` lists them). The issuer must be exactly
    what the provider's discovery names: Google `https://accounts.google.com`; Microsoft a
    tenant's own, `https://login.microsoftonline.com/<tenant ID>/v2.0` (the shared `common` and
    `organizations` are refused, as anyone's tenant signs in there); Okta
    `https://<org>.okta.com` (or an authorization server's). Google Workspace: an **Internal** app,
    so only the Workspace's accounts sign in, and `--domains` with its domain.
  - **Who it signs in**: only people the network has. The first time, the person whose address the
    provider's ID token names (lower case; refused when the token says it is not verified, and
    outside `--domains` when they are given, Google's `hd` too); the provider's account (its
    `sub`) is then linked to them (`ento_id_people.links`), and from then on only that account
    signs them in, whatever address it shows later. Another account showing their address is
    refused (`linked to another account at the provider`): an address given to someone else signs
    no one in. `ento admin providers unlink EMAIL NAME` forgets the link (a lost account), so that
    their next sign-in links the account their address then names.
  - **The sign-in**: the authorization code flow with PKCE (S256), a state and a nonce, `max_age=0`
    and `prompt=select_account`; the ID token is checked against the provider's published keys
    (`internal/oidcrp`, as the control nodes check theirs: issuer, audience, authorized party,
    expiry, nonce) and, when it says when the person signed in there (`auth_time`), refused if that
    was more than 5 minutes before the sign-in started. Nothing of the provider's is kept but the
    link: no tokens, so the provider's own session and second factor are its business, and someone
    disabled or deleted there can no longer sign in here but keeps a device session already open
    until its limits (disable them here to end it at once).
  - **A way of signing in** like the others: `provider` in the sign-in policies (the default,
    unset, allows it; a policy that leaves it out refuses it, `provider is not allowed`). Someone
    counts as able to use one when their account there is linked, or their address is in its
    domains (a provider without domains counts for everyone), so a person who has only that needs
    no setup link, and removing a provider that is someone's only way in is refused (and with it
    the last admin's).
  - **Kept** in the network's database (setting `id_upstreams`), each client secret sealed with a
    key derived from `ENTO_ID_KEY`, bound to its issuer. Audited: `id_provider` (added, changed,
    removed, refused, unlinked) and `id_signin ... via NAME` for each refusal.
- **Services beside the control nodes** that are no devices of the network (entowire's platform
  console on its own nodes) reach it at `--id-listen HOST:PORT`, the same name and certificate on a
  host address (a private one, such as a mesh between the nodes; never a public one).
- **Other applications** of the network sign people in too: `--id-clients FILE`, a JSON list of
  `{"id", "name", "secret" (16 characters or more), "redirect_uris" (exact), "device_grant"}`.
  Confidential clients only, the authorization code with PKCE (S256) required; tokens carry `sub`
  (the person's ID), `email` (verified), `preferred_username`, `name`, `given_name`,
  `family_name`, `amr` (how they signed in) and, always, `groups`. Endpoints: `/.well-known/openid-configuration`,
  `/authorize`, `/token` (authorization code, refresh token, device code), `/device_authorization`,
  `/userinfo`, `/jwks`. Refresh tokens are not rotated (a lost answer never signs anyone out) and
  last 30 days from their last use; ID and access tokens 10 minutes.
- **Audited** in the network: `id_signin`, `id_device`, `id_here`, `id_setup`, `id_account`, `id_provider`, and refusals
  (`id_token`, `id_authorize`, `id_connection`).
- **Device groups**: a device group a device has and the provider does not know is added to it,
  never taken off the device.
- **One invitation** (0.57): `ento control token --words --person EMAIL` makes words that also
  invite that account (made first with `ento control person --id ... --no-link`, not set up yet).
  The device that redeems them is invited for it (`invited` in the audit), and its first sign-in
  is the account's setup: the app's sign-in, or the page `ento login` opens, is a setup link
  (it reaches only that device, in the answer to its signed call) whose last step is that very
  sign-in, done by the provider at once (one passkey, not two: the app is opened with its code, the
  device code approved). Only that account's sign-in binds the device; anyone else's is refused
  (`login ... denied`). The Android app connects and starts signing in by itself after joining
  with words.
  The dashboard does the same since 0.59.5: **People → Invite a person**, with "Five words for
  their device instead of a link", makes the person without a setup link (`no_link` on `POST
  /v1/admin/people`) and words valid for a day that invite them (`person` on `POST
  /v1/admin/tokens`, admins only; an address with no account is refused and leaves no token),
  shown with the steps: join with them, then `sudo ento login` sets the account up.
- **The first administrator** (Enroll the first administrator):
  `ENTO_ID_KEY=... ento control person --id id.example.com --groups admins admin@example.com` on a
  control node (with `ENTO_DATABASE_URL`) prints their setup link.

### Forwarded services (0.33; reached by rules since 0.53)

A service that devices reach by name on the control nodes (an installer for the network's endpoint
agents, say, on machines whose policies open only what that agent needs) can be passed through by
the control nodes like the identity provider:

    ento control run ... --forward agent.example.com=10.0.0.1:8462+10.0.0.2:8462

A TLS connection to the control nodes' overlay port 443 that names `agent.example.com` goes to the
first of those addresses that answers (TLS stays end to end: the service holds the certificate and
sees the control node as its client), with the identity provider's rules: enrolled devices only,
not suspended, 10 seconds to send, 10 minutes of silence and an hour at most, 32 connections per
device; each connection is audited (`forward_connection`, naming the device and the service). Every
device resolves the name to the control nodes' overlay addresses itself, like the provider's (agents
of 0.30.1 or later), so no DNS record is needed inside the network; one pointing there helps tools
outside it. Several services: comma-separated entries, each name once.

other destination: `service:NAME`, without ports (it is reached on its own port), from who on which
devices, with posture checks if the rule requires them:

    sudo ento admin allow '*' service:agent.example.com                  # every approved device
    sudo ento admin allow staff service:wiki.example.com --on laptops

Full administration (a person in admins signed in on a device in admin) reaches every forwarded
service without a rule. A device that no rule lets through gets no answer, not even the service's
certificate (audited `forward_connection`, denied, "no rule lets this device reach it"); an open
connection is checked every 15 seconds and ends when no rule lets the device through any more.
Isolated and suspended devices, and devices not approved, reach none. The first time a control node
of 0.53 or later forwards a service, it adds the rules that keep who reached it before: `*` (anyone
on any device) or, with `--forward-people`, the people groups of those roles (`admins`,
`operators`, the `--viewer-groups`), each audited as `policy_added`; a setting remembers it, so a
rule removed later stays removed. The dashboard's builder offers the forwarded services
(`services` in `/v1/admin/info`). The service still decides who may do what in it.

A forwarded service can be kept to people instead (0.48): only devices with a person signed in on
them in one of the given roles reach it, by the person's own people groups: admin, operator or
viewer (`--viewer-groups`). The device's own role never counts, so an admin device with nobody
signed in is refused like any other:

    ento control run ... --forward console.example.com=10.0.0.1:8481+10.0.0.2:8481 \
      --forward-people console.example.com=admin+operator

A device without such a person gets no answer from the service, not even its certificate: the
connection ends before TLS (audited `forward_connection`, denied, "no person signed in as ...").
An open connection is checked every 15 seconds and ends once the person signs out, their session
closes or their role goes (audited with "ended: the person is no longer signed in as ...").
The roles are listed, not ranked: `operator` alone does not let admins in. `--forward-people` holds
besides the service's rules (both must let a device through); rules of people (`admins ->
service:NAME`) replace it.

### Sign-in approvals

A device can ask that a person approve a sign-in on it from another of their devices, typically
their phone (0.21): the login screen, the screen lock or sudo, as a PAM step. The asking device
shows a number; the phone shows the request with three numbers, and the person picks the one shown
and confirms with a fingerprint or the screen lock:

    sudo ento agent approve --user ana --service sudo     # prints "... pick 47", waits up to 60 s
    # in /etc/pam.d/<service>, before the step it may replace (pam_exec passes PAM_USER, PAM_SERVICE):
    auth [success=done default=ignore] pam_exec.so stdout quiet seteuid /usr/local/bin/ento agent approve --timeout 60s

`seteuid` matters: without it pam_exec runs the program as the real user of the calling process,
which for sudo and su is the person asking, who cannot read the device's key; the request then
cannot be signed and the step answers 3 (unavailable).

`ento agent approve` exits 0 approved, 1 denied (declined, or another number picked), 2 expired
(no answer in time), 3 unavailable (nobody of that name, no device of theirs can approve, too many
requests, the control plane unreachable or older than 0.21; it gives up after 5 seconds without an
answer, 0.22.1, so a broken tunnel does not hold up every sudo), 64 usage. Every exit but 0 lets PAM go
on to the next step, so a phone that does not answer leaves the usual sign-in. It belongs in the
auth stack only; who may sign in at all is still the system's own decision (the account phase).

- **Who.** The name is the identity provider's username or e-mail of a person who has signed in on
  a device of the network (ento keeps `preferred_username` from each sign-in; for devices that
  signed in before 0.21, the next SSO refresh adds it within 2 minutes). Approving devices are that
  person's own, bound to them by single sign-on, approved, not suspended, passing the posture checks
  their policies require, with ento 0.21 or later, and never the asking device. A leaver's phone
  stops approving when the SSO refresh withdraws it.
- **Approving.** The Android app shows a notification for each request while its tunnel is up: it
  asks the control plane through the tunnel, so nothing goes through Google's push service; the
  phone needs a screen lock. On a desktop: `ento agent approvals` lists them and
  `ento agent approvals answer ID NUMBER` (`--deny` before ID refuses) answers.
- **Limits.** An approval is good for one answer and at most 2 minutes (default 60 s). A device may
  ask 10 in 10 minutes, and 20 may be asked for one person. Requests and answers are calls signed
  with the devices' keys. Audited as `signin_approval_requested`, `signin_approved`,
  `signin_denied` (with `wrong number` when the person picked another number: possibly a request
  they did not start), `signin_approval_expired`, each naming both devices and the account. Three
  numbers mean that someone who picks at random approves one request in three: the numbers stop
  approval by reflex, not a person who guesses.

### Sign-in by the device

The control nodes can sign a device's person in to your identity provider, so that a browser on a
device whose person is signed in to ento needs no password or key for the applications behind
that provider (0.32). They are then an OpenID Connect provider for one client, your identity
provider, which brokers to them, at `https://<admin-ui>/device` (it needs `--admin-ui`):

    export ENTO_SIGNIN_CLIENT_SECRET=...   # at least 32 characters, the same in the identity provider
    export ENTO_SIGNIN_KEY="$(openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -outform DER | base64 -w0)"
    ento control run ... --admin-ui net.example.com ... \
      --device-sign-in-client keycloak \
      --device-sign-in-redirect https://id.example.com/realms/team/broker/device/endpoint

The key signs ID tokens (ES256, published at `/device/jwks`); every control node needs the same
one, and the same client secret. Discovery is at `/device/.well-known/openid-configuration`.

- **Whom it signs in.** The browser's connection comes through the tunnel, so its overlay address
  names the device, as for the admin interface. The device's person is signed in when their
  session on it is open (the person layer: a sign-in, or an approved login on the desktop) and
  recent: the device signed them in, or the session opened, within `--device-sign-in-idle` (default
  6 hours; each sign-in through it slides the window). The ID token says who: `sub` and
  `preferred_username` of their last full sign-in at the same identity provider, `email` when the
  name kept is one, `acr` `device`.
- **Whom it does not.** Devices without a person (servers), with their session closed or stale,
  suspended, or admitted through a link (their person belongs to another network). It then sends the
  browser back with `access_denied`, and the identity provider shows its own sign-in.
- **Not a fresh sign-in.** A request with `prompt=login` or `max_age=0` (an application confirming a
  change with the person's own sign-in) is answered `access_denied` from every device, so the
  identity provider asks for its own factors (0.34.2; Keycloak passes `prompt` on to the providers it
  brokers to).
- **Codes.** Single use, one minute, kept in the database (either control node may redeem them),
  bound to the client, its redirect URI and a PKCE challenge (S256, required), and to the person's
  session they were given in, which must still be open when they are redeemed. Unknown clients and
  redirect URIs are refused without a redirect. A device may start 20 sign-ins a minute on each
  node.
- **Audit.** `device_signin` (`ok`, or `denied` with the reason), `device_signin_token` for refused
  redemptions (a failed client authentication is someone else trying to redeem codes).

What it proves is the device, not the program on it: any program of the device's person can sign
them in this way while it lasts, as anything that can use their browser could. Decide in the
identity provider what such a sign-in may reach. With Keycloak: an OIDC identity provider with
signature validation (JWKS URL), PKCE, no user info, hidden on the login page, a first-login flow
that links to the existing account of the same username (`idp-detect-existing-broker-user`,
`idp-auto-link`) and never creates one, and an "Identity Provider Redirector" naming it in the
browser flow of the clients that may use it. Keycloak shows its own sign-in with the provider's
`access_denied`; answers such as `login_required` would be passed on to the application instead,
which is why the provider never sends them. Keep ento's own sign-in on a flow without the
session cookie, or a device could renew the full sign-in it vouches from.

### Copied identities

A device's identity is the key in its agent's state: whoever copies that state to another machine
(as root) has the device. From 0.23 the control plane notices most copies. Every 5 minutes the agent
checks in: it presents the token the previous check-in handed out (kept in `checkin.token` beside
the state, written to disk before it is used) and a fingerprint of the machine (a hash of
`/etc/machine-id`, the Mac's IOPlatformUUID, Windows' MachineGuid or Android's ANDROID_ID, salted
with the device's own key), and gets a new token. Two machines with the same state soon present a
token the other has already spent; a copy also shows another fingerprint. An answer lost on the way
is no copy: the previous token is accepted once more, with a new one; so is no token at all after
only the first check-in, from the same machine (0.28.1: a phone's app restarts its agent moments
after the first network map arrives, which could stop it before it kept the first token, and the
next check-in, without one, suspended the phone).

What follows depends on the device (`ento control run --clone-response`): by default (`auto`) a
device bound to a person by single sign-on is suspended (as an administrator's suspension: it
survives sign-ins), and other devices, such as servers, are reported and keep working (a server
rebuilt with its state but a new machine ID is reported once; its new fingerprint is then the one
expected); `suspend` suspends every device, `report` none. Each suspicion is audited as
`device_clone_suspected` with the reason and both endpoints (reported devices once an hour); `ento
admin peers` shows `suspended:copied?` and `--json` says why, as the admin page does. `ento admin
resume ID` starts the device's check-ins over once you know what happened.

The limit: a quiet move, where the original never runs again and the copy's fingerprint is faked
(root can), goes unnoticed, unless the device's identity is bound to its hardware (below). Agents
older than 0.23 do not check in; the peer list shows them
without a check-in. Two agents on one machine's state would trade its tokens too: from 0.23.1 a
second agent refuses to start while one runs with the same state (Linux, macOS; it tells the
process apart from another that took its PID).

#### Identities bound to the hardware (TPM)

From 0.31 an agent on Linux that finds a TPM 2.0 (`/dev/tpmrm0`) makes the identity uncopyable.
It creates a P-256 signing key inside the TPM, which never hands out the private half (fixedTPM;
`hwkey.json` beside the state holds the TPM's encrypted blob, which no other TPM can load), and
binds it to the device (`POST /v1/hwkey`, audited `hwkey_bound`). The first key a device binds is
its key until an administrator releases it. From then on:

- Every check-in carries that key's signature over the device's WireGuard key, the token and the
  time. A check-in without it comes from a copy (or from the device's own TPM failing): it is
  refused, its token chain left alone, and audited as `device_clone_suspected` with `reason=no
  hardware signature`; the device is asked to change its WireGuard key (in its network map, which
  the original fetches even while a copy competes for its WireGuard session, and at its next
  signed check-in).
  Still unsigned 15 minutes later (the original gone, only a copy left): suspended.
- A signed check-in with a token already spent (a copy checked in first, or state restored from a
  backup on the original machine) is the original: no suspension; it changes its key at once.
- The device changes its WireGuard key every day (`POST /v1/rotate`, audited `key_rotated`): the
  new key is made on the device and certified by the TPM key; the control plane swaps it in the
  device's row (address, name, groups and rights stay) and every map carries it within seconds.
  With kernel WireGuard the change interrupts the device's sessions for about a second. A copy taken
  before a change works for no more than a day, and in practice only until the original's next
  check-in.
- Another hardware key for a bound device (a copy on a machine with a TPM of its own) is refused
  and audited as `hwkey_conflict`; the original changes its key.

Neither a crash nor a lost answer during a change leaves the device with a key nobody knows: the new
key is saved (`next_private_key` in the state) before it is asked for, and while the outcome is
open the agent tries both keys in turn until a control node answers. Clearing or replacing the TPM
loses the key: the device's check-ins then go unsigned, so an administrator releases the binding
(`ento admin unbind ID`, admins only, audited `hwkey_unbound`) and resumes it if it was
suspended; its next key binds. Downgrading a bound device below 0.31 has the same effect.
`ento status` shows `hw key: tpm, bound` and when its WireGuard key was made, `ento admin
peers` a `HW KEY` column (`--json`: `hardware_key`, `hardware_key_at`, `key_rotated_at`).
`--hardware-key off` keeps an agent from using its TPM; `--tpm-device` names another one (a socket:
a software TPM, as the tests use).

What this does not cover yet: proof that the key really is a TPM's (its endorsement certificate)
and a posture check `hardware-bound` that policies and links can require (step 3); macOS (Secure
Enclave), Windows (TPM) and phones (the Android Keystore key signs posture reports only, 0.30);
linked networks' memberships; and root on the device itself, which can use the TPM key as the
agent does while it has the machine.

### Preshared keys (0.62)

Every tunnel has a WireGuard preshared key besides the WireGuard keys (Constitution 9), so that
traffic recorded now stays secret even if the curve of the WireGuard keys is broken later: a
device's with its control nodes, and a device's with each of its peers. The device and the control nodes agree on it with ML-KEM-768 inside the tunnel and
never send it: a device that joins does it in the redeem call, so its first handshake already uses
one, and a device that joined before gets one at its first check-in, without joining again. The
key is the same on all of the device's control nodes, kept in the database (`ento_psks`).

It changes every day and when the device's WireGuard key changes: the agent agrees on the next key
(`POST /v1/psk`), saves it, sets it on its tunnels and confirms it (`POST /v1/psk/confirm`,
audited `psk_changed`), and the control nodes set it on theirs. WireGuard keeps a running session
when its preshared key changes, so nothing is interrupted. A change moves no network map: only the
control nodes' own tunnels change, so no device fetches a map for it. `ento status` shows `psk:
from TIME, changed every 24h0m0s` (`none yet`, `changing`, or `none (the control nodes set none)`
with control nodes older than 0.62).

A lost answer, a crash during a change, or a database restored from a backup leave the device with
a key the control nodes may not have. While no control node answers for a minute, the agent tries
its other keys and no key, each for 20 seconds, and the one a handshake then succeeds with is the
one the control nodes have: it settles on it (and agrees on a new one if that was none). An
ordinary outage costs at most those 20 seconds more.

**After restoring the database from a backup**, its keys are older than the devices' (which
forget a key once it is replaced): run `ento control psk-reset` once, on any control node's
database. The control nodes then set no key, every device finds its way in without one within
about five minutes, and agrees on a new one.

**Between two devices** the control nodes make the key (`ento_pair_psks`) and send it to both in
their maps (`psk`), first as the next key with the time both switch to it, two minutes on, by the
control nodes' clock (the map says what it is, so a device whose clock is wrong still switches with
its peer). All pairs of a network change once a day in one batch, and a device's pairs at once when
its WireGuard key changes. A device that was offline when its peer switched has the key in use in
its next map. `wg show` lists each peer's key under `preshared key`.

Control nodes and agents older than 0.62 set no key, and the newer ones set none with them (a pair
gets a key only when both devices have one with their control nodes), so control nodes and devices
can be updated one at a time. A device that updates itself (Linux, macOS) has its keys at its first
check-in on 0.62; Windows and Android agents do not update themselves yet, so those stay without
until someone updates them: `ento admin peers` has a `PSK` column (`yes`, or `none`; `--json`:
`psk_at`, when its key with the control nodes last changed) and the admin page a line "Preshared
keys" per device, to find them. Not covered yet: linked networks' memberships. A plain WireGuard
peer's key with its gateway is in its configuration (Plain WireGuard peers). `ENTO_PSK_EVERY` (a duration) changes the keys more often, for tests: on agents their key
with the control nodes, on control nodes the pair keys.

### Operators

An operator device administers the network within limits that keep every change reversible:
it may list everything, approve and unapprove, suspend and resume, rename and regroup devices that
are neither admins nor operators (its own excluded), create ordinary tokens (neither admin nor
replacing a device, and into no role group: an invitation into `admin`, `operator` or their
`--admin-groups`/`--operator-groups` gives the device that role, so it is an admin's, 0.50;
admins' are audited as `admin_token_created` or `operator_token_created`) and revoke tokens, and add and remove policies (except where posture checks
are involved: see Device posture). Deleting devices, changing
anyone's role (`ento admin role`), links and authorities stay with admins. Operators use the same
commands and the same admin interface, which shows them only what they may do; refused requests
are audited like an admin's (`result=denied`).

A device's access has two layers (0.27). The **machine layer** is what its enrollment token or an
administrator gives it: approval, groups, a role (`ento admin approve|groups|role`, the admin
page's Approve and Groups). No session or timeout touches it: only unapproving, suspending,
deleting or a suspected copy does. A laptop enrolled with `--groups laptops --approve` stays
connected with nobody signed in, and its SIEM agent keeps sending. The **person layer** is what a
sign-in adds: the person's groups and role (from their identity provider groups), on top of the
machine's while it is open. Policies name groups of either layer.

    sudo ento admin token --name laptop-anna --words --groups laptops --approve   # the machine layer
    sudo ento login        # on the laptop: the person layer (password and security key)
    sudo ento logout       # the person's rights end; the machine's stay
    sudo ento admin groups ID laptops && sudo ento admin approve ID   # an existing device's machine layer

The person layer closes when:

- **the person is idle** for `--session-idle` (8 hours): nothing of theirs crossed the tunnel. The
  agent counts what the device sends that its machine layer alone would not (the network map says
  what that allows, per peer and port; answers and the control plane do not count, everything in a
  linked network's namespace does), and reports in its check-ins (every 5 minutes) how long ago it
  last moved; the control plane adds the person's own administration. A device that is off sends
  nothing, so its person layer closes too. There is no limit on a session's age by default
  (`--session-max`, 0): a session in use is never cut. Agents before 0.27 report nothing: their
  sessions are judged by when a control node last saw the device, as before;
- **they sign out**: `ento logout` (also at the end of a desktop session, from PAM), or an
  administrator's Sign out (`ento admin signout ID`). Told to the control plane within 5 seconds,
  or by the agent once it can reach it; a late logout never closes a session opened since. Told
  at once, it closes whichever session is open, and the command says what happened: `signed out`,
  `nobody was signed in on this device`, or that the control plane could not be reached and the
  agent signs out when it can (`ento status` shows the session as the agent last heard of it).
  Before 0.63.2 a logout named the session the agent had last heard of; after another sign-in it
  had not heard of yet, the control plane kept the newer one open and the command said `signed
  out` all the same. A control plane before 0.63.2 does not say what it did, and the command
  says so;
- **the device starts again**: check-ins carry its boot ID (Linux, Android, macOS; Windows since
  0.32.3, the kernel's boot time without the clock's corrections), and a new one closes the layer, so
  a crash or a flat battery leaves nothing open. On Windows a shutdown with fast startup resumes the
  kernel and is not a new boot; a restart is. While no control node answers, the device itself
  holds the person's traffic back after a restart (see Without the control nodes);
- the identity provider withdraws them (below), or the device is suspended.

It opens again with `ento login` (which waits for the browser; a sign-in across the device's
daily key change finishes too since 0.50: before, the command kept waiting with `?` after the person
had signed in, the sign-in itself done), or, within 7 days of their last full sign-in on the device,
when the person approves a sign-in to its desktop from another of their devices (an approved sign-in
approval, service `gdm-password` by default, `--reopen-services`, asked by that device: the PAM
step at the login screen). After 7 days the next login needs `ento login`. Sign-in approvals
need the machine's approval, not an open person layer (the login screen asks before anyone is signed
in), and a device approves for its person while bound to them, its layer open or not (a phone that
sat idle overnight approves the morning's login). `ento status` shows the session (`session:
open since ...` or closed); `ento whoami` exits 2 while it is closed.


Every sign-in should ask for the user's credentials, not reuse a browser session: bind the client
to a login flow without the session cookie at the identity provider. Credentials for linked networks
last only while the person layer is open (they come from the person's groups), so access to other
networks ends with it. Devices without a person (servers) are not affected. Until 0.27, a device
approved without SSO could not sign in, and a session lasted at most 12 hours (an hour unseen);
signing in replaced the device's own groups. The ID token is
fetched by the control node directly from the token endpoint over TLS, and verified all the same
(0.50; before, TLS stood in for the check, which OpenID Connect allows, and a local process that
took the provider's port could answer as it): its signature against the provider's published keys
(`jwks_uri`, fetched again for a key it does not know yet), with EdDSA, ES256/384 or RS256/384/512
only, and its issuer, audience, authorized party, expiry and issue time; at sign-in, at every
refresh and on the dashboard. A token that fails gives nothing: the sign-in fails, and a refresh
changes nothing (as when the provider does not answer). `--oidc-connect-to` dials a different address for the issuer (e.g. a
private one) while TLS still verifies the issuer's name.

Scopes: ento asks for `openid profile email`, the groups claim's scope where the provider lists it
(Rauthy's `groups`, without which it sends no groups: 0.38.3), and `offline_access` where offered
and refresh tokens are kept.

Within a session, the identity provider stays in charge. With `ENTO_OIDC_TOKEN_KEY` (32 random
bytes in base64, the same on every control node: `openssl rand -base64 32`), control nodes keep the
refresh token of each sign-in, encrypted (AES-256-GCM, bound to the device) in the database, and
every `--oidc-refresh-interval` (2 minutes) one of them asks the provider with it for new tokens:

- refused (`invalid_grant`: the user was disabled or deleted, or their session revoked): the person
  layer loses its rights and closes at once (audit `sso_withdrawn`, with the provider's reason); the
  machine's stay. Which answers count as a refusal is `--oidc-refusals` (STATUS:ERROR, comma-separated;
  default `400:invalid_grant`, as RFC 6749 prescribes). Providers that answer otherwise are named
  there: Rauthy needs `400:invalid_grant,401:Disabled,404:NotFound` (401 `Disabled` for a disabled
  user, 404 `NotFound` for a deleted one or an unknown token). Anything else, a wrong client secret
  (401 `invalid_client`) included, counts as the provider failing and cuts nothing (0.38.2);
- the user's groups changed: the person layer's groups and role follow at once, open or not
  (`sso_changed`), and leaving every approve group leaves it nothing;
- the provider unreachable or failing: nothing changes (`sso_refresh_unavailable` when it starts,
  every 10 minutes while it lasts and once when it is over); the idle limit still applies;
- the stored token does not open with this node's key: it is kept and tried again an hour later
  (`sso_token_unreadable`, failed; before 0.51 it was deleted, and that person was never checked
  again). A control node whose `ENTO_OIDC_TOKEN_KEY` does not open the network's canary (a value
  sealed with the key of the first node that kept tokens) does not start. To change the key on
  purpose, stop the control nodes, run `ento control sso-forget` (it forgets the tokens and the
  canary, and signs those people out: they sign in again), then start them with the new key.

The check runs while the device is bound to the person, also with their layer closed, which keeps
the offline token alive for the next time it opens.

This is plain OpenID Connect, so it works with any provider that issues refresh tokens for the device
grant (Keycloak, Microsoft Entra ID, Okta, Google). Where the provider lists `offline_access`,
sign-in asks for it: such a token belongs to the user rather than to their browser session, so
signing out of another application in the browser does not end the VPN (without it, or if the
client may not have one, sign-in uses an ordinary refresh token). On the provider, let an unused
offline token expire well after the reopening window (7 days; Keycloak: the client's Offline
Session Idle): the refresh every 2 minutes keeps it in use while the device is bound.
Credentials for linked networks of a device checked this way last at most 10 minutes, so a user
disabled at home loses their memberships elsewhere within minutes as well. When the person's
session on the device opens or ends (`ento logout`, idle, a new boot, withdrawn), the agent
asks for those credentials at once, and a refusal ends its access there at once (0.35.1), so a
sign-out closes the customers' networks as quickly as home's own services.

To cut someone off at once, whatever the provider says (someone leaving, a stolen laptop):

    sudo ento admin suspend --user alice@example.com    # every device they signed in on
    sudo ento admin resume --user alice@example.com

`--user` takes the name `peers` shows (or the provider's subject); devices admitted through a linked
network are not included (suspend their authority, or the device). Operators suspend only ordinary
devices; nobody suspends the device they call from. The admin interface offers the same when
suspending one of the person's devices. Suspended devices stay out until resumed, whatever the
provider says, and their refresh tokens are dropped (audited `user_suspended`).

Control nodes log every change and every decision as one line
`audit: action=<action> by="<who>" from=<address> target="<what>" result=<ok|denied|failed>`
(enrollments, sign-ins, approvals, policies, tokens, links, sessions ended, connections passed to
the identity provider, a device showing up from another public address, unsigned calls, sessions of
the admin interface, what the identity provider's checks changed, posture checks a device starts or
stops failing, or fails for want of a recent report, links refusing or granting credentials again
over a device's posture), for a SIEM to collect.

**Tailscale on the same device.** Tailscale numbers its devices from 100.64.0.0/10 and, by default,
its firewall drops every packet from that range that does not arrive on `tailscale0`. If this
network is in that range (the default 100.64.0.0/16 is), the tunnel comes up and handshakes but
nothing answers: no ping, no sign-in page. `ento status` (0.18.2) warns when it finds Tailscale's
rule in force; `sudo tailscale set --netfilter-mode=nodivert` keeps Tailscale but stops that
diversion (the device's own firewall still applies), or stop `tailscaled`. Choosing a network
outside 100.64.0.0/10 (`ento control run --network`) avoids the clash for everyone.

Linked networks (`ento agent link`) put another deployment's network into its own namespace on the
device; the home network can make named services of its own reachable there too (`--link-forwards`,
see [docs/linked-networks.md](linked-networks.md)); a device can also serve a local proxy
into a linked network for programs that need it and the rest of the world at once
(`ento agent link --proxy 127.0.0.1:PORT [--proxy-ports P,P] NAME`).

Credentials for linked networks count the authority's limit (`--max-ttl`) from their issue time
(0.16): presenting the same credential again buys no fresh limit, and one issued in the future
(more than 2 minutes of clock drift) is refused. A membership the linked network's administrators
suspended stays suspended when the home device joins again with a new key.

Tokens are one-time and short-lived. They are read from a file, stdin (`--token-stdin`) or the
`ENTO_TOKEN` environment variable, never from command-line arguments.

### WireGuard's socket on Windows

The agent's WireGuard sends and receives through an ordinary Winsock UDP socket (0.56.4), not
wireguard-go's default on Windows, Registered I/O (RIO): network filter drivers of VPN and security
products can break RIO without an error, so the handshakes count as sent and never leave the
machine. Found on canti: with NordVPN, FortiClient and Cisco AnyConnect installed (all
disconnected), joining timed out (`redeem via 100.83.0.1: ... i/o timeout`, `tx_bytes` rising,
nothing at the control nodes), while a plain socket's packets to the same port arrived. That
diagnosis was wrong: captures at the control nodes later showed the handshakes arriving and answered,
and the lab (`tools/lab`) found the cause in WSL's mirrored networking (0.56.5, above under
installing). The plain socket stays: it works everywhere RIO does.

### Signing in on Windows

The device's key, which signs a sign-in, is readable only by the service and administrators
(`C:\ProgramData\ento`), and Windows has no step at its login screen that reopens the person
layer. Since 0.35 the agent therefore takes the person's requests on a channel of its own, the
named pipe `\\.\pipe\ento-session` (interactive users may connect, the network may not):

    ento login        # in an ordinary PowerShell: no administrator needed
    ento logout
    ento whoami
    ento status       # without an administrator: only who is signed in and the session

The agent runs the sign-in with its key and passes back the link and code; the command opens the
link in the person's browser, where they sign in with their own credentials as anywhere else. Only
a program in the session at the computer's screen may sign in or out (a remote desktop may only
ask whether the session is open; an administrator's `ento login` still works from there),
and a program trusts only an answer from a process in session 0, the services' (anyone who may use
the pipe may open an instance of it, so a program of the person's own could otherwise pose as the
agent and hand out its own sign-in link). Each sign-in and sign-out asked this way is in the
agent's log with the account and process that asked. One sign-in runs at a time: asking again ends
the one before.

`ento-tray.exe`, shipped in the release zip and started at every sign-in to Windows for every
account (`HKLM\...\Run`, written by `ento agent install`, removed by `uninstall`), shows the session
as an icon in the notification area (blue: open; grey: closed; amber: the agent does not answer),
tells the person once when it has ended (at each start of Windows, since a restart closes it, and
when 8 idle hours or an administrator close it), and signs them in when they click the
notification or **Sign in...** in its menu; **Sign out** and **Status** are there too. It holds
nothing: it asks the agent every 15 seconds over the same channel. A device nobody ever signed in to
(a shared or new one) shows a grey icon and is not nagged. `install.ps1` starts it for the person
who ran it, through Explorer, so it does not run elevated.

## Several networks on one device (0.51, Linux; 0.60, Android)

A device can be in more than one network at once, each joined with its own invitation, as equals:
a laptop in its company's network and in a personal one, or in two companies'. The network it was
installed with stays the first; each other one is joined with the words an administrator of that
network reads out:

    sudo ento join md.entowire.net        # asks for the words, like the installer
    ento status                           # the first network, then every network: interface, address, state
    sudo ento status --network md.entowire.net
    sudo ento login --network md.entowire.net
    sudo ento admin --network md.entowire.net peers   # where that network made the device an administrator
    sudo ento leave md.entowire.net

Each joined network gets an interface of its own (`ento1`, `ento2`, ...) and WireGuard port (51831
and up, free ones) in the device's own namespace, so every program on the device reaches every
network. It has its own key and hardware key (a TPM key of its own), rights, inbound filter
(nftables table `ento-filter-ento1`, ...), posture reports and check-ins, person and sign-in, and
internal DNS (its resolver on its own address; systemd-resolved sends its names to it). Its state
is `/var/lib/ento/networks/<domain>/`. The running agent acts on `join` and `leave` without a
restart; an agent started before 0.51 is restarted first (`sudo systemctl restart ento-agent`).
Commands for one network take `--network DOMAIN`: `status`, `login`, `logout`, `whoami`, `approve`
and `approvals`, and every `ento admin` command (`--network` anywhere on its line, as `--link`: before
0.56.6 only right after `admin`, and `ento admin peers --network DOMAIN` silently listed the first
network's devices); without it they are the default network's: the first, unless
`sudo ento network DOMAIN` made a joined one the default (0.58.4; `ento network` lists the device's
networks and says which is first and which is the default; the first network's domain puts the
default back, and leaving the network does too). `approve` (sign-in approvals by PAM), exits and
releases stay the first network's whatever the default. They read
the agent's state, which is root's, so they run with `sudo` (only the first network's `login`,
`logout` and `whoami` go through the running agent for other users); without it `--network` says so
(0.53.1; before, it said the device was in no network).
`ento agent approvals` lists every network's waiting sign-ins, each under its network's name, and a
sign-in started for another network than the first says which. `down`, `up` and `uninstall` act on
all of them.


- **Ranges.** A network whose range overlaps one the device is in (the first, a joined or a linked
  network, or a route in use) is refused before the words are asked for. Networks hosted by
  entowire have distinct ranges; a self-hosted network on the default `100.64.0.0/16` collides with
  another such.
- **Routes.** A route a network offers that overlaps another network's range or a route another
  network already uses is left out, whichever is more specific (the log says so): one network cannot
  take another's traffic with a narrower route. The first to use a route keeps it.
- **Names.** A network's internal domain, forwarded zones and fixed names that overlap another
  network's record domain (the one it was joined with), or names another network already answers,
  are left out of its resolver; a network's record domain is always its own.
- **Forwarding.** Nothing is forwarded between the networks' interfaces, in either direction, even
  where the device is a gateway (each network's nftables table drops it, and counts it).
- **Exits and releases** come from the first network only: a joined network's exits are not used,
  and its release offers are not taken. While the first network's exit is in use, the joined
  networks' own WireGuard packets leave by the device's connection, as the first's do (marked).
  On a phone (0.61) any network's exit can be used, one at a time (below).

Leaving forgets the network on the device (its interface, filter table and state); the network
keeps the device in its list until an administrator there deletes it. Each network learns what
the device reports to it (host name, posture), as any network it is in does. macOS and Windows
join one network for now (`ento join` says so); linked networks remain for keeping
a network apart from the device's other programs (a namespace of its own).

The Android app (0.60) joins further networks too: **Join another network** (under **Advanced**
since 0.61), then the network's QR code, or its domain and words, as for the first (a network the
phone is in, or whose range overlaps one of its ranges or routes, is refused before the words are
checked). Since 0.61 the app treats every network alike, the first included: a card each on the
main screen; the one tapped has its own **Sign in** or **Sign out**, exit, admin page and
**Remove network**. **Connect** and **Disconnect** are the phone's (Android gives an app one VPN,
so every network is up or down together), and approvals arrive from every network, each naming its
network.

- **Removing any network.** A joined network goes while connected. The first network's state is
  the app's state directory itself, so removing it stops the VPN for a moment: the network joined
  next (by domain) moves into its place (its state into the state directory; `mobile.Leave`,
  `agent.LeaveFirstInProcess`) and the VPN starts again with the networks left. Removing the last
  leaves the phone in none, back at **Join your network**. Before 0.61 the first network could only
  go by clearing the app's storage.
- **Any network's exit, one at a time.** Each network's card offers the exit its administrator
  gives this phone; choosing one turns the others' off (`mobile.SetExit` writes `off` in the other
  networks' state). The network whose exit is in use takes every packet no network's range or
  route claims, and its resolver becomes the VPN's DNS server (it asks the exit's gateway, and
  hands the other networks' names to theirs). Should two networks offer an exit used by default,
  the one whose map comes first keeps it; the other logs that the phone uses the first one's.
  Before 0.61 only the first network's exits were used.

The networks are kept apart as on Linux: ranges, routes and names (see Android app for how they
share the one VPN).

## Linked networks

A device can also belong to other, independent ento deployments, each in a network namespace
of its own, admitted by that deployment with credentials your network signs:

    ento admin link create acme --groups operators --grant operators      # your network
    ento admin authority add msp --key entoa1:... --groups operators --max-devices 10 --out msp.token   # theirs
    ento admin link token acme --token-file msp.token                     # your network
    sudo ento agent link acme                                             # a device
    sudo ip netns exec ento-acme ssh <peer>

A device holds one membership per linked network: joining again (a new key) replaces it there, and
the linked network can cap how many devices an authority has (`--max-devices`, `authority limit`).
A link can require posture checks of the devices that join through it (`link create|update
--posture`, see Device posture).
Where a linked network makes your device one of its administrators, administer it from that device
with `sudo ento admin --link acme ...` (its key there, its namespace): open its admin page in a
browser running inside `ento-acme` and approve its code with `sudo ento admin --link acme ui CODE`.

See [docs/linked-networks.md](linked-networks.md).

## Tests

    go test ./...                                        # unit + userspace integration tests
    ENTO_TEST_POSTGRES=postgres://... go test ./internal/store/
    ENTO_DATABASE_URL=postgres://... test/e2e-netns.sh dist/ento-linux-amd64   # root, kernel WireGuard
    ENTO_TEST_POSTGRES=postgres://.../postgres test/e2e-linked.sh dist/ento-linux-amd64
    ENTO_TEST_POSTGRES=postgres://.../postgres test/e2e-networks.sh dist/ento-linux-amd64   # several networks on one device
    ENTO_TEST_POSTGRES=postgres://.../postgres test/e2e-psk.sh dist/ento-linux-amd64        # preshared keys: changes, pairs, a reset, a device without one
    ENTO_TEST_POSTGRES=postgres://.../postgres test/e2e-plain.sh dist/ento-linux-amd64      # a plain WireGuard peer (wg setconf), its rules both ways
    ENTO_TEST_BROWSER=/path/to/chrome-headless-shell go test ./internal/id/ -run TestBrowser  # the sign-in pages in a browser
    ENTO_TEST_BROWSER=/path/to/chrome-headless-shell ENTO_TEST_SHOTS=dir go test ./internal/control/ -run TestUIAtScale  # the admin page at scale

The first two end-to-end tests accept `E2E_BLOCK_DIRECT=1` to force traffic through the relay. The
browser test drives the identity provider's pages (setup, an application's sign-in, the account
page, a device code from a link, a password and an app) in headless Chromium with a virtual passkey
authenticator, over the DevTools protocol. The admin page's test at scale fills a network with 100+
of everything (people, devices, people and device groups, invitations, rules, device checks, routes,
names, links, 300 entries of activity) and opens every page, and a person's, a device's and a
group's panel, at a desktop and a phone width, light and dark, through the admin device's tunnel: a
page must load within 3 seconds and nothing may stick out sideways; it leaves a screenshot of each
(whole, and its first screen) and a report with the load times in `ENTO_TEST_SHOTS`.

## Independence

ento is a standalone product. It must never import or depend on anything outside this
directory; deployments consume it like any other user (built binaries, documented CLI).
