# ento design

ento is a self-hostable mesh VPN built on WireGuard. It follows the architecture of NetBird
(control plane, agents, peer-to-peer data plane, relay fallback) with one fundamental difference:

> **Everything runs through WireGuard.** The only thing a deployment exposes to the internet is a
> WireGuard UDP port. Enrollment, control, signalling and relaying all happen inside the tunnel.

they are met.

It is a product of its own: it must not depend on anything in any platform that deploys it, and anyone must be
able to deploy it on their own infrastructure.

## Goals

- Zero public attack surface besides WireGuard (which does not answer unauthenticated packets).
- Simple self-hosting: one static binary, one UDP port, SQLite for a single node or PostgreSQL for HA.
- High availability: any number of control nodes, agents fail over between them transparently.
- Default deny: a new device reaches nothing until it is approved and a policy allows it.
- Peer-to-peer data plane with relay fallback; control nodes never see plaintext user traffic.

## Non-goals (for now)

- Layer 2 networking (broadcast, multicast). ento is layer 3, like WireGuard itself.
- Platforms other than Linux for the first releases (macOS, Windows, mobile come later).

## Components

A single binary, `ento`:

| Command | Role |
|---|---|
| `ento control` | Control node. Userspace WireGuard (wireguard-go) with an in-process TCP/IP stack (gVisor netstack): needs no root, no TUN device, no kernel module, only its UDP port. The HTTP API listens on the node's overlay address inside that stack, so it is unreachable except through WireGuard. |
| `ento agent` | Runs on every device. Configures a WireGuard interface (kernel WireGuard on Linux), enrolls with a token, keeps the network map up to date and applies it. |
| `ento admin …` | Administration through the control API, as a peer that has the admin flag. |
| admin web interface | Served by `ento control` itself on port 443 of its overlay address for one name (`--admin-ui`): the node reads the server name of each TLS connection, terminates those for the interface and passes all others through to the identity provider. Authorization is the calling device (admin flag), as for the API; changes need the interface's own header, origin and name (cross-site requests from other pages cannot make them), and the plain API refuses browsers. |
| `ento join DOMAIN` | Joins another network besides the first, with its own invitation, on an interface of its own (see "Several networks on one device"). |
| `ento agent link NAME` | Joins a linked network (see "Linked networks") in namespace `ento-NAME`. |
| `ento control token …` | Local bootstrap commands operating directly on the database (first admin token). |

```
                    internet: UDP only
   ┌──────────────┐         ┌───────────────────────────────┐
   │ agent        │◄───────►│ control node 1                │
   │ ento0       │  WG     │  wireguard-go + netstack      │
   │  peer: ctl-1 │         │  API on 100.64.0.1:80 (tunnel)│──┐
   │  peer: ctl-2 │         └───────────────────────────────┘  │   PostgreSQL
   │  peer: B ◄───┼── P2P ──►  agent B                          ├── (or SQLite for a
   └──────────────┘         ┌───────────────────────────────┐  │    single node)
                            │ control node 2 (100.64.0.2)   │──┘
                            └───────────────────────────────┘
```

## Identity and authentication

- A peer is identified by its WireGuard public key.
- The control API identifies callers by **source overlay address**. WireGuard's cryptokey routing
  guarantees that a packet from `100.64.x.y` was sent by the holder of the key that owns that
  address.
- That proves the device, not the program on it: every process, container or app on a device shares
  its address. Calls that act with the device's rights (the admin API, sign-in, credentials for
  linked networks) must also be **signed with the device's key** (package `reqsig`): the key is the
  X25519 agreement between the device's WireGuard key and the control node's (nothing to register),
  through HKDF-SHA256 with both public keys; each request carries HMAC-SHA256 over its method,
  target, time (within 5 minutes), a nonce (accepted once) and the hash of its body. Only the agent,
  root or an administrator reads the key. The network map and credential renewals in a linked network
  (bound to the key by the credential itself) do not need it yet; agents sign them anyway.
- The admin web interface answers in a **session** of the calling device only. The page gets a
  pending session (an `HttpOnly`, `SameSite=Strict` browser-session cookie) showing a short code; the
  session opens when the same device approves that code with a signed call (`ento admin ui CODE`,
  or the app). Nothing secret leaves the page (an earlier design passed a one-time link to the
  browser on a command line, which local programs can read), and a program without the key cannot
  get a page approved. Sessions open administration only (not sign-in or link credentials), last 8
  hours, end after 30 minutes unused or when the device loses its role, are stored by the hash of
  their cookie in the shared database (any control node honours them) and go with the device. A
  program able to read the browser's cookies on the device can use an open session from there.
  With an identity provider, a session also opens when the person signed in on the device in ento
  signs in on the page again (0.49; a fresh sign-in, nonce and `auth_time` checked, 0.50): only for
  a person with a role of their own, and it has what that person has on that device (a role takes
  both layers, 0.54; from 0.50 to 0.53 the person's rights alone), so the provider's open session
  does not count.
- Authorization levels:
  - *enrolling*: a temporary key from an enrollment token; may only call the redeem endpoint;
  - *pending*: enrolled, not approved; receives an empty network map;
  - *approved*: receives the network map allowed by policy;
  - *admin*: may call the admin API.
- Two layers per device (0.27; `store.Peer.Machine`, `store.Peer.Person`): the machine's (approval,
  groups, role from its token or an administrator; columns `approved`, `admin`, `operator`,
  `groups`) and the person's (from their sign-in; `person_*`), with the effective approval and
  groups their union while the person layer is open, and a role only where both have it (0.54:
  admin is the machine's admin and the person's; `Peer.derive`; in SQL `effectiveApproved`). Without
  an identity provider the control node gives the machine's role alone (`Server.withRoles`).
  Sessions and timeouts
  touch only the person layer; suspension clears the machine's approval and closes the person's
  for good. The person layer closes when its person's last traffic (`person_activity_at`, from the
  devices' check-ins: `person_idle` seconds; and their administration, recorded at most once a
  minute) is older than the idle limit (8 hours; for agents that do not report, `last_seen`), on
  logout (`/v1/logout`, conditional on the session the device named), on a new boot ID (check-ins),
  when the identity provider withdraws the person, and after a maximum only if one is set. The
  devices' reports are written without a new map version (nothing in maps depends on them). An
  approved sign-in approval of a desktop service (`--reopen-services`) asked by a bound device of
  its person reopens the layer within 7 days of the last full sign-in (`login_at`), for the boot it
  asked from. With the layer open, the map tells the device what its machine layer alone may open
  per peer (`Peer.Machine`), per network behind a gateway (`RouteMachine`) and through exits
  (`ExitOffer.Machine`); the agent counts the rest (the kernel's nftables chain `person` with
  conntrack, the agent's own WireGuard in its packet path) and everything in linked networks'
  namespaces. The 0.27 schema moved bound devices' rights to the person layer once (column
  `layered`). The sweep runs on every control node.
- Within the session, the identity provider decides (when the control nodes have a token key):
  each sign-in's refresh token is kept encrypted (AES-256-GCM, the device's ID as associated data)
  in the store, and every 2 minutes a control node claims the devices that are due
  (`FOR UPDATE SKIP LOCKED`, so each is checked by one node) and refreshes them. `invalid_grant`
  withdraws the approval; new groups in the ID token apply (ID tokens are verified against the
  provider's published keys, 0.50, and one that fails changes nothing; in any order; an ID token without the
  groups claim, or none at all, leaves them as they are); anything else (unreachable, 5xx, an
  unexpected answer) changes nothing, so an outage of the provider never locks people out. Every
  write is conditional on the token and the sign-in it was decided for (`SSOToken.Previous`,
  `PeerUpdate.IfLoginAt`): a check overtaken by a new sign-in on the device changes nothing. It runs
  while the device is bound, its person layer open or not, and updates only the person layer.
  Refresh tokens are offline ones where the provider offers them, so that a browser sign-out
  elsewhere does not end the VPN. Plain OIDC: no admin API, SCIM or back-channel of the provider is
  needed. Linked-network credentials of checked devices last at most 10 minutes.
- The person's channel (0.35, Windows): signing in is a call signed with the device's key, which
  only the service and administrators can read there, and Windows has no login-screen step that
  reopens the layer. The agent takes `status`, `login` and `logout` on a named pipe open to
  interactive users (`internal/agent/session.go`): it runs the device login with its key and hands
  back only the link and code, so the person gains nothing they could not do with an administrator's
  `ento login`, and the sign-in still needs their own credentials at the provider. Acting is
  limited to a program in the console's session; clients trust only a pipe server in session 0,
  because writing to a pipe also allows opening instances of it, so a user's program could
  otherwise answer in the agent's place with its own link. `ento-tray.exe` uses the channel to
  show the session and sign the person in when it has ended.

## The network's own identity provider

The control nodes can be the network's OpenID Connect provider (`internal/id`, 0.57), so that a
network needs no identity provider of its own beside them. Why it is safe:

- **Only inside the tunnel.** It is served on the control nodes' overlay port 443 under its name,
  to enrolled devices that are not suspended (others' connections end before TLS), like the
  dashboard. Nothing changes for 1.1: from outside, only WireGuard answers.
- **A full sign-in every time.** There is no session at the provider, so no cookie to steal and no
  "remember me": every authorization and every device code takes the person's way in again (a
  passkey with user verification, or a password and then a passkey or an app's code, as their
  groups allow; tokens say which in `amr`). Verification is `github.com/go-webauthn/webauthn` (no cryptography of ours); the
  relying party is the provider's name, the origin `https://<name>` only. A passkey whose counter
  goes back (copied) is refused, as is a disabled person's.
- **One use, short lives, kept by hash.** Authorization requests (10 minutes), passkey ceremonies
  (5), codes (1), device codes (10), setup links (24 hours, replaced by a new one) are each taken
  once from the shared database, whichever control node answers; secrets are stored only as
  SHA-256 hashes with a purpose label.
- **Standard checks.** Confidential clients only, redirect URIs matched exactly (an unknown one is
  shown, never redirected to), PKCE with S256 required, `prompt=none` refused (no session), nonce
  and state passed back, ID tokens ES256 with a key outside the database (as the device sign-in's,
  2.6), `iss` in the authorization response.
- **The pages cannot be driven by other sites.** Their calls take a JSON body (a cross-site form
  cannot send one without a preflight, never answered) and a same-origin `Sec-Fetch-Site`; the
  pages run no inline script, load nothing from elsewhere and cannot be framed (CSP
  `default-src 'none'`, `frame-ancestors 'none'`).
- **Passwords and apps.** Argon2id (64 MiB, 3 passes; at most two at once on a node, so guesses
  cannot exhaust memory), a hash checked even for unknown addresses (answers take as long), one
  answer for a wrong address or password; 10 failures in 15 minutes stop the account's passwords and
  codes, wherever they come from, never its passkeys (so nobody locks a person out of their
  passkey). App secrets are sealed (AES-GCM, a key derived from the signing key, bound to the
  person), so the database alone gives no codes; a code is taken once (its time step is kept).
- **The account page** opens for 15 minutes after a full sign-in, with a `__Host-`, `HttpOnly`,
  `SameSite=Strict` cookie kept by its hash; every change happens within minutes of a sign-in, and
  none may leave the person without a way in their groups allow.
- **A setup link is no way into an account in use.** It is given only for an account that cannot
  sign in yet, and its secret is in the URL's fragment, which browsers never send (no proxy or log
  sees it); the page sends it in its own call and drops it from the address bar. A failed attempt
  does not use it up.
- **A device code from a link is not approved at once** (as since 0.50): anyone
  can send a person a link with their own device's code, so after the passkey the page asks.
- **Leavers.** Disabling or deleting a person ends their refresh and access tokens at the provider;
  the control nodes' next refresh is refused (`invalid_grant`) and their devices are withdrawn.
  Refresh tokens are not rotated: a rotation whose answer is lost would sign the person out, and
  only the control nodes (which keep them encrypted) and the network's own applications hold them.
- **One invitation for the first administrator** (0.57). The words carry the account they invite
  (kept with the provider's records, under the token, then under the device that redeemed them);
  the setup link exists only once that device starts signing in, is returned only to it (signed
  call), lives 30 minutes, and its last step is that device's own sign-in. Whoever holds the words
  could set the account up, as whoever held the words and the link before (both were handed over
  together): for a new network's first administrator there is nothing yet to take, and the real
  administrator sees the words refused and the network is made again. An invited device binds only
  to that account.
- **The control nodes' own client** has a secret derived from the signing key (HMAC-SHA256), so
  there is no secret to keep or hand over, and its calls stay in process.
- **The device's own sign-in** (0.57, constitution 2.5). A device code proves that the person sees
  the device's screen, not that the browser is on the device, which is why it can be phished (a
  link or a code sent to someone else). The provider is served a second time on port 4443 of the
  control nodes' overlay addresses (`/here`), where a sign-in signs in the device the connection
  comes from: the provider makes the built-in client's tokens itself and hands them to the control
  node (`id.Here`), which binds the person exactly as a device code's sign-in would. The tunnel
  says which device the connection comes from, but not that the browser runs on it: a gateway, an
  exit, or any Linux machine with containers forwards others' connections under its own address
  (Docker masquerades). So the device's agent drops everything it forwards to that port (a rule in
  the forward hook, which sees every packet not made on the machine itself) and says so at each
  check-in; the control node takes that as valid for 20 minutes and offers the page only then. An
  agent cannot be made to say it by anything but root on the device, which can sign anyone in with
  the device's key anyway. Any process on the device reaches the page, as any program reaches a
  browser; what the sign-in rests on is the person's own way in, which no process can supply. The
  passkeys stay the provider name's (another port is another origin of the same relying party),
  so nothing is set up twice. Any person may sign in on any device; a device invited for an
  account takes only that one. The dashboard's **Sign in** uses it on such devices and opens its
  session with a ticket bound to the device, used once within two minutes.

## Outside providers

People can sign in at ento id through an outside OpenID Connect provider (`internal/id/upstream.go`,
0.59): Google Workspace, Microsoft Entra ID, Okta. ento id stays the network's identity provider,
and the outside one is only another way of proving who someone is. Why that is safe:

- **People stay the network's.** The provider never creates anyone, and gives no groups or roles:
  those are the network's (the dashboard), so whoever runs the provider's directory cannot make
  themselves an admin of the network by adding a group there. Naming or removing a provider is full
- **An account, not an address.** The first sign-in through a provider finds the person by the
  address its ID token names, and links that account (its `sub`, stable and never reassigned) to
  them; from then on only that account signs them in. Addresses move (a leaver's mailbox given to
  the next person, an address someone may set on their own account at some providers: Microsoft's
  `email` claim is not checked, the "nOAuth" problem), so a second account showing a linked
  person's address is refused, not linked. What is left is the first sign-in: an account that shows
  someone's address before that person ever used the provider could take the link. Against that:
  an issuer that is one organization's (Microsoft's shared `common` endpoint is refused because
  anyone's tenant signs in there; Google's Internal apps sign in only the Workspace's accounts),
  `--domains` (Google's `hd`, which only Workspace sets, is checked against them too), a token that
  says the address is unverified is refused, and an admin who sees a wrong link unlinks it.
- **Checked like every token ento takes.** The code flow with PKCE, a state kept server-side for
  one use, a nonce, and the ID token verified against the provider's published keys with an
  allow-list of algorithms (`internal/oidcrp`, the same code that checks the control nodes'
  provider), its issuer, audience, authorized party and expiry. The token endpoint is reached over
  verified TLS, with the client secret, which is kept sealed with a key derived from the signing key
  (not in the database in the clear, and useless without that key).
- **The provider's own sign-in stands for a passkey here.** That is a choice the network makes, and
  why it is a sign-in policy (`provider`) like the others: a group whose people must use a passkey
  here (admins, say) leaves it out. ento cannot see how the provider signed someone in (Google
  names no method); `max_age=0` asks it for a fresh sign-in, and an `auth_time` older than the
  sign-in is refused where the provider sends one.
- **Nothing kept of the provider's.** No tokens are stored, so the provider is asked again at each
  sign-in, and nothing of it can be stolen from the database. The other side: someone disabled at
  the provider keeps a device session already open until its own limits (idle, absolute) end it;
  disabling them in the network ends it at once.
- **Outbound only.** The control nodes call the provider's discovery, keys and token endpoint;
  nothing of the provider calls in, and the person's browser carries the code back to ento id's
  callback inside the tunnel (1.1, entowire principle 2).

## Copied identities

A device is its WireGuard key, kept in the agent's state; a copy of that state is the device. Step
1 (0.23, decided on 2026-10-04) detects copies. The agent checks in every 5 minutes (`POST
/v1/checkin`, signed) with the token the last check-in issued and a salted fingerprint of the
machine; the control plane keeps per device (`ento_checkins`, changed under the peer row's lock so
control nodes agree) the hash of the token it issued last (`cur`) and of the one it accepted last
(`prev`): `cur` presented is accepted (it becomes `prev`, a new `cur` is issued); `prev` presented
means the answer was lost (a fresh `cur` replaces the unused one, never the same, so two copies
cannot pass one token around); anything else, a missing token after earlier check-ins, or another
fingerprint means a second holder. Devices bound to a person are then suspended (`auto`), others
reported; resuming deletes the record, so the next check-in starts over. One check-in at a time per
agent (a single loop); linked networks' memberships do not check in yet.

Step 2 (0.31, Linux with a TPM 2.0; the user's request of 2026-10-06): a P-256 key the TPM holds
(created under the owner hierarchy's storage root key, fixedTPM and fixedParent, no PCR policy so
firmware updates keep it; package `tpmkey`, go-tpm) is bound to the device on first use
(`ento_hwkeys`: kind, PKIX public key, bound, last signed check-in, first unsigned one since,
rotation wanted, last rotation). It signs every check-in (`hwsig.CheckInMessage`: label, WireGuard
key, token, time) and certifies each new WireGuard key (`hwsig.RotateMessage`), which the device
changes daily: `RotatePeerKey` swaps the key in the device's row under the version lock, so the
address, name and rights stay and maps carry the new key. Rules: an unsigned check-in from a bound
device is refused (no token issued), marks the device to rotate (the map's `rotate_key`, a new
version, and the next signed check-in's answer; the key change clears it in the same transaction),
and after 15 minutes without a signed one suspends it; the control node answers a rotation before
committing it (the commit wakes WireGuard, which drops the old key's session), and the agent keeps
the old key as its fallback until a control node answers the new one; a signed check-in wins over the token chain (rotate, never suspend);
another hardware key for a bound device is refused (`hwkey_conflict`) and rotates the original; a
rotation resets the expected fingerprint (salted with the key). The agent saves the next key
before asking and, while the answer is unknown, tries both keys in turn. Not yet: macOS's Secure
Enclave and Windows' TPM, phones (the Keystore key signs posture reports only), API calls other than
check-ins signed by the hardware key, and memberships in linked networks. (3) attestation (TPM endorsement key
certificate and quotes for Secure Boot) and a posture check `hardware-bound` that customer links can
require. Android key attestation is built for posture (0.30, Device posture): a Keystore key bound
to the WireGuard key signs each report's time, so a copied identity reports without the phone's
attested facts; it does not sign the other calls yet.

## Sign-in approvals

A device may ask that a person approve a sign-in on it (a PAM service) from another of their
devices (0.21). `POST /v1/approvals` names the account (the identity provider's username or e-mail,
kept from sign-ins as `user_login`/`user_name`) and the service; the control node maps it to one
person (the subject of SSO-bound devices), refuses when none of that person's devices may approve
(bound by SSO, approved, not suspended, passing their policies' posture checks, agent 0.21 or
later, not the asking device), and stores a pending approval (`ento_approvals`: random id, the
number to show (10 to 99), two other numbers, at most 2 minutes). The asking device long-polls its
state; approving devices long-poll the approvals waiting for their person (a phone instead learns
their number from its network map, `?approvals=N` making the map's long poll return when it
changes, 0.34, and fetches them then) and answer with the number picked: the right one approves, another or a refusal denies; one answer only. Every call is signed
with the device's key; rate limits per asking device (10 in 10 minutes) and per person (20); state
is shared through the database (another control node may hold either side; waiting calls look
every second), rows are deleted after a day, the audit lines are the record.

## Sign-in by the device

Control nodes can be an OpenID Connect provider for one client (0.32, `internal/control/signin.go`):
the organisation's identity provider brokers to them, and they sign in the person of the device the
browser runs on. They serve it under the admin interface's name and certificate, at `/device`, on
port 443 of their overlay addresses; the TLS connection ends at the control node inside the tunnel,
so the caller's overlay address names the device, as for the admin interface, and nothing else is
asked. Discovery and the JWKS answer anyone in the network; the authorization endpoint answers any
device and decides itself; the token endpoint answers the client (its secret), from wherever its
server reaches the control nodes.

A device vouches only for its person (`user` of an SSO-bound device), while their person layer is
open and approved, the device is not suspended and was not admitted through a link, and the layer
is recent: the later of its opening and the device's last sign-in through the provider
(`ento_signin_use`, per person layer) is within the idle limit (default 6 hours). Otherwise the
browser goes back with `access_denied`, which an identity provider such as Keycloak turns into its
own sign-in form. So it does when the request asks for a fresh sign-in (`prompt=login`, `max_age=0`,
0.34.2): an application confirming a change wants the person's own factors, and a device vouching
is not one. Authorization codes (`ento_signin_codes`, stored by a salted SHA-256 of the code)
last a minute, are deleted when redeemed, and bind the client, the redirect URI (exact match), a
PKCE S256 challenge (required), the nonce and the person layer (its opening time): redeeming one
re-checks that this layer is still open. ID tokens are ES256 with a key every control node shares
(an environment secret, not the database), five minutes, `sub`/`preferred_username` from the
person's last full sign-in at the same identity provider.

The provider never vouches from anything a device says about itself: only the control plane's
record of the person layer, which opens at a full sign-in or an approved desktop login and closes at
logout, a new boot, idleness, or withdrawal by the identity provider. It adds no way to open that
layer. The identity provider must keep ento's own sign-in off this path (a flow without the
session cookie), or a session the device opened could renew the full sign-in that the device's
vouching rests on.

## Enrollment

A token carries everything needed to reach the control plane:

```
ento1:<base64url( version | secret[32] | n × (control public key[32] | endpoint) )>
```

- The token secret derives, with HKDF-SHA256 and versioned labels, a temporary WireGuard private key
  and a preshared key (the temporary tunnel's only; the permanent tunnel's: Preshared keys).
  Control nodes pre-register the derived public key with a temporary overlay
  address that can only reach the redeem endpoint, until the token expires.
- The agent configures the control peers from the token, handshakes with the temporary key, generates
  a fresh random permanent key and redeems it over the tunnel. The control node identifies the token
  by the source address; the secret is never sent. Redemption is atomic; the temporary key is
  removed from every control node.
- Tokens are one-time and short-lived by default. Fleet tokens (a seed deriving a family of keys) are
  a later extension.
- The token is read from a file, stdin or an environment variable, never from command-line arguments.
- **Words instead of a token** (0.20). A domain publishes the network record, a TXT record at
  `_ento.<domain>`: `ento1 net=<range> c=<key>,<endpoint>,<overlay address> ...`, one `c=` per
  control node. A control node draws five words from the EFF large wordlist (64.6 bits) and stretches
  them with Argon2id (256 MiB, 8 passes; salt: SHA-256 of `ento-words-v1`, the range and the sorted
  control node keys) into a token secret; HKDF derives from it the temporary key and preshared key
  as above, and the temporary address (`enrollment-address`: x.y.255.1 to .254, new words while it is
  taken). It stores what a token stores. The device reads the record, asks for the words and builds
  the same token in memory. A forged record leads nowhere without the preshared key; whoever answers
  the first handshake can test guesses offline against the temporary public key, at an Argon2id per
  guess, until the words expire (a day at most). The record changes when a control node's key does.
- **Words as a QR code** (0.30). For a phone in front of the administrator, the words come with a
  join code, `ENTO1:<domain>:<fingerprint>:<words>` in capitals (QR alphanumeric mode), drawn by the
  admin page (`qr_domain`: its own name without `net.`; else the control nodes' `--record-domain`) or
  `ento admin|control token --words --qr` on a terminal. The app reads it with the camera, looks the
  record up as for typed words and refuses one whose fingerprint is not the code's: the fingerprint
  the person would have compared is compared for them. The person still presses Join, naming the
  domain. The code is the words in another form: single use, short-lived, shown, never sent.
- **The record finds control nodes that moved** (0.29). With `--record-domain`, the network map
  names the record's domain and agents keep it. An agent that has had no network map from any
  control node for 5 minutes looks the record up (every 10 minutes while that lasts; on Android
  through the DNS servers of the phone's network) and takes the endpoints it gives for control
  keys it already holds; keys and overlay addresses come only from the map. A forged record can
  only send handshakes to an address where no one holds a control key. Control nodes check at
  start and hourly that the record names them at their endpoint. The home network only: linked
  memberships are renewed through it.

Enrollment only grants a tunnel to the control plane (L1). Network access (L2) requires approval:
explicit, pre-authorised when the token was created, or through single sign-on — the device logs in
with the OAuth 2.0 device authorization grant and inherits approval, admin rights and groups from
the user's groups at the identity provider.

## Device names

A device's name is what other devices and people see: in the network map (and so in the hosts files
of linked namespaces), audit lines, the admin interface. It used to be whatever host name the device
reported, unchecked, which let a device choose a name that looked like another's (a deployment
could be sent to it) and put control characters into logs and terminals.

Names are now unique within a network, at most 32 characters of `a-z`, `0-9` and dashes (package
`names`), and come from one of three places:

- an administrator: with the enrollment token (`Name`, reserved from the token's creation until it
  is used or expires; with `Replace` the new device takes over name and address from the device
  that has the name when it enrolls, in the same transaction), or later with a rename;
- the device: its reported host name, reduced to name characters, after the prefix `z-`, with the
  first free counter (`-1`, `-2`, ...). Administrators' names cannot start with `z-`, so the two
  never meet;
- an authority: a device admitted into a linked network is named `<authority>-<its name at home>`
  (without a `z-`), just as its groups carry the authority's name.

The reported host name is stored beside the name, reduced to printable ASCII, for display. An
administrator can confirm it (the name becomes the reported host name without `z-`) or rename the
device. The control node computes every name itself, whatever an agent sends, and the database
enforces uniqueness. Names contain no dots, so none can stand for a domain in a hosts file; agents
reduce peer names from older control planes the same way.

## Network map

Each agent keeps a long-poll request open to one control node:

```
GET /v1/netmap?since=<version>
```

The response holds the agent's own address, the list of control nodes and the peers it may reach:
public key, overlay address and endpoint candidates (after policies and their posture checks), and
the posture checks the device fails. The version increases on every relevant change,
so agents only receive updates. Control nodes are stateless between requests; any of them can answer.

## Signed rights

A network's co-signers (constitution 8.3 to 8.8; being built, `docs/plan.md`) sign its rights in
the form of package `internal/signed`: each right (a device, a rule, a route, ...) is a leaf with a
random 16-byte salt, the leaves make a Merkle tree (SHA-256, RFC 6962's 0x00 and 0x01 prefixes for
leaves and inner nodes, leaves ordered by hash, an odd node carried up as it is), and a co-signer
signs, with Ed25519 under the label `ento signed rights v1`, the statement of the network's name,
the count of its signed rights (which only goes up) and the tree's root. A device receives only its
own leaves, each with the proof that it belongs to the root: the salts keep the rest of the tree
from saying what it holds. A device takes signed rights only with valid signatures of a majority
of its co-signers (2 of 3: one compromised co-signer forges nothing, one that is down stops
nothing; a key counts once, any other key not at all), and refuses older ones than it has seen and
two different ones with the same count (a fork). A leaf of a kind a device's version does not know
is skipped (0.72): a later version's, holding nothing that version applies.

A person's SSH key signs a change of rights as OpenSSH's `ssh-keygen -Y sign` does
(PROTOCOL.sshsig, SHA-512, the namespace `ento-change`; package `internal/sshsig`), through
ssh-agent, so that a key on a hardware key (`sk-ssh-ed25519`) signs as well as one in a file; a
test checks both ways against `ssh-keygen`.

**In shadow (0.67).** A co-signer is `ento cosign run` (package `internal/cosign`): it makes its
Ed25519 key in its own state directory on first start (`cosign.key`, 0600; it never leaves it),
keeps the last statement it signed (`cosign.json`), and signs one only for its network and only
with a higher count, or the same statement again: never two different rights with one count, nor
older ones, also after a restart. For now it signs what its control nodes propose, unchecked.
Control nodes with `--cosigners` and `--cosigner-keys` make the network's rights into leaves once
for each version of the network, each leaf changed by one authority (0.68): every device with its
key, address, groups, approval and suspension (an administrator's), the person signed in on each
(subject and people groups: a sign-in opens it, its limits end it), the posture checks each passes
(its reports), every rule, every route with its gateway's key, every DNS name and forwarded zone
(0.70: they send devices' traffic somewhere, so they are rights; changing them is full
administration's), and (0.69) every person's SSH keys
(by subject; a device gets none, as only the co-signers check people's signatures); a device's rights are composed of
them as the control nodes derive them (`rights.Compose`: its person's groups count while they are
signed in, none on an isolated device), with salts derived from a key they share (the setting
`rights_salt_key`), so that both make the same tree of the same rights; the store gives the same
root the same count and a new root the next (`RightsCount`). They send every co-signer the
proposal (the statement and every leaf) at once (3 s); a co-signer checks that the leaves make the
root, keeps them (`cosign-leaves.json`), and works out each change since the rights it signed last
with the authority that will have to sign it (a device added: an invitation; a session added or
changed: the person's key or outside provider; a session removed: its limits; a posture: the
device's reports; anything else: an administrator's key), logs them (`co-signer of NET: rights N:
device KEY added (needs ...; not checked yet)`) and answers them with its signature; the control
node logs the first answer's.

**Signed changes (0.69).** A change of rights a person signs (`api.Change`: the network, the
device's key, the person's subject, the changes, the time and a nonce) is prepared by the control
node: a request with `Ento-Change: prepare` is checked as if it were made and answered with the
exact change and the person's SSH keys, and nothing is made. `ento admin` shows it ("signing with
KEY: add rule ..."), signs its JSON with the first key of the ssh-agent that is the person's, and
sends the request again with `Ento-Change-Signature` (base64 of the change and its signature). The
control node makes it only if the signature is by one of the person's keys, for this device, this
network and the changes this request makes, made within 15 minutes; it keeps the signed change
(`ento_signed_changes`, an hour) before making it. A request without either header is made
unsigned, as before. Each proposal carries the signed changes of the last hour; a co-signer takes
one that holds as the rights it signed last have them (the person has that key, is signed in on
that device with admins or operators, on a device in admin or operator; recent; its nonce never
used, `cosign-used.json`) and marks each change of the diff that it makes as signed by that person
on that device; the others it logs as not signed, and signs all the same for now. A change is a
list of ops, each setting a leaf to a body (`set`: added, or changed into it) or removing the leaf a
body is about (`remove`), so that one form signs every kind of right: a rule (adding, removing, its
ports or posture changed: the old form removed, the new one set), a device (its groups, approval,
suspension as `ento admin groups/approve/suspend/role` change them, computed before they are made
by `store.Peer.With`; removed when it is deleted; a person's devices suspended at once are one
change), a route (set with its gateway, removed), a person's keys. The co-signer counts an op only
from someone whose role allows it (constitution 4.1, 4.7): operation (admins or operators on a
device in admin or operator) for rules and devices outside the role groups, full administration
(admins on admin) for the rest, with the network's role groups as the rights it signed last have them (a `roles`
leaf: the device and people groups that make full administration and operation, as the control
nodes name them; changing them is the network owner's, with its offline key).
`ento admin` signs every change of rights it asks for; a control node that has nothing to sign for
a request makes it at once.

**Passkeys sign changes (0.70).** Where the person has no SSH key in ssh-agent, `ento admin` has
their passkey sign the prepared change: it asks the control node for a page (`/v1/admin/change-sign`,
only for a change of this device and the person signed in on it), which ento id serves on the
device's own sign-in (`/here/sign`, which only that device reaches), showing what the change does;
the passkey signs the change's challenge (`api.ChangeChallenge`: its JSON hashed under `ento change
v1`), and only the person the change names can sign it. `ento admin` waits for the signature and
sends the change with it (`SignedChange.Passkey`), which the control node and the co-signers check
against the person's passkeys as they check a sign-in's. A person's first SSH key is signed this
way.

**Invitations (0.69).** Each invitation that can still be used is a leaf (its key, the groups,
approval and admin role it gives, until when), and each device's leaf names the invitation it
joined with (`ento_peers.invitation`). An invitation's key comes from its secret, made only when it
is, so an administrator signs what it gives and for how long (an `InvitationOp`); the co-signer
counts a new invitation that one such op makes (once), and a new device only when an invitation in
the rights it signed last names it, is valid, and gives it what it has, no more (the same groups, no
approval it did not give). An invitation removed (used, expired, deleted) takes nothing away from
anyone and needs no signature; nor does a session ended by its limits, or a posture gone. A
plain WireGuard peer's leaf names its gateway (`via`, 0.70): an administrator adds it directly, and
signs its gateway, groups and, when they give it, its key (a `PlainOp`); the co-signer counts a new
plain peer only when one such op makes it, once. A linked network's devices (an authority's) are
not checked this way yet.

**Sign-ins (0.69).** Each person's passkeys at the control nodes' own identity provider are in
their leaf (credential ID, COSE public key, the provider's name as relying party). A passkey's
sign-in for a device commits to it: on the device's own page the challenge is that of a statement
the control node makes (`api.SessionStatement`: the network, the device's key, a nonce, the time;
`api.SessionChallenge` hashes it under `ento sign-in v1`); for a device code or an app's sign-in,
the control node names the device and a nonce in the request (`ento_device`, `ento_nonce`) and the
provider makes the same statement. The assertion is kept as a proof (`api.SessionProof`, with the
signed changes) before the session opens. A co-signer counts a new or changed session only with a
proof for that device, recent, its nonce never used, by one of that person's passkeys in the
rights it signed last, which it checks as WebAuthn does (a `webauthn.get` of that challenge, from
the provider's origins, the person present and verified, the signature by that COSE key). A session that comes back
for the same person on the same device within 7 days of a sign-in a passkey proved there counts too
(0.70; a sign-in approval reopens it, `store.PersonReopen`): the co-signer keeps when it last saw
each proven (`cosign-proven.json`). Sign-ins
at an outside provider, or with a password and an app's code, prove nothing to it yet.

**People (0.69).** Each person of the control nodes' own provider has a leaf with their e-mail,
groups, whether they are disabled, their SSH keys and their passkeys. Changing their groups or
enabling them again is a signed change of that leaf (full administration). A person added without
keys or passkeys signs nothing and signs in nowhere, and needs no signature; nor do passkeys
removed. Passkeys added need a setup link an administrator signed for that e-mail address (an
`api.SetupOp`, good for the link's day: signed changes are kept 25 hours). A session whose person
stays and whose groups change counts when they are that person's groups in the new rights.

A co-signer that was down while the others signed would check changes against older rights:
each proposal also carries the last rights a majority signed, with their leaves (`Base`), and a
co-signer whose last rights are older takes them as its own once a majority of its peers'
keys (`ento cosign run --peers`) signed them and their leaves make their root.

They keep the rights if a majority signed, and log when that changes (`signed rights: rights N
signed by 2 of 3 co-signers (...)`, `... not signed: ...`). Each map then carries the device's part
(`NetMap.Signed`): the statement with its signatures, the co-signers' keys (as the control nodes
say, until devices take them from their invitation), and the leaves of the device, of the peers in
its map, of the rules that name it and of the routes through it or them, each with its proof.
The agent (`rights.CheckSigned`; itself the device at its map's address, as its key may be
changing) checks the signatures (a majority, never older than the newest it
saw, no fork), the proofs, and that the leaves hold the rights its map was decided from, and says
where they differ as it does for its own decision; it uses nothing of them yet. The device keeps
the co-signers' keys it first saw (`cosigners.json` in its state directory, 0.69; constitution 8.5,
until invitations carry them) and checks every later signed map against those: a map that names
others is said ("the map names other co-signers' keys than this device keeps"). Handing over to
new keys, which a majority of the old ones would sign, is not built yet.

**Enforced (0.71).** A network's signed rights carry its settings (a `network` leaf: `enforce`,
from the control nodes' `--enforce-signed`; changing it is the owner's). A device that sees
`enforce` in signed rights it verified keeps to it (`enforce` in its state directory) until signed
rights say otherwise, and from then on takes its rights from them alone: each map becomes what they
allow (`rights.Enforce`: every peer's rights are its own decision from them, a peer they do not put
in the map is left out, its person's rights only while they have them signed in), and a map without
signed rights, or whose signatures or leaves do not hold, is not applied: the last one stays. The
control nodes can still leave a peer or a right out, which only takes away. A gateway's plain
WireGuard peers and DNS names are still the map's. Control nodes ask the co-signers again every
10 s while a majority has not signed the rights, so a co-signer that was down is caught up without
waiting for the next change.

**Fresh (0.72; constitution 8.6).** The control nodes deliver signed rights, and could keep newer
ones back: a revoked laptop stays in maps that still verify. So every 5 minutes (`cosign.FreshEvery`)
they bring each co-signer the rights a majority signed (`PathFresh`), and a co-signer whose last
signed rights those are signs, with the time, that they are still the newest (`signed.Fresh`,
labelled `ento signed rights fresh v1`); maps carry those signatures (`SignedRights.Fresh`). A
device takes from them until when a majority vouched (`signed.FreshSince`: each key's newest
signature, the majority's oldest). The co-signers are nodes of the network: a `cosigner` leaf each
(`api.CosignerNode`: signing key, WireGuard key, address in the network's first /24 from `.241`,
public endpoint), which a device takes only from signed rights it verified and only for keys it
keeps; it keeps a WireGuard peer for each (direct, never relayed, no keepalive), and its inbound
filter lets in only answers. A co-signer runs WireGuard in its process on its own network stack
(`cosign.Node`), its peers the devices of the newest rights a majority signed (with the agent,
approved, not suspended), and answers only `PathCosignRights` on port 80 of its address: the
device, known by the address its tunnel came from, names the peers of its map and gets its part of
those rights (`rights.Part`: as the control nodes pick it, and of the peers it names only those
the rights still put in its map), with that co-signer's freshness. A device whose majority's
freshness is older than its network's interval (`NetworkLeaf.FreshMinutes`, 30 by default) asks
every co-signer at most every 5 minutes: rights it holds that a majority still vouches for are
fresh again; newer rights that a majority answered with (their leaves taken together, as one
co-signer can leave a leaf out but not put one in) are applied at once where the device enforces,
on the last map's plumbing (`rights.Enforce` leaves out a peer they no longer put in it), and the
control nodes' older maps are then refused as older. Stale rights stay in use, with a warning in the
log and at each check-in (first in `RightsCheck`). A co-signer keeps the rights a majority signed,
with their leaves (`cosign-majority.json`), from freshness rounds and catching up.

## Policies

What the rules decide (who is in whose map, what one may open on the other, what a route lets
through) is package `internal/rights`: pure, devices and rules and posture results in, decisions
out, so that the devices can later decide the same from what the co-signers signed (constitution
8.3, `docs/plan.md`). The control nodes call it for every map.

Since 0.65 each map also says what its peers' rights were decided from (`NetMap.Rights`): the
device's groups (its machine layer's alone too) and whether a person is signed in on it, the same of
each peer in the map, the rules that name the device or its machine layer, and the posture checks
each passes among those the rules name, and (0.66) the routes whose gateway is the device or a peer
in its map, with their gateway's key. The agent decides with `internal/rights` itself
(`rights.Check`): what each peer may open on it; the routes and exits each gateway offers it; as a
gateway, the networks it serves and what each peer may open in them; while its person is signed
in, what its machine layer alone may open and use; and that every peer is in the map for a reason
(a rule, or a route either way; plain WireGuard peers and their gateways are not checked yet, nor
are peers missing from the map). It logs where it differs from the map when that changes
("rights decided here differ from the network map"); each check-in says it (`RightsCheck`), and a
control node logs it when it changes ("rights decided on DEVICE differ from its map"). It changes
nothing a device does: it is the evidence that devices can decide their rights before the
co-signers sign them. A device learns from it the groups of the peers in its map and the rules that
name it, which signed rights will give it anyway. Every map the control package's tests make is
checked this way (`TestMain`), and so are the end-to-end test's.

A policy names a source, a destination group (`*`: every device) and port rules: the
source's devices may open connections to the destination's, which answer them (one way: 0.52,
control node starts, `internal/control/oneway.go`, except one that requires posture checks, kept
both ways until an admin replaces it); port rules are `all`, `tcp`, `udp`, `tcp/N`, `tcp/N-M`, `udp/...` and `icmp` (echo
requests). Two devices are in each other's network map when any policy connects them, in either
direction (one must be able to answer the other). Since 0.19 each peer in a map also carries what
it may open on the receiving device (`accept`: the union of the rules of every policy that lets it,
empty when it may only answer), and the map says the device must enforce that (`filter`).

The receiving device's agent enforces it, never the sender's: a modified agent on the opening side
gains nothing. Answers to the device's own connections and everything from control nodes pass. The
filter is applied before the peers are, and one that cannot be applied leaves the control nodes as
the only peers until it can (0.50; before, it was only logged and every peer reached every port).
Since 0.51 the table is looked for at every application of the map (every few seconds; before,
once a minute, so `nft flush ruleset` left no filter for up to a minute), and a filter that cannot
be applied is said: `ento status` shows a WARNING with the reason, and each check-in carries
it to the control plane, which audits `filter_failed` (failed) while it lasts.
With the Linux kernel's WireGuard the agent keeps an nftables table of its own (`inet
ento-filter`: a prerouting chain after conntrack, for answers, and before the system's DNAT, so it
sees the port the peer connected to; re-created if removed; not at the input hook, where it would
count in the firewall fact); with wireguard-go a wrapper around
the TUN device filters what WireGuard delivers (TCP: stateless, only an opening SYN is judged; UDP:
answers to datagrams the device sent in the last 2 minutes; ICMP: only echo requests are judged).
With `--log-drops` (0.29) refused new connections are logged, at most 20 a minute: by nftables log
rules before the chain's final drop (prefix `ento-filter drop: `), or by the wrapper in the same
fields. Agents older than 0.19 ignore the filter and accept everything from their map's peers (fail open,
as before), so control nodes warn about receiving devices with older agents when a policy gets a
direction or ports.

a people group, everyone signed in (`*signed-in`), nobody signed in (`*nobody`) or anyone (`*`), on a
device group or any device. It is kept in the policy's one source column, `engineers on
device:laptops`, so that no schema changes and a control node older than 0.53 reads it as a group
that no device is in: during a rolling update or after a downgrade such a rule lets less through,
never more. Anyone on a device group is the device group alone, and a people group on any device
the people group alone, exactly as policies were written before, so nothing stored changes meaning.
The matching is that of every policy (`inGroup`): a person's groups count while their layer is open
on the device, so a rule of people follows their sign-in; the machine's own access (what the device
may open without its person, which keeps the person layer open when exceeded) has nobody signed in.
Bypass detection compares who and devices apart, conservatively (a people group and everyone signed
in may share devices; nobody signed in and a people group may not).

A forwarded service (`--forward`) is a destination too, `service:NAME`, without ports (0.53). The
control node judges each connection by the device's address, as before, now against the rules
(`serviceAllowed`: the device approved, not isolated or suspended, in a rule's source, passing its
checks; full administration, a person in admins on a device in admin, without a rule), and checks an
open connection again every 15 seconds. No device's map changes: the control nodes are always in
it. Each service, the first time a node of 0.53 forwards it, gets rules for whom it let through
before (`*`, or `--forward-people`'s role groups), once (a `service_rules:NAME` setting): before the
node accepts its first connection, so nobody is refused in between. Isolated devices, which reached
forwarded services before, no longer do (4.3). The identity provider and the dashboard are not
reached by rules yet.

## Audit

Every change and refusal is a journal line of the control node that made it (`audit:`, one line a
SIEM parses) and, since 0.53, an entry in the network's database (`ento_audit`), so that the record
is the network's, not one node's, and the dashboard can show it. Writing it is synchronous and
bounded (3 seconds): an audit line is never lost because the database is slow, it only is not
stored, and a second journal line says so; the journal stays the record of last resort. The table
only grows: a trigger refuses UPDATE, DELETE and TRUNCATE. That stops the control nodes (and any
code path in them) from rewriting history, not the database's owner, who can drop the trigger;
backups and the SIEM's copy of the journal are what show such a change. The control nodes' command
line writes its entries too, with whoever ran it (the user behind sudo). Reading is `GET
/v1/admin/audit` for admins, operators and viewers, by pages of IDs (newest first), filtered by
action, result, text and time, or as CSV (an export is audited). Not yet: retention, the identity
provider's own changes, and refusals that happen before a device is known (unenrolled addresses,
unsigned calls from strangers) beyond what the journal has.

## Routes

A route (0.24) names IPv4 networks behind a gateway device, by its name. A policy whose destination
is `route:NAME` lets its source devices reach those networks on its ports (posture checks as for any
policy; groups never match a route, so no policy between groups reaches one). The control node gives
such a device the gateway as a peer with `Peer.Routes` (its agent puts the networks in that peer's
allowed IPs and routes them into the interface, leaving out networks that overlap one of its own
interfaces), and gives the gateway `Self.Routes` (what it serves) and, per device, `RouteAccept`
(network and port rules). The gateway's filter then judges every packet by its destination: its own
address by the device rules, a served network by the route rules, anything else dropped; a
postrouting masquerade hides the devices behind the gateway's LAN address and a forward chain lets
the LAN only answer. The relay carries a route's traffic like a policy's (`routeLinked`). Later: two
gateways per route, internal DNS.

An exit (0.25) is a route without networks (`exit`, and `use_by_default`). Its gateway gets
`Self.Exit` and `0.0.0.0/0` in the `RouteAccept` of each device the policies let use it; those
devices get the offer on the gateway's peer (`Peer.Exits`: route, default). The device chooses
(`<state dir>/exit`: off, a route's name, or nothing for the one used by default); in use, the
gateway's peer carries `0.0.0.0/0` and the system routes into the tunnel everything the main table
has no more specific route for: on Linux, WireGuard's packets get firewall mark 30835, rule 31770
looks up the main table with `suppress_prefixlength 0`, rule 31771 sends unmarked packets to table
30835 (IPv4 default into the interface, IPv6 default unreachable), and systemd-resolved gets the
gateway as the interface's DNS server with routing domain `~.` (only from the system's network
namespace); on Android the VPN routes `0.0.0.0/0` with the gateway as DNS server. The gateway's
filter accepts from such a device, after its device and route rules: UDP and TCP 53 to its own
address (a forwarder that passes queries to its resolvers, answering only those devices), then
anything to a public address (private, shared and special ranges and `fib daddr type local` are
dropped first), masqueraded on the way out. A device that is an exit uses none. macOS and Windows:
later.

## Plain WireGuard peers

Constitution 6, since 0.62 (`internal/control/plain.go`, `internal/agent/plain.go`). A plain peer is a
device row like any other (`OS` `wireguard`, approved, its device groups), with a row of its own in
`ento_plain_peers`: its gateway, the preshared key of their tunnel (9.3) and the endpoint its
configuration names. Its gateway is a Linux device with the agent and the kernel's WireGuard (approved,
not suspended, not in a `--no-gateways` group, no plain peer itself).

- **Its peers.** In the map of a device that a rule links with it, its entry has `via` (its
  gateway's key) and no endpoints: the agent adds its address to the gateway's allowed IPs instead of
  making a peer of it, and the gateway's entry is in that map too (with what the gateway may open on
  the device by its own rules, nothing if none). The device's filter judges what the plain peer opens
  on it, by its entry's `accept`, as any peer's.
- **Its gateway.** Its map has the plain peers it carries (`Self.plain`): key, address, preshared key,
  and, by address, what each device (the gateway included) may open on it; those devices are its peers.
  The agent makes them WireGuard peers (no endpoint, no keepalive: they come to it), and its filter
  (filter_linux.go) passes in prerouting what each device may open on them and drops the rest, drops
  what they open on the gateway beyond their rules, passes what they send into the network (judged
  where it arrives), forwards in and out of the tunnel, and judges in an output chain what the
  gateway itself opens on them. Elsewhere (no kernel WireGuard) it carries none and says so.
- **The control nodes.** No tunnel of their own with it: the gateway's peer on each control node has
  the plain peers' addresses among its allowed IPs (`wgPeer.Carried`), so its calls and forwarded
  services come from its own address, judged as any device's. The relay carries what passes between a
  device and the gateway for it (`plainLinked`), as for routes.
- **When it was last seen.** The control nodes have no handshake of their own with it: its gateway
  reports each minute when it last had one with each plain peer it carries (`/v1/plain/seen`,
  signed; 0.62.1), and the control nodes take it as its last seen (only for the gateway's own plain
  peers, never ahead of now). With its keepalive every 25 s it is "online" (a handshake within 3
  minutes) while it is up.
- **The gateway's port.** Its configuration names the gateway's WireGuard port, which other devices
  learn from the control nodes and it cannot: an agent whose kernel interface exists (it outlives
  the agent) keeps that interface's port (`ChooseListenPort`, 0.62.2). Before, a restart found its
  own port taken, moved to the next free one, and moved back at the restart after.
- **Its keys.** Made on the device (the administrator gives the public key) or by the control node,
  which shows the private half once in the configuration and keeps only the public one (6.3). The
  gateway's key is in the configuration, so a gateway that carries plain peers refuses its daily
  change (`/v1/rotate`: 409).

A plain peer is a device without people (6.1, the user, 2026-11-27): no sign-in is ever made on it,
so its rights are its device groups' alone. Not yet: names (its configuration has no DNS server); networks behind other gateways, and plain peers of one gateway reaching another's; new
configurations; the admin page.

## Internal DNS

With a domain (0.26: the setting `dns_domain` administrators set, 0.55, which every control node
takes at each reconcile, else `--dns-domain`), each device's map carries `DNS` (`api.DNSConfig`): the domain,
names relative to it with their addresses, and forwarded zones with their servers. The control node
puts in it the device itself and the devices of its map (by device name, which wins), and the names
administrators added (`dns_records`) and zones they forwarded (`dns_forwards`, servers filtered the
same way) whose address the device reaches: a device of its map, a network one of its peers routes
for it (or it serves), or an address in neither the overlay nor any route. The agent's resolver
(`dns.go`) listens on the device's overlay address, port 53, and answers only the device itself
(and, on an exit, the devices using it, whose queries it passes to the system's resolvers): names
in the domain from the map (A records, TTL 60; other types answered empty; unknown names NXDOMAIN),
forwarded zones (the longest match; a zone inside the domain before the domain) by asking their
servers, other names through the exit's gateway while an exit is in use or the upstream servers a
phone's app gives it, else refused. `DNS.fixed` (0.30.1) names what the control nodes serve on their
overlay addresses, port 443: the identity provider's name when they forward it (`--oidc-connect-to`),
the admin interface's and the services they pass through (`--forward
NAME=HOST:PORT[+...]`, 0.33; reached by rules since 0.53: split by TLS server name like the admin interface, with the identity
provider's rules and one audit line per connection, `forward_connection`), each with every control node's overlay address, in every device's map,
approved or not (then `DNS` has no domain, only these). The resolver answers them first, itself
(several A records; other types empty), and Linux routes them to it like the domain: signing in no
longer depends on the network's DNS passing answers that point at shared addresses (rebinding
protection drops them). `--service-names` (0.30.2) adds the network's other services: each control
node resolves the names with its own DNS (at start, then every 5 minutes; a failed lookup keeps the
last addresses) and adds the IPv4 answers inside the overlay range, never others, after the names it
serves itself. Linux points systemd-resolved at it with routing domains (the
domain, the zones, `~.` with an exit), only from the system's network namespace, told again every 5
minutes and after the interface was repaired. A phone's app cannot listen on port 53: there the
resolver sits in the packet path (`filterTUN`): UDP queries to x.x.0.255 (the end of the control
range, never assigned) are answered by the agent and written back as datagrams from that address;
the VPN names it as its DNS server once the agent can answer every name. Linked networks' namespaces
get the names in their hosts files.

## Device posture

L2 admission can also depend on the state of the device, per policy (NetBird's "posture checks",
done inside the tunnel):

- **Reports.** Agents find out facts about their device (system and version, disk encryption,
  firewall, Secure Boot, screen lock; each may be unknown) with fixed commands and files only, and
  report them as a versioned JSON document (`api.Posture`, `format` 1) in a call signed with the
  device's key (`POST /v1/posture`, package `reqsig`), at start, when they change and every 10
  minutes, to every network the device belongs to. Mobile apps hand the agent what only they can
  read. A control node keeps each device's latest report (cleaned up: values reach audit lines and
  terminals) with the time it received it, never the device's clock. The store refuses a report
  less than 30 seconds after the previous one (so the limit holds across control nodes). Agents
  measure the 10 minutes by the wall clock (the monotonic clock stops while a device sleeps), and
  report at once when their network map says the network holds no recent report.
- **Checks.** Administrators name sets of requirements (`PostureCheck`: disk encryption, firewall,
  Secure Boot, the oldest version per system, the oldest report accepted). A policy may require
  checks of its source devices. For each policy with checks, a source device that fails one of them,
  or whose report is missing or too old, is left out of that policy entirely (also where it is in the
  destination group too); everything else about the network map is unchanged, and policies without
  checks behave as before. Unknown facts fail.
- **Consistency.** Whether a device passes depends on time (reports age), but every control node
  must build the same maps and wake agents only on a change. The checks each device must pass are
  therefore evaluated (on a report, after a policy change, every 10 seconds) and the results stored;
  network maps and the relay follow the stored results (a check that became required a moment ago is
  evaluated on the spot). A result is replaced only if it is still the one the evaluating node read
  (a conditional write), so of several control nodes one records, and audits, each change, and the
  version changes only then. The device learns which checks it fails, and why, in its network map
  (`self.posture_failing`) and in the answer to its report.
- **Damping.** A check a device started failing over its facts stays failed for 2 minutes after
  that result was stored (`results_at`), even if passing facts arrive meanwhile; failures that are
  only about the report's age pass at once. With the 30-second gap between reports, a device that
  flips a fact on every report changes the network maps at most twice per hold-down, not twice a
  minute.
- **Bypass.** Any policy that connects two devices puts them in each other's map, so another
  policy connecting the same groups (either order, or `*`) without the checks makes them moot
  (counted both ways and every port: a connection carries data both ways whichever side opened
  it, and older agents enforce neither).
  Adding or changing a policy reports such pairs as warnings (by group names); operators may not add
  a policy that would bypass a guarded one.
- **Audit.** `posture_failed` (denied) for failing facts, `posture_stale` (ok) for a missing or old
  report, `posture_passed` (ok); one line per change of outcome and check, written by the control
  node whose conditional write stored it.
- **Linked networks.** Checks that policies require do not gate link credentials. A link may require
  checks of its own (`links.posture`): the home control plane evaluates them at every credential
  request (joining and renewal) as for policies (the live evaluation, plus a facts-based failure the
  stored results still hold back for that check), and while the device fails one it issues neither a
  credential nor the linked network's token; the refusal names the failing checks
  (`posture_failing` in the error body), which the agent keeps for `ento status`. Issued
  credentials are not revoked by the home network: they expire (renewal at half their lifetime), but
  the device's agent ends them when a renewal is refused (0.35.1: peers dropped at once, the linked
  network asked to withdraw the approval, `/v1/credential/end`, audited `credential_ended`) and
  renews at once when the person's layer opens or ends, so a sign-out ends linked access within
  seconds; a device whose agent does not cooperate keeps it until the credential expires. Whether a device
  passes each link is recorded per link and device (`link_posture`: the outcome, failed or stale, of
  each check it does not pass), swapped atomically, so that one control node audits each change of a
  check's outcome (`link_posture_failed` denied, `link_posture_stale` ok, `link_posture_passed` ok)
  and renewals of a device whose outcomes stay the same write nothing; changing a link's checks
  forgets these records. Agents wait briefly at start for their first report to be taken before
  asking for a link credential, and report at once and ask again within seconds when refused only
  for want of a recent report. Each linked network also requires its own checks of the devices admitted into it, which
  report there too.
- **Trust.** The facts are the device's own statement, signed with its key: they keep honest devices
  in policy and make drift visible (audit, admin interface), but a device whose root user lies passes.
  Attested facts are the layer above, on the same checks: Android's for now (below); TPM quotes later.
- **Android key attestation** (0.30, `internal/attest`). The app's posture reports carry
  `attestation`: the certificate chain (leaf first) of a P-256 key the Keystore made in the phone's
  secure hardware with the challenge SHA-256(`ento-attest-v1` 0x00 WireGuard public key), and the
  key's ECDSA signature of `ento-attest-signed-v1` 0x00 key time (RFC 3339), made for the report.
  The control node that takes the report verifies it and stores the outcome (`attested`) with the
  facts, never the chain: every certificate signed by the next; the last carries one of Google's
  root keys (the key, not the certificate, is the anchor: phones hold the RSA root in certificates
  of 2016, 2019 and 2022, the oldest expired); every other certificate inside its validity; none on
  Google's revocation list (fetched from the first attestation on, every 6 hours; older than 3 days:
  nothing counts); the attestation extension in the leaf and nowhere else (the attested key is the
  app's to use, and a certificate it signs placed in front of the chain would otherwise attest
  anything); attestation security level TEE or StrongBox; the challenge for the reporting device's
  key; origin generated (an imported key was known outside the hardware); the signature valid and
  its time within 10 minutes; optionally (`--android-apps`) the package and signing certificate of
  the app that asked. On Android, Secure Boot is set from it alone (verified boot state `verified`
  and the bootloader locked; the app's own word is dropped) and the patch level is the oldest of the
  attested system, vendor and boot patch levels; checks evaluate those as usual, and a missing or
  invalid attestation is `verified boot not attested: <why>`. The signature binds the attestation to
  the phone holding the hardware key, so a copy of the state elsewhere has none; the challenge binds
  it to the device's key, so another phone's attestation does not count. Not covered: what runs
  after boot, and phones whose hardware keys leaked before Google revoked them.
- **Who.** Only admins add or delete checks and attach them to policies and links; operators list
  them and cannot change or remove a policy that has checks. A check that a policy or link requires
  cannot be deleted.

## Data plane

- **Direct connectivity.** Control nodes observe each agent's public endpoint from WireGuard itself
  (the same socket the mesh uses) and distribute it in the network map, together with endpoints the
  agent reports (local addresses). Both sides receive each other's endpoints at about the same time
  and start handshaking, which opens most NAT mappings.
- **Keepalives.** Agents and control nodes send WireGuard keepalives every 25 s to keep NAT
  mappings open, except to and from phones (`os` android or ios, `quiet` in the map; 0.34), whose
  radio each packet wakes: a phone's map long poll (every 25 s at most) keeps its way to its control
  node open, and its peers handshake afresh when they have something to send.
- **Relay.** When something was sent to a peer and no handshake followed within 20 seconds (or it
  has no known endpoint; an idle peer without a session is not a failure, 0.34), its traffic flows through a control node. The agent binds a local UDP socket per
  relayed peer and points the kernel WireGuard peer at it; packets are wrapped in a relay frame
  (version, 32-byte peer key, payload) and sent over the agent's own tunnel to UDP port 3479 of its
  control node, which checks that both peers are approved and allowed by policy and forwards the
  frame to the destination's overlay address. The payload is the peer-to-peer WireGuard packet, so
  the control node cannot read it. A relayed peer is tried directly again when its published
  endpoint changes. Every agent but a phone's sends each control node an empty frame (the header
  alone, which control nodes ignore) every 20 s from its relay port (0.59), so that a stateful host
  firewall on the device (ufw drops incoming connections by default) takes relayed frames as
  answers instead of dropping them: 20 s stays below Linux's 30 s for an unanswered UDP flow.

## Preshared keys

Constitution 9, decided on 2026-11-27; built in 0.62 (package `psk`, `internal/control/psk.go`,
`internal/agent/psk.go`), between a device and its control nodes and between two devices.

**Why.** WireGuard mixes a peer's preshared key into every handshake on top of the Curve25519 keys
(Noise IKpsk2). Someone who records traffic now and breaks Curve25519 later reads nothing without the
preshared key, and the key adds nothing to know without the private keys, so classically it costs
nothing. It protects against recording now and decrypting later, not against an attacker who is
active and can break the curve while the key is being agreed.

**A device and its control nodes.** One preshared key per device (per network joined with its own
invitation: 2.8; linked networks' memberships have none yet), the same on all its control nodes,
agreed with ML-KEM-768 (Go's `crypto/mlkem`) inside the tunnel and never sent:

1. The agent makes an ML-KEM decapsulation key and sends the encapsulation key (1184 bytes) in a
   signed call; on joining, in the redeem call itself, so the permanent tunnel has a key from its
   first handshake.
2. The control node encapsulates and answers with the ciphertext (1088 bytes). Both derive the key
   and a confirmation tag with HKDF-SHA256 from the shared secret, a versioned label and the
   device's WireGuard public key. The control node stores the key as the device's next one
   (`ento_psks`), not yet in use; at the redeem call it is current at once.
3. The agent saves it (`next_preshared_key`), sets it in place on its control peers
   (`preshared_key=`, not a peer removed and added again) and confirms it by its tag over the
   running session (`POST /v1/psk/confirm`, audited `psk_changed`). The confirmation makes it
   current and forgets the previous key; the control node that took it sets it at once, the others
   when the key version moves (below). A confirmation repeated after a lost answer is answered alike
   (the tag stays), one for a key that is not the next one is refused (409) and the agent keeps
   its key.

The key version: a change of a current key moves a counter of its own (`ento_key_state`, notified
like the map version), which only the control nodes follow, to set their tunnels. The network map's
version stays: it would wake every device's long poll at once, a full map each, at every device's
daily change (devices fetch their map every 25 s anyway, so a bump adds no maps, but makes them all
come at the same moment).

**Finding the key the control nodes have.** An answer over the tunnel proves nothing about the
key, since a session outlives a change of key by up to three minutes; a handshake after the key in
use was set does. So while a change's outcome is open (the confirmation's answer lost, a crash),
the agent confirms again at each check-in, and settles on the key it uses once a handshake with it
succeeds. When no control node answers for a minute (keys differ, or an ordinary outage), it tries
its other keys and no key, each for 20 seconds, between minutes of the key it believes in; the one
that gets a handshake is the control nodes', and if that is none it agrees on a new one. An outage
costs at most 20 seconds more. A database restored from a backup has keys older than the devices'
(which forget a key once it is replaced): `ento control psk-reset` forgets them all, the control
nodes set none, and every device comes back by trying none.

Recording the exchange gives nothing: the ciphertext opens only with the decapsulation key, which
never leaves the agent's memory. A device that joined before this does the same exchange over its
existing tunnel at its first check-in once both ends support it, so it never joins again. The words' own preshared key
(Enrollment) then protects only the redeem call, whose ML-KEM exchange no longer depends on it.

**Two devices.** For each pair that a rule or a route lets talk (not every pair: those whose maps
name each other), the control nodes make a random 32-byte key (`ento_pair_psks`) and put it in each
device's map (`Peer.psk`), which reaches each over its own tunnel with them, so it is as safe as
that tunnel. A pair's first key is made where a map is built that names a peer without one (one
control node wins; the others read it back), and moves the map version, so that the peer's map
carries it too. Only devices that have a key with their control nodes get pair keys: that says
their agent sets them (0.62 or later, and not a linked network's membership); a pair with one
older device has none. The control nodes already decide who
talks to whom and with which keys, so holding these keys trusts them with nothing new; a stolen
database or backup together with a broken curve would expose the recorded traffic of its keys' days
only, since replaced keys are deleted. Relayed traffic needs nothing of its own: the relay carries
the peers' own WireGuard packets.

**Changing a key without a gap.** WireGuard keeps one preshared key per peer, and both ends must have
the same one at the next handshake. Tried in the lab on 2026-11-27 (two Ubuntu 24.04 machines; kernel
with kernel, kernel with wireguard-go, wireguard-go with wireguard-go, wireguard-go at the version
ento pins):

- setting a key in place keeps the running session, on both implementations; so do adding the first
  key and removing one (an all-zero key);
- a session is rekeyed 120 s after its handshake; if the ends' keys differ then, the rekey fails but
  the old session carries traffic until 180 s after the handshake, then nothing passes; a handshake
  follows within about 2 s once the keys match again (retries every 5 s);
- so an active peer's ends have at least 60 s after the first one changes, and an idle peer (no
  session) none: its first packet's handshake fails until both match.

For a pair, every key comes first as the next one, with the time both switch to it
(`Peer.psk_next`, `Peer.psk_at`), two minutes after it was made: long enough for both maps to
arrive (a long poll answers within seconds once the version moves, a phone's within 25 s). The time
is the control nodes' clock: the map says what theirs is (`NetMap.time`), and each device switches
by it, so a device whose own clock is wrong still switches with its peer; it re-applies its map at
that moment. A device that missed the next key (asleep, offline) has the current one in its next
map, within 25 s of being back: until then its tunnel with that peer has no handshake. No fallback
to the previous key is kept for pairs: the map always says which key is in use.

**When keys change.** A device's key with its control nodes changes daily (agreed at a check-in
once due) and when its WireGuard key changes (daily for devices with a hardware key: Copied
identities). Pair keys change in one batch a day for the whole network, so that the map version
moves once for all of them (`RotatePairKeys`: every control node tries every minute, one batch a
day goes through, under the version lock), and a device's at once when its WireGuard key changes
(its new sessions start then anyway). A device that is removed takes
its keys with it. The cost is small: an exchange is about 2.3 kB and microseconds of computing, and
a pair's key 32 bytes in the database and in two maps; 1,000 devices with 50 peers each are 25,000
pairs, under a megabyte. What limits how often keys change is the chance of a mismatch at each
change, not resources; daily stays until changes have proven reliable.

**Versions.** Control nodes say that they set preshared keys (`ento_control_nodes.psk`, in the
map's control nodes: `Control.psk`), not with a version number; an agent offers an exchange only to
control nodes that do (an older one answers 404) and sets no key on its tunnel with one that does
not, so control nodes can be updated one at a time. A pair will get a key only when both devices
support it; until then it has none, as today.

**Plain WireGuard peers** (Constitution 6, 0.62): their key with their gateway is made with the
configuration, kept for their gateway's map (`ento_plain_peers`), and changes only when the
configuration does: they cannot take a new one by themselves.

**Built:** the control node's WireGuard sync (`userspaceWG.Sync`) changes a peer in place (its
preshared key, an all-zero one removing it, its address and its keepalive) instead of removing it
and adding it again, which dropped the session (`TestPresharedKeyInPlace`); the agent changes keys
in place on both of its backends. The exchange between a device and its control nodes
(`TestPresharedKeyExchange`, `TestPresharedKeySettles`), pair keys (`TestPairKeys`,
`TestPairKeySwitch`), and `test/e2e-psk.sh` (kernel WireGuard: changes of both kinds under a
running ping, a restore with a reset, a device that joined before). Not yet: linked networks'
memberships, and runs on macOS, Windows and Android.

## Control plane high availability

- Any number of control nodes share one database. Each has its own WireGuard key, public endpoint and
  overlay address; all of them are control peers in every agent's configuration.
- Agents talk to one control node at a time and switch on failure. Data-plane traffic between peers
  does not depend on the control plane being up.
- With every control node down, a running agent keeps its last map; one that starts applies the
  map it kept on disk (0.64, constitution 2.7), at most 7 days old, until a control node answers. It
  never sets the map version from it, so the first map a control node sends replaces it whatever
  its version, and takes the control nodes from the state, which is newer where they moved since
  (the network record's lookup writes the state, not the kept map). After the machine restarted (the kept map's boot ID is not the current one), the
  person signed in lost their rights (2.3), which the other devices learn only from their control
  nodes: until then the restarted device drops its person's traffic itself, with the rules it uses to
  count that traffic (the person chain's counted rules drop; the userspace tunnel does not send
  it). A device that never restarted needs nothing new. No key every device accepts: it would not
  survive a restart either, and could not be withdrawn while the control nodes are down.
- Changes are propagated between control nodes through the database (PostgreSQL `LISTEN/NOTIFY`,
  polling as a fallback).

## Several networks on one device

A device may be in several networks as equals (0.51, Linux): the first, whose state is the agent's
state directory, and each network joined with `ento join DOMAIN`, whose state is
`<state dir>/networks/<domain>/` (`internal/agent/networks.go`). One agent runs them all: one
service, and on the phones, which give a device one VPN interface, the only way it can be done
there later. Each joined network is a runner like the first's on an interface of its own (`ento1`,
`ento2`, ...) in the device's own namespace, with its own key, hardware key (its own TPM key blob),
WireGuard port, control nodes, filter table (`ento-filter-<interface>`), posture reports,
check-ins, person and resolver. The running agent acts on the directories (`network.json` and
`enroll.token` written by `join`, `remove` by `leave`) every few seconds, as it does on linked
networks'.

Every program on the device reaches every network, so what keeps them apart is that no network can

1. **Distinct ranges.** `join` refuses a network whose range (from its record, checked again after
   enrolling) overlaps one of the device's networks, linked ones included, or a route one uses.
2. **Claims.** The agent keeps, per interface, what each network holds in the device's namespace:
   its range, the routes it routes, its record domain and the names its resolver answers. A
   network's routes and names that overlap another's claim are left out, whatever their prefix
   length (a narrower route would otherwise win in the routing table, a narrower zone in
   systemd-resolved). Checking and claiming are one step under one lock, so that two networks
   offering the same route never both take it (nor both drop it): the first keeps it. A network's
   own record domain is always its own, so another network cannot take its sign-in names by
   claiming them first. The joined networks' ranges and domains are claimed before any network of
   a starting agent applies its map.
3. **No forwarding.** Each network's filter table drops, in its forward chain and before anything
   else, what would pass from its interface to another network's or back (counted). A packet from a
   network's peer reaches the device only for the device itself or a network it serves there (the
   prerouting filter); a network it serves that another network routes is dropped there.
4. **What only one network decides.** Exits (the system's default route and `~.` DNS) and releases
   come from the first network alone; a joined network's exits are not used. Its WireGuard packets
   carry the exit's mark, as the first network's do, so they never go through the exit. On a phone
   (0.61, one VPN interface for every network) releases are the app's, and any network's exit may
   be used, one at a time: the network holding it (`appExit`) takes on the interface what no other
   claims (`0.0.0.0/0` among its port's claims), and its resolver becomes the VPN's DNS server.
5. **Saying which network asks.** Sign-ins, sign-in approvals and `ento agent approvals` name the
   network on a device in several.

Leaving deletes the network's interface, filter table and state on the device; the device stays in
that network's list until an administrator there deletes it (a device leaving by itself is a
linked membership's right only, `POST /v1/leave`). Each network still learns what the device
reports to it (host name, posture facts), which may let two networks that compare notes tell it is
one device.

## Linked networks (access across independent deployments)

An organisation that operates many ento deployments it does not own (a managed service provider
and its customers) needs its people to reach into each of them, while the deployments stay unable to
reach each other or the organisation. ento does this without joining or routing between
networks: a device of the **home network** gets a separate, independent membership in each
**linked network**, and the linked network decides what that membership may reach.

### Isolation guarantees

1. **No shared components.** Every deployment has its own control nodes, database, keys, relays and
   overlay range. Nothing is shared between two linked networks, or between a linked network and the
   home network, except the software.
2. **No transit.** Networks are never peered or routed into each other. No peer, gateway or control
   node forwards packets from one network into another. A compromised peer of one linked network
   gains nothing in another one.
3. **One namespace per linked network on the home device.** The agent creates the WireGuard
   interface of each linked network in the root namespace (so its UDP socket uses the device's normal
   connectivity) and moves it into a network namespace of its own (`ento-<network>`), with its own
   routes and resolver configuration. ento only places the interface; what runs inside the
   namespace is up to the user, with standard tools (`ip netns exec ento-<network> …`). A process
   working on one network cannot reach another, and overlapping overlay ranges are not a problem. The namespace has
   no forwarding and accepts only return traffic: members of a linked network cannot open connections
   to the home device.
4. **Separate keys.** The device uses a different WireGuard key in every linked network; linked
   networks cannot correlate the organisation's devices across each other.

### Trust: the linked network stays in charge

- **Link (home network).** An administrator of the home network creates a link: the control plane
  generates an Ed25519 **authority key** for that linked network only, and records which home groups
  may join it (for example `operators`), which groups they request there, and how long each
  credential lasts, and optionally the posture checks a device must pass to get one (see Device
  posture). The public half (`entoa1:...`) goes to the linked network's administrator.
- **Authority (linked network).** The linked network's administrator registers that key as an
  authority: a name (for example `msp`), the groups the authority may assign and the longest
  approval a single credential may give. The linked network answers with the authority's
  **enrollment token**, which the home network imports into its link. The token's key is reusable
  but grants nothing by itself: every redemption must carry a valid credential.
- **Joining.** When a device joins, its agent generates a new WireGuard key for the linked network
  and asks its home control plane for an **access credential**: a statement signed with the authority
  key naming the device's key, the user, the device, the requested groups and an expiry. The home
  control plane only issues it to approved devices in the link's groups that pass the link's posture
  checks, signed calls only. The agent then enrolls in the linked network with the token and the
  credential.
- **One membership per device.** The home control plane records the one key each device holds in
  each linked network: renewals are for that key only, and only joining again (a fresh membership,
  `join`) replaces it, audited as `link_key_replaced`. The linked network's enrollment token goes to
  a device only when it joins, never with renewals. Each credential carries an identifier (`jti`) and
  the device's identity at home (`did`), recorded by both networks; the linked network keeps one
  membership per home device and authority, so a new key replaces the previous membership (same
  name and address), and it can cap the authority's devices (`max_devices`).
- **Admission.** The linked network's control plane verifies the signature with the registered key,
  checks that the credential names the key being enrolled, and approves the device until the
  credential expires (never beyond the authority's maximum), with the requested groups the authority
  may assign, prefixed with its name (`msp:operators`). Group prefixes keep the authority's devices
  apart from the linked network's own groups.
- **Renewal and expiry.** The agent renews the credential through the home network when half of its
  lifetime has passed and presents it to the linked network over the tunnel. An approval that is not
  renewed lapses: the device falls back to *pending* and sees only the control plane. Revoking a user
  or a device in the home network therefore ends its access everywhere within one credential
  lifetime.
- **Policy.** What admitted devices may reach is the linked network's own policy (for example
  `msp:operators → servers`). The namespace firewall makes it one-way in practice. A later step
  makes access conditional on an approval by the linked network's administrators (time-bound access
  grants), which is where dual control plugs in.
- **Leaving.** The linked network ends the relationship at any time by deleting the authority: the
  enrollment key and every device it admitted are removed at once, and nothing in the linked network
  depends on the home network. It can also replace the authority's enrollment token
  (`ento admin authority token`): the old one stops working, admitted devices stay, and the home
  network imports the new one into its link.

What each side holds: the home network's database holds the authority private keys and the linked
networks' enrollment tokens (neither gives access without the other); the linked network holds only
the authority public key.

### On the device

- Each linked network has a directory under the agent's state (`links/<name>/`); `ento agent link`
  and `ento agent unlink` leave a request there and the running agent acts on it, so joining and
  leaving need no restart.
- The namespace is created by a small systemd template unit (`ento-netns@<name>`), outside the
  agent's sandbox: namespaces created inside the sandbox's private mount namespace would not be
  visible to the rest of the system. The agent needs `CAP_SYS_ADMIN` to enter them.
- The agent writes the linked network's peers, the service names the network publishes in its
  network map (`hosts`, from the control nodes' `--hosts`) and the device's own hostname into
  `/etc/netns/ento-<name>/hosts`, which `ip netns exec` presents as `/etc/hosts`, so peers and
  services can be reached by name without DNS.
- Services of the home network named by its control nodes (`--link-forwards`, `link_forwards` in
  the network map) are carried into every linked namespace by the agent: a listener on a loopback
  address of the namespace (`127.2.X.Y`, derived from the name so it stays put when forwards change, in the hosts file under the service's name) and a TCP
  connection per client from the home side to the service. A forward, not a route: only local
  processes in the namespace can use it, only towards the named services, and forwarded names take
  precedence over names published by the linked network.
- On request (`ento agent link --proxy ADDR NAME`, kept in `links/<name>/proxy`) the agent serves
  an HTTP proxy (CONNECT and plain HTTP) on a loopback address of its own namespace that opens
  connections only to the linked network's addresses, from inside its namespace, resolving names
  only through the namespace's hosts file.
- The namespace firewall (nftables table `inet ento`) accepts loopback, return traffic and relayed
  WireGuard frames from the linked network's control nodes; everything else inbound and all
  forwarding is dropped.

## Addressing

- One overlay range per deployment (default `100.64.0.0/16`, configurable).
- `x.x.0.0/24` is reserved for control nodes, `x.x.255.0/24` for enrollment addresses; peers are
  allocated from the rest.

## Storage

| Table | Contents |
|---|---|
| `control_nodes` | name, public key, public endpoint, overlay address, last seen, whether it sets preshared keys (0.62) |
| `peers` | public key, overlay address, hostname, OS, approved, admin, groups, observed endpoint, last seen |
| `enrollment_tokens` | temporary public key and preshared key, temporary address, expiry, redemption, pre-authorised groups/approval/admin |
| `psks` | per device: the preshared key with the control nodes, the next one agreed and its tag, when the current one was set (0.62); `key_state`: the key version and the last batch of pair keys |
| `plain_peers` | per plain WireGuard peer: its gateway, the preshared key of their tunnel, the endpoint its configuration names (0.62) |
| `pair_psks` | per pair of devices (lower ID, higher ID): the key in use, the next one and when both switch to it, when it last changed (0.62) |
| `policies` | allow rules between groups, one way (`one_way` false: an old rule both ways with posture checks), port rules, and the posture checks their source devices must pass |
| `posture_checks` | named posture requirements: disk encryption, firewall, Secure Boot, oldest system versions, oldest security patch per system (days), oldest report |
| `posture` | each device's latest report (facts, received at) and the stored results of the checks it must pass (and when they last changed) |
| `authorities` | other networks whose credentials admit their devices: name, public key, groups, maximum lifetime, enrollment token |
| `links` | linked networks this network's devices join: authority private key, imported token, groups, grant, credential lifetime, posture checks; statements change only their own columns, so an older control node keeps the checks it does not know |
| `routes` | networks behind gateway devices: name, networks, the gateway's name, whether it is an exit (no networks) and used by default, who added it and when |
| `dns_records` | internal DNS: names relative to the domain, their IPv4 address, who added them and when |
| `dns_forwards` | internal DNS: zones forwarded to name servers (IPv4), who added them and when |
| `checkins` | per device: the hashes of the check-in token issued last and accepted last, the machine's fingerprint, the endpoint and time of the last accepted check-in, the last suspicion of a copy and when |
| `approvals` | sign-in approvals: asking device, person (subject) and account name, service, the number and the three offered, expiry, state (pending, approved, denied, expired), who answered and when |
| `audit` | the network's audit (0.53): when, control node, action, device, person, overlay address, target, result; only ever added (a trigger refuses changes) |
| `link_posture` | per link and device that failed its checks: each failing check's outcome (failed, stale), and since when (deleted when it passes, when the link's checks change, with the link or the device) |
| `state` | network map version |

## Milestones

1. Control node (userspace WireGuard, API in the tunnel, PostgreSQL), agent for Linux (kernel
   WireGuard), enrollment, approval, network map with direct peer-to-peer connectivity. (done)
2. Policies (groups and rules), admin CLI, multiple control nodes with agent failover. (done;
   directions and ports enforced by the receiving device since 0.19; routes to networks behind a
   gateway since 0.24, exits since 0.25, internal DNS since 0.26)
3. Relay through control nodes (done), NAT traversal improvements (periodic direct probing).
4. Linked networks: multiple networks per agent in separate namespaces, authorities, access
   credentials. (done) Several networks on one device as equals, each joined with its own
   invitation (done on Linux, 0.51; macOS, Windows and the apps to come).
5. SQLite backend, packaging (container image, systemd unit), documentation for self-hosting.
6. More platforms: macOS and Windows (done), Android (done), iOS.
7. Device posture checks on policies and links (done); attested facts: Android (done, 0.30), TPM later.
8. Automatic updates (decided by the user on 2026-10-13: keep every deployment on the latest release,
   with the customer's approval where they want it, without people otherwise). Step 1 in 0.36: a
   signed manifest per release checked with the binary's own keys, never an older version
   (`internal/update`). Step 2 (deployments, not in ento): members through their
   environment's executor (`ento-update`). Step 3 in 0.37: control nodes keep and offer the release
   they run (`--updates-dir`, `--updates-except`), each device's map names it under the network's
   policy (`ento admin updates auto|approve X.Y.Z|off [--first GROUP --after HOURS]`), and Linux and
   macOS agents install it themselves, checked with their own keys, with a rollback after three
   failed starts (`internal/agent/selfupdate.go`). Next: Windows (through the service manager),
   phones by a prompt. The earlier idea, not taken as such (the user, 2026-10-05): self-updates spreading through
   the network. A release installed on one device starts a wave: a peer that sees a newer version
   on any other peer fetches it from that peer and takes it as its own update, if it is signed with
   the pinned release keys. Notes so far: on Linux with kernel WireGuard the tunnel, peers and filter
   live in the kernel, so replacing the binary (written beside, verified, renamed) and restarting the
   agent interrupts no traffic, only the agent's own DNS answers, relayed peers and map updates for
   about a second (none with the sockets handed to the new process, as nginx and HAProxy upgrade);
   in userspace WireGuard a restart costs one handshake. Open: who allows a version to spread
   (the trust model promises customer-approved updates: an admin's switch per network, a group first),
   never to an older version, the previous binary kept with a rollback when the new agent does not
   check in, members left to deployments, phones (an APK is replaced only with the person's consent
   unless the phone is managed), and that a signed-update channel is code reaching every device.
9. Preshared keys on every tunnel (Constitution 9, decided 2026-11-27; see Preshared keys): in-place
   changes on control nodes (done), ML-KEM between a device and its control nodes with daily
   changes, also for devices that joined before, and keys per pair in the map (done, 0.62); then
   lab runs on every platform, with mixed versions.

## Platforms

The agent's WireGuard interface is one of two backends behind the same interface (`tunnel`): the
Linux kernel's (netlink, wgctrl), or wireguard-go inside the agent on the system's TUN driver (utun
on macOS, Wintun on Windows, `/dev/net/tun` on Linux). Addresses and routes are set with the
platform's own tools (netlink, `ifconfig`/`route`, the IP Helper API). The in-process device answers
on the standard WireGuard control socket, so status tools work unchanged. Everything above the
interface (enrollment, network map, relay, SSO) is the same code on every platform; linked networks
need network namespaces and are Linux-only.

A kernel interface outlives the agent: stopping or restarting it leaves the interface working with
its last configuration, so restarts and upgrades interrupt nothing, not even connections bound to
the interface (a new interface would break those). While no agent runs, nothing updates it either:
a peer removed in the meantime is dropped by the control nodes and the other agents, not by this
device. `ento down` closes it for good: the service is stopped and disabled, and the
device's interfaces (its own and those of linked networks) are deleted, until `ento up`. An
in-process interface goes away with the agent.

Mobile systems own the interface: an app asks the system for a VPN (Android's `VpnService`), which
creates the TUN interface with the addresses and routes the app requests and hands over its file
descriptor. The agent then runs in the app's process (`agent.RunOnTUN`, bound with gomobile in
`mobile/`), with wireguard-go on that descriptor; it sets no addresses or routes itself. Two
details matter there:

- WireGuard's UDP sockets are handed to the system to be exempted from the VPN (`protect`), else a
  peer endpoint inside the network's range would be routed into the tunnel it carries;
- the agent's own HTTP connections to the control nodes must go through the tunnel, so the app
  starts the agent only once the system reports the VPN network (earlier sockets escape it).

Enrollment happens before there is an interface: the agent runs WireGuard on an in-process network
stack (as the control nodes do) just for the redeem call (`agent.EnrollInProcess`). SSO sign-in is
split into a start (link and code for the app to open) and a wait (`agent.StartLogin`).
