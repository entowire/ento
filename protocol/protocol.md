# ento protocol, draft

Working draft. Admins sign, nodes order, devices verify. Peers' endpoints and sessions never enter the ledger.

## 1. Primitives

- Signature: ML-DSA-65 and Ed25519, both required. Hash: SHA-384. KEM: ML-KEM-768.
- Every implementation must accept exactly the same signatures, or devices split. Ed25519: refuse `S` not below the group order, and a public key that is not canonical or has small order; then recompute `R` without the cofactor, with the hash reduced modulo the group order, and compare its bytes.
- X25519 public keys of small order are refused, and so is one whose little-endian value is not below 2^255 - 19: a second spelling of a key would pass for a different key.

### 1.1 Encoding

Every value has one encoding. A decoder refuses anything unknown, over a limit, out of order or left over.

| type | encoding |
|---|---|
| `u8` `u16` `u32` `u64`, `i64` | big-endian; `i64` is two's complement, times are Unix seconds |
| `bool`, `option<T>` | one byte 0 or 1; an option's 1 is followed by the value |
| `fixed[N]`, `hash` | the bytes; a hash is `fixed[48]` |
| `bytes`, `string` | `u32` length, then the bytes; strings are UTF-8 |
| `list<T>` | `u32` count, at most 65536, then the items |
| `set<T>` | a list in strictly ascending order of its items' encodings |
| variant | `u8` tag, then the fields |
| struct | its fields in the order written |

```
PublicKey = { mldsa: fixed[1952], ed25519: fixed[32] }
Signature = { mldsa: fixed[3309], ed25519: fixed[64] }
label     = string, 1 to 63 of a-z 0-9 -, not starting or ending with -
host:port = 1 IPv4{fixed[4], port: u16} | 2 IPv6{fixed[16], port: u16} | 3 Name{string, port: u16}
IpPort    = 1 IPv4 | 2 IPv6, as in host:port
prefix    = 4 {fixed[4], length: u8} | 6 {fixed[16], length: u8}      ; host bits are zero, length <= 32 or 128
prefix4   = a prefix with tag 4
Ports     = 1 All | 2 Tcp{low: u16, high: u16} | 3 Udp{low: u16, high: u16} | 4 Icmp
Selector  = 1 Any | 2 Device | 3 Tag | 4 Prefix | 5 Internet
RecordId  = 1 Root | 2 Policy | 3 Grant | 4 Device
Change    = 1 Put | 2 Delete | 3 Recover
```

A Name is labels joined by `.`, at most 253 bytes, and its last label is not all digits. Ports are not 0, and `low <= high`. The record in a `Put` has the type its `id` names, with no tag of its own. An entry is at most 1 MiB, with 1 to 64 changes.

### 1.2 Hashes, signatures and keys

`H(label, x) = SHA-384("ento " || label || 0x00 || encode(x))`

| label | of |
|---|---|
| `key` | a PublicKey: the "key hash" |
| `record` | a RecordId followed by its record: what `was` holds |
| `body` | an EntryBody: the entry's id. Genesis's is `network` |
| `entry` | a whole Entry: what a header holds |
| `block` | a Header: the block's id |

A signature with purpose `P` over a value `x` signs, with both algorithms, the message `"ento sign " || P || 0x00 || H(P, x)`. ML-DSA-65 is the pure form, with context `ento`.

| purpose | value |
|---|---|
| `body` | the EntryBody |
| `vote` | `{ network, height: u64, ballot, block: hash, node: u32 }` |
| `auth` | the AuthBody |
| `offer`, `reply`, `punch` | the message's fields before `sig`, without its tag |

`KeyReply.offer` is `H("offer", ...)` of the offer it answers. From the ML-KEM secret `ss`:

```
psk = HKDF-SHA-384(salt = network, ikm = ss,
                   info = "ento psk" || 0x00 || H("offer", ...) || H("reply", ...), 32 bytes)
```

A hybrid signing key derived from a seed `z` (for invites or test vectors) uses `HKDF-SHA-384(salt = empty, ikm = z, info = "ento mldsa", 32 bytes)` for ML-DSA-65 (the seed of FIPS 204 key generation) and `info = "ento ed25519"` (32 bytes) for Ed25519.

## 2. Ledger

```
Root   { protocol: u16, admins: set<PublicKey>, threshold: u8,
         nodes: set<{device: u32, address: host:port}>,   ; 1 to 7
         recovery: PublicKey, ipv4: prefix4, max_stale: u32,
         relays: set<host:port> }                   ; 0 to 8 blind relays, TCP (4.1)
Grant  { key: PublicKey, wireguard: fixed[32], pin: fixed[32],              ; 3
         tags: set<label>, expires: i64 }
Device { key: PublicKey, wireguard: fixed[32], name: label, tags: set<label>,
         routes: set<prefix> }
Policy { rules: set<{from: set<Selector>, to: set<Selector>, ports: set<Ports>}> }
Selector = Any | Device{u32} | Tag{label} | Prefix{prefix} | Internet

RecordId = Root | Policy | Grant{key hash} | Device{u32}
Change   = Put{id: RecordId, was: option<hash>, record}
         | Delete{id: RecordId, was: hash}
         | Recover{after: hash, root: Root}
EntryBody { network, time: i64, expires: i64, changes: list<Change> }
Entry  { body: EntryBody, signatures: list<{key hash, Signature}> }
Header { height: u64, prev: hash, time: i64, entry: hash }     ; hash of the whole Entry
Block  { header: Header, entry: Entry }
Certificate { ballot, votes: list<{node, Signature}> }         ; majority of Root.nodes, ascending
State  { network, root, root_block: hash, grants: map<hash, Grant>, devices: map<u32, Device>,
         policy, next_device: u32, recent: map<hash, i64>, height: u64, head: hash, time: i64 }    ; kept by each device, never sent.
         ; root_block is the id of the last block that set Root
```

- **No lost edits.** `was` is the hash of the record the signer saw. If it differs, the entry is refused.
- **No replays.** `recent` holds the id (hash of the body) of each entry until it expires.
- **Authority.** At least the admin threshold of the current Root signs every entry, and so does every key it introduces. Nobody else may sign. The exceptions:
  - joining: one entry with `Put(Device)` and then `Delete(Grant)`, signed by the Grant key and the new device key and no other. The Put has no `was`, the Delete names that same Grant, and the entry holds nothing else. Tags equal the Grant's; no routes;
  - `Recover`, signed by the recovery key and every key the entry introduces, and no other. Besides genesis, the recovery key can sign nothing else. Only a `Recover` can change `Root.recovery`, so stolen admin keys cannot lock the owner out.
- **Keys never change.** A `Put` on a device keeps its `key` and `wireguard`. For new keys, join again and delete the old device; for a node, list both until the devices have caught up.
- **Removing an admin**, by `Put(Root)` or `Recover`, drops every Grant open at that change, so none is left behind as a way back in. The tool should also list the devices enrolled lately.
- **Addresses.** Device numbers are never reused. IPv4 is the prefix plus the number; IPv6 is `fd`, the first 5 bytes of SHA-384("ento ula" || network), 16 zero bits, then the number as 64 bits.
- **Order.** Single-decree Paxos per height (2.2).
- **Recover.** Last in its entry, no votes. Only `Put(Device{0})` for nodes its Root lists may come before it, without tags or routes. Its block follows `after`; its time is the later of now and one second past that block. It undoes whatever the old branch did after `after`, removals too, so start from the newest copy.
- **Two branches.** If only one has a `Recover` after their last common block, it wins. Otherwise it is a fork, and devices stop and say so.
- **Nothing is dropped.** Every device keeps the whole ledger. A change takes about 20 KB with 3 nodes.

### 2.1 Applying a block

Every device checks a block against the state before it, in this order. The first failure refuses the block and leaves the state as it was. These steps never read the local clock: only voting (2.2) and freshness (2.3) do.

1. **Frame.** The height is one more and `prev` is the head. `entry` is the hash of the whole entry. The header's time is later than the last block's, and lies within the entry's `time` and `expires`, both included, which are at most 24 h apart (computed without overflow). For genesis and `Recover` it equals the entry's `time`. `network` matches. The entry id is not in `recent`.
2. **Expiry.** Drop the Grants and `recent` ids whose `expires` is below the header's time.
3. **Signatures.** All verify, in strictly ascending order of key hash, so no key signs twice. A signer whose key is neither held nor introduced refuses the entry. Who holds a key is read from the state before the entry. A key the entry introduces proves possession only, and gives no authority. Introduced keys are a Device's or Grant's `key` and a Root's `admins` and `recovery` that nobody held.
4. **Authority**, as above.
5. **Changes**, in order. Each `was` must match, and `Put` without `was` needs a free id. A new device is put as `Device{0}` and gets the number `next_device`, which starts at 1 and then rises by one, so two joiners never collide. Its record is hashed under that number from then on. Only Grants and Devices can be deleted. A Grant's id is its key's hash. An entry changes each record at most once, one it just created included. The entry's id then joins `recent`.
6. **Integrity** of the result:
   - `threshold` is from 1 to the number of admins, there are 1 to 7 nodes and at most 8 relays, and `max_stale` is from 600 to 2592000 s;
   - `protocol` is 1 (as is `AuthBody.version`), and `ipv4` is /8 to /30 and in no range a route may not be in;
   - a new Root's `ipv4` is unchanged, its `protocol` is not lower, and only a `Recover` changes its `recovery`;
   - each node is a device, and none is listed twice;
   - no signing key has two holders, and no two devices share a name. Devices and Grants all have different WireGuard keys;
   - a route that is not a default route overlaps no such route of another device, and none of the network's own addresses. Any number of devices may have the default routes;
   - a route is a default route, or at least /8 (IPv4) or /16 (IPv6) and outside 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3, ::/80, fe80::/10 and ff00::/8. Private ranges are allowed: they are what routes are for;
   - no rule has an empty set, or `Internet` in `from`. Tags and prefixes in rules may match nothing;
   - every device a rule names exists, and every number is at most 2^(32 - length) - 2 for the length of `ipv4`.

Genesis is block 0: one entry holding one Root, one Policy and the first devices (each `Device{0}`) and nothing else, signed by every key in it. Its `expires` may be later than its time. Its `network` and `prev` are zeros. It needs no certificate.

### 2.2 Choosing a block

The nodes in the Root of the state at `h - 1` decide height `h`. A majority is more than half of them. A `Recover` block is not voted on.

A certificate is good when its votes are in strictly ascending order of node, every voter is one of those nodes, they are a majority, and every vote verifies for this block with its device's key. The ballot's round is at least 1 and its node is one of those nodes. One bad vote refuses the whole certificate, even beside a good majority. Nodes that a block adds cannot vote for it; nodes it removes can. A certificate on genesis or `Recover` is refused.

```
Ballot   { round: u32, node: u32 }                 ; ordered by round, then node
Prepare  { height, prev: hash, ballot }            ; prev is the sender's head
Promise  { height, ballot, accepted: option<{ballot, block}> }
Accept   { ballot, block, fresh: bool }
Vote     { ballot, signature }                     ; over network, height, ballot, block id, node
Nack     { height, promised: ballot }
Commit   { block, cert: option<Certificate> }     ; none for Recover
```

- **Acceptor.** Keeps the highest ballot promised and the last block accepted for the height above its head, together with that head's id, on disk before it replies. A record made under another head counts as empty, so nothing is carried over from an old branch, not even after a crash. It answers only a sender whose own number is the ballot's `node`, with a round of at least 1. It promises only higher ballots, and votes only at or above its promise, for a block that applies. It answers `Behind` or `Committed` for other heights. If `prev` is not its head at the right height, the two are on different branches: it does not promise, and both compare branches (2.3).
- **Proposer.** Writes a new round to disk, sends `Prepare`, and waits for a majority. If any promise holds a block that follows its head, it proposes the one with the highest ballot, unchanged. Otherwise it builds one from a submitted entry and sets `fresh`; its time is the latest of the node's clock, the entry's `time` and one second past the last block. It sends one `Accept` per ballot, even across restarts. On `Nack` it backs off for a random, growing time.
- **Clock.** A block may be at most 300 s ahead of the acceptor's clock. A `fresh` one may also be at most 300 s behind. An older block can always be finished.
- **Recover.** It never comes by `Submit`. The operator gives it to one node of the new Root, on that machine, with a ledger copy that reaches `after`. That node refuses a time more than 300 s ahead of its clock, builds the one possible block, applies it, and sends it with `Commit` to the nodes it can reach. The others get it by `Sync`.
- **Unfinished heights.** A node that has held an accepted block for 10 s proposes it.
- **A wiped node** never returns under its old number.

### 2.3 Freshness

A device is current as of the moment it asked, once a majority of nodes has replied with a height no greater than its own, and a `head` that is its own block at that height. A node with nothing newer to send but an accepted, uncommitted block replies `Busy`, which does not count. A node counts itself by the same rules. A device normally talks to one node, so it asks the others too, at least every third of `max_stale`.

When `max_stale` has passed since it was last current, the device drops application traffic. The time is on disk. A clock that reads earlier than it also means stale. Once a majority answers again, the new time replaces the old one, even if it is earlier. The fabric keeps working, so the device can catch up.

So once a block is chosen, every device either applies it within `max_stale` or stops. This is the revocation deadline. It holds while nodes are honest.

**Changing branch.** If a peer's `head` or next block does not fit a device's own chain, the device syncs from 0 and compares the two (2). If the other wins, it swaps its state in one write to disk and closes its tunnels. A device the winning branch does not hold must join again.

A device or node that was away while every node was replaced is given the address and WireGuard key of a current node by hand. It may not know that node's number or key yet, so it checks the node's `Auth` after `Sync`, as a joiner does (4). That needs no trust, because it checks each block itself.

## 3. Joining

The invite holds a 16-byte random seed and a node's address and WireGuard key. The seed gives the Grant key and the X25519 private key `HKDF-SHA-384(salt = empty, ikm = seed, info = "ento join wireguard", 32)`, whose public half (RFC 7748, clamped) is `Grant.wireguard`. Each invite works once. An invite works only through the node it names. When a node is removed, the admin's tool lists the open Grants, so that the admin can delete those made for it and send new invites.

With that key the joiner opens a control tunnel (4), learns `network` from the node's `Auth`, and checks every block from genesis on. It checks that the answering node is in the resulting Root with the invite's WireGuard key, and that its Grant is there with the right `pin`. Then it writes its new device keys to disk and submits its entry, with `Synced.time` as its `time`. If the answer is lost, it tries again with the same keys, never new ones: the device's WireGuard key works if the entry went through, otherwise the invite's does.

**The pin** proves the ledger is the one the admin meant, without making the invite longer. The admin's tool, which made the seed, puts it in the Grant: `HMAC-SHA-384(HKDF-SHA-384(salt = empty, ikm = seed, info = "ento join pin", 32), root_block)[:32]`, with the state's `root_block` at that time. The joiner accepts it if it fits any Root block in the chain it checked. A node never sees the seed, so it cannot make a pin for a ledger of its own, nor for a branch from before that Root. Other devices cannot check a pin, and ignore it.

It is written `ento://HOST:PORT/` and then, in lower-case base32 (RFC 4648) without padding, the seed and the node's WireGuard key (48 bytes, 77 characters). `PORT` is UDP. For joiners on a network that blocks UDP, `?relay=HOST:PORT` (TCP) may follow, with up to 7 more as `&relay=`.

## 4. Fabric

**Control tunnel.** No member opens a TCP port to the outside. A node has one UDP port, its `address` in Root, where WireGuard listens. Other devices need no reachable port. The fabric runs only inside that tunnel. It is separate from the data tunnels (5) and has its own port, but uses the same `Device.wireguard` keys.

- A node accepts the keys of all devices, and `Grant.wireguard` of every Grant that has not expired. Anyone else gets no answer. It drops a removed key at once, and one of a Grant used up by a join after 10 s, so that the joiner still hears its number.
- Inside, a device is `fd00:0:0:1::number` and a joiner `fd00:0:0:2:` and the first 8 bytes of the Grant's id. Each key may use only its own address. A joiner, or a device given a node by hand, does not know the node's number, so every node also answers at `fd00:0:0:3::`. The fabric is on TCP port 1. Nothing else is reachable, and nothing is routed or forwarded.
- The tunnel ends inside the program, not in a system interface, so no other program or user on the machine can reach the port either.
- Each end asks for TCP segments of at most 1140 bytes, so everything here fits a path with an MTU of 1280.
- It has no preshared key: TLS inside brings the post-quantum exchange, and `Auth` the identity.
- One program per device holds the tunnel. Commands on that machine go through it, since two tunnels with one key would keep taking the session from each other.

Inside it: TLS 1.3 over TCP, no 0-RTT, throwaway certificates. The only key exchange is X25519MLKEM768. Tunnel secrets never depend on this channel, but without it a recording could one day show the ledger and who talks to whom. Frames are `len: u32 || type: u16 || payload`, where `len` counts type and payload and is at most 4 MiB. The first frame each way is `Auth`, signing `binding = TLS-Exporter("ento auth", empty, 32)`.

```
AuthBody  { version: u16, network: hash, device: u32,             ; a joiner has device 0,
            grant: option<PublicKey>, binding: fixed[32] }        ; a grant, and zeros for network
Auth      { body: AuthBody, sig: Signature }                      ; 0x08

CertifiedBlock { block: Block, cert: option<Certificate> }        ; none for genesis/Recover
Ok        { req: u32 }                                            ; 0x00
Error     { req: u32, code: u16, msg: string }                    ; 0xFF
Sync      { req: u32, from: u64, wait: u16 }                      ; 0x01  first height wanted; seconds to wait for it
Synced    { req: u32, height: u64, head: hash, time: i64,         ; 0x02  time is the node's clock
            blocks: list<CertifiedBlock> }                        ; as many as fit
Submit    { req: u32, entry: Entry }                              ; 0x03
Submitted { req: u32, height: u64, block: hash, cert: Certificate } ; 0x04
Send      { req: u32, to: u32, from: u32, payload: bytes }        ; 0x05  ; <= 16 KiB
Deliver   { from: u32, payload: bytes }                           ; 0x06
Relay     { peer: u32, packet: bytes }                            ; 0x07  ; <= 1500 B
```
(Paxos frames use `0x10`-`0x15`: `Prepare`, `Promise`, `Accept`, `Vote`, `Nack`, `Commit`.)

Error codes: `Malformed` (1), `Unauthorized` (2), `Invalid` (3), `Expired` (4), `NotNode` (5, from a device no longer in Root), `Offline` (6), `Busy` (7), `Behind` (8), `Committed` (9). In answer to a Paxos frame, `req` is 0.

- **Roles.** A device that Root lists is a node. Nodes run Paxos over the sessions between them, and answer `Sync` for stale devices too. A joiner signs with its Grant key, and may only call `Sync` and `Submit`.
- **Checking `Auth`.** The key is the one the state holds for `device`. The side that dialled also checks that `device` is the one it meant to reach, so its own `Auth` sent back to it is refused. A joiner sends `network` as zeros, learns `network` from the node's `Auth`, and after `Sync` verifies the node's `Auth` against the resulting Root and checks that the node's `Device.wireguard` matches the invite. A device given a node by hand (2.3) does the same, with the key it was given, but sends its own `network`, which must match. When a block removes a device, nodes close its sessions.
- **Routing `Send`.** Clients send `from = 0`; the receiving node fills `from`. If `to` is not connected locally, the node forwards `Send` once (with `from != 0`, never re-forwarded) to the other nodes (at most 6) and caches which node delivered it, or replies `Offline`.
- **End-to-end `Send.payload`** (tagged `u8`):
  ```
  1 KeyOffer { network: hash, from: u32, to: u32, gen: u64,
               via: Via, kem: fixed[1184], sig: Signature }
  2 KeyReply { network: hash, offer: hash,
               via: Via, ct: fixed[1088], sig: Signature }
  3 Punch    { network: hash, from: u32, to: u32, time: i64,
               via: Via, token: fixed[16],
               candidates: list<IpPort>, sig: Signature }         ; <= 8
  ```
  A `Punch` counts only if its `time` is within 300 s of now and later than the last one from that peer.
- **A dead node** sends no reset, it goes silent. A device asks `Sync` with `wait` of at most 10 s (typically 2 s) and changes to another node when no frame arrives within `wait` plus a short margin (at least 1.5 s, scaled to the link's round-trip time).

### 4.1 Relayed paths

`Via = { node: u32, blind: option<host:port> }`: the node a device is connected to, and the blind relay it is attached to, if any. A device names its own in `KeyOffer`, `KeyReply` and `Punch`, and sends a fresh `Punch` when it changes. A `Via` that names anything not in Root is ignored, so no device can make others connect to an address of its choice.

Two devices with no direct path use one relay for both directions:

1. If either is attached to a blind relay, that one. If both are, to different ones, the higher-numbered device's.
2. Otherwise, or if one of them cannot reach it, the node of the higher-numbered device, with `Relay` frames inside the control tunnel. This needs no extra setup and no new port.

Whoever is not there yet opens a session. Each answers the way the last valid packet came, as WireGuard does anyway. A node passes `Relay` to any session of that device, but `Deliver` only to the one with a waiting `Sync`, so a session opened just to relay takes nothing over.

**Blind relays are third parties, not members.** They may have an open TCP port. They have no Device, no key in the ledger and no copy of it, and answer no `Sync`, `Submit` or `Send`. They forward whole WireGuard packets of both kinds of tunnel, so a device that has only TCP can still join, follow the ledger and reach its peers.

```
Hello   { version: u16, challenge: fixed[32] }                    ; 0x30  relay: 1, a fresh X25519 key
Attach  { key: fixed[32], mac: fixed[32] }                        ; 0x31  client
Packet  { tunnel: u8, peer: fixed[32], packet: bytes }            ; 0x32  1 control, 2 data; <= 1500 B
```

- TLS 1.3 over TCP with X25519MLKEM768, framed as above. The certificate proves nothing and is not checked: whoever sits in between can do no more than the relay itself. Each end asks for TCP segments of at most 1200 bytes, since the first TLS message already fills more than one packet.
- `key` is the client's `wireguard` key, or the joiner's. `mac = HMAC-SHA-384(X25519(key, challenge), "ento relay" || 0x00 || key || challenge || TLS-Exporter("ento relay", empty, 32))[:32]` shows that it holds the private half. Each side first checks the other's public key as in 1. The exporter stops one relay from using the answer at another. On a bad `mac` the relay closes the connection.
- `peer` is the receiver on the way in and the sender on the way out. The relay fills in the sender. Packets for a key that is not attached are dropped. A new `Attach` replaces the old one.
- A `Packet` to one's own key comes straight back. An empty one never goes to WireGuard. A client sends an empty one right after `Attach`, and names the relay in its `Via` only once it returns. It sends another whenever it has received nothing for 10 s, which also keeps NATs open. After 16 s without a frame it attaches again, or elsewhere. A relay drops a client that has sent nothing for 60 s.
- Nodes attach to every relay in Root, by dialling out. Two nodes that cannot reach each other by UDP use one for their control tunnel, so voting goes on as usual. Other devices attach to one, and only when they need it.
- A relay can drop, delay, repeat and inject packets, and see addresses, sizes, times and which WireGuard keys talk. WireGuard rejects what is repeated or forged. If the relay swaps the `tunnel` of a handshake, it fails, no worse than dropping it. Limits and who may use it are the operator's matter.

**Direct paths.** Sent from WireGuard's own UDP port. First bytes `0xE7`/`0xE8` never collide with WireGuard (`0x01`-`0x04`).

```
Probe: 0xE7 || tag: fixed[8] || nonce: fixed[12] || pad: zeros || mac: fixed[16] ; 37..1312 B
Pong:  0xE8 || tag: fixed[8] || nonce: fixed[12] || af: u8                       ; 4 or 6
            || ip: fixed[4|16] || port: u16 || pad: zeros || mac: fixed[16]      ; 44/56..1312 B
```

`mac = HMAC-SHA-384(key, dir || all_preceding_bytes)[:16]`, where `dir` is one byte. Anything with an unknown `tag`, non-zero `pad` or bad `mac` is silently dropped. The `nonce` is random, and a `Pong` repeats the one it answers. Address-query probes are unpadded (37 B); peer-to-peer hole-punch `Probe` and `Pong` are zero-padded to 1312 B (the UDP payload of a full 1280-byte WireGuard packet, sent with DF=1) so paths that drop full-size packets stay relayed.

- **Address query (device to the node's one UDP port, beside WireGuard):** `tag` (8 B) and `key` (32 B) derive from the fabric: `TLS-Exporter("ento reflex", network, 40)`, with `dir = 0` on `Probe` and `1` on `Pong`. The node replies `Pong` with the device's observed external `ip:port`.
- **Hole punch (peer to peer UDP):** after both swap `Punch`, `HKDF-SHA-384(salt = network, ikm = token_low || token_high, info = "ento punch", 40 bytes)` gives `tag` then `key` (`token_low` is the lower-numbered device's token), with `dir = 0` when sent by the lower-numbered device and `1` by the higher. A valid `Pong` confirms a bidirectional direct path on WireGuard's port; both ends move WireGuard from the relay to that `ip:port`. Otherwise they stay relayed.

## 5. Data

- Stock WireGuard, MTU 1280, MSS clamping on routers and exits.
- Default deny, enforced at the receiver. An exit is a device with a default route. Each device chooses for itself whether to use one, and accepts only replies from addresses behind its default route.
- `Any`, `Device` and `Tag` match devices' own addresses. `Prefix` matches those too, and the routes devices have now, except default routes.
- `Internet` is every address except: the network's own; every route that is not a default route; what the exit reaches other than by its default route; and 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3, ::/128, ::1/128, ::ffff:0:0/96, 64:ff9b:1::/48, fc00::/7, fe80::/10 and ff00::/8.
- **Who has a tunnel.** Two devices are peers only if a rule could pass traffic between them, their routes included, or lets one use the other as an exit. Being a node needs no data tunnel, only control tunnels (4). Only peers agree preshared keys.
- **Revocation.** On each block a device first removes peers that are gone, then drops tracked flows the rules no longer allow, then adds what is new.

**Preshared keys**
1. A new peer gets a random local key, so no handshake can complete. Preshared keys live in memory only; only `last_gen` is stored on disk, one for each peer's signing key, not its number: after a change of branch a number can belong to another device.
2. The initiator sends a signed `KeyOffer{gen, kem key}` with `gen` the higher of now and one more than any it has sent or stored for that peer. The responder accepts it only if `gen > last_gen` and `|gen - now| <= 300 s`.
3. The responder stores `gen`, installs the new key, discards the KEM secret, then replies.
4. The initiator checks the reply against its current offer, stores `gen`, installs the key.
5. No reply in 5 s: offer again with a higher `gen`. While its own offer is out, the lower device number ignores the peer's offer, and the higher drops its own. A lost reply is repaired this way: the old session carries traffic meanwhile.
6. After a restart, every peer starts again from step 1.
7. Only the lower device number initiates scheduled rotations, and rotation never forces a handshake. With no working session (bringup, reboot, or stalled handshake), either end offers and triggers a handshake on install.

## 6. Accepted limits

- Nodes need one UDP port reachable from outside. It stays silent to anyone without a known key.
- Someone who holds an invite's seed and also controls a node could show its joiner a fake network.
- Where UDP is blocked, a device is cut off unless Root lists a blind relay. That relay learns who talks to whom.
- Control tunnel handshakes are not post-quantum. A recording could later show which device key spoke to which node, but not what was said.
- If the fabric fails between steps 3 and 4, the pair can go down until it returns.
- A device that lost its stored `gen` may wait up to 300 s.
- Moving to a direct path may lose a few packets.
- Idle phones cannot be reached without a push service.
- A lying node majority can stall or fork the network, and hide recent blocks from a joiner. It cannot forge an entry.
- With a threshold of 1, one rogue admin can do anything until removed.
- Whoever has the recovery key can take over the network, and if it is lost there is no way to set a new one. The network runs on, but cannot be recovered. Keep two offline copies.
- After a fork that stops devices, such as two operators recovering from different points, the devices on the abandoned branch must join again.
- The ledger only grows, by about 20 MB per 1000 changes, and a new device downloads all of it.

## 7. Outside the protocol

- Built on top, with no change to it: single sign-on (a service that makes invites), DNS (names are in the ledger), and plain WireGuard peers (behind a device that has their route).
- Left out on purpose: dropping old blocks, replacing keys in place, QUIC.
