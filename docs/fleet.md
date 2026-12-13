# fleet -- the fleet listener: how Hearth nodes ask each other, without ssh

Every node runs a small Hearth daemon, **hearth-fleet.service**, on its fleet address, port **8470**, over
HTTPS with the node certificate the certificates feature already issues. A node that needs to ask another
-- the one you run `hearth fleet` on, and in time the edge, the metrics server and the monitor -- connects
to it, proves who it is with a key, and gets JSON back or a job started. ssh stays the human's (and
Claude's) tool for setting up and administering a node; Hearth itself never uses it between nodes once the
callers have switched over (see "This version" at the end).

```sh
sudo hearth enable fleet                       # on every node (needs certificates)
sudo hearth fleet key                          # on the node that asks (the master): prints its public line
sudo hearth fleet allow "hearth-key ed25519 <base64> node1" --from 203.0.113.9    # on every node it asks
sudo hearth fleet ask 203.0.113.10 status      # from the master: the node's hearth status --json
sudo hearth fleet nodes                        # every node in fleet.nodes: listener, certificate name, version
sudo hearth fleet run 203.0.113.10 apply       # hearth apply on the node, as a job, followed to the end
```

## Two keys, in plain words

- **The node's certificate says who answered.** The certificates feature puts the node's own name,
  `<hostname>.<base_domain>` (the first label of the hostname, lower-cased), into the node certificate
  when the fleet feature is on. A caller addresses a node by IP, so it cannot check the certificate against
  the address; instead the listener names itself in every answer (`X-Hearth-Node`), and the caller checks
  that the name is in the certificate and under `.<base_domain>`, and verifies the chain -- against the
  Hearth CA when the certificates feature runs one (`/etc/hearth/tls/ca.crt`, the same CA on every node of
  the fleet), else against the system store (Let's Encrypt). On the **first contact** the caller **pins**
  that name for the node's address (`/var/lib/hearth/fleet/nodes.yml`, root only); from then on the
  certificate must carry the pinned name before a request is sent. A node that was rebuilt under another
  hostname is refused until `hearth fleet forget <node>`.
- **The master's key says who asked.** `hearth fleet key` makes an ed25519 key on the asking node,
  `/etc/hearth/fleet/master.key` (root only, made once), and prints its public half as one line:
  `hearth-key ed25519 <base64> <label>`. Each asking node has its own key; every node allows the keys of the
  nodes that ask it, each with the address it asks from (`hearth fleet allow ... --from`). Let's Encrypt
  cannot issue client certificates, so the client's identity is a key, not a certificate.

## How a request proves itself

Every request carries four headers: `X-Hearth-Key` (the base64 public key itself -- the listener matches it
exactly against the trusted keys), `X-Hearth-Time` (unix seconds on the master), `X-Hearth-Nonce` (16 random
bytes, base64, never reused) and `X-Hearth-Signature` (base64 ed25519 over
`<time>\n<nonce>\n<METHOD>\n<path>\n<sha256 hex of the body>`). The listener accepts a request only when

- the key is one of `fleet.masters` (else *unknown key*),
- the time is within **60 s** of the node's clock either way (else *stale time: the request is N s behind /
  ahead of this node's clock* -- a wrong clock is named as such; check NTP),
- the signature verifies (else *bad signature*),
- the caller's address is one the key is allowed from (else *address A not allowed for the key of L*),
- the nonce has not been seen in the last **5 minutes** (else *replayed nonce*).

A refusal is HTTP 401 with `{ "error": "refused: <reason>" }`; the caller prints that reason and what to do.
TLS is the transport and the server's identity; the key is the caller's identity.

## What the listener does, and nothing else

An allow-list of routes with a fixed argv behind each -- no shell, nothing from the request reaches a
command line:

| route | signed | what |
|---|---|---|
| `GET /healthz` | no | `{ ok, hearthd, node }` -- is a listener there, and whose |
| `GET /status`, `/doctor`, `/features` | yes | `/usr/bin/hearth --json <verb>`, the JSON as hearth printed it; hearth's exit code in `X-Hearth-Exit` (1 is still JSON: something is wrong on the box) |
| `POST /jobs/apply`, `POST /jobs/upgrade` | yes | starts `hearth apply`, or the apt upgrade of hearthd, as a **transient systemd unit** `hearth-job-<id>` and answers `{ job }` at once (202); 409 while one runs |
| `GET /jobs/<id>` | yes | `{ job, what, state: running\|done\|failed, rc, started, finished, log }` |

A job is a unit of its own, not a child of the listener: an upgrade of hearthd restarts the listener, and
the job must outlive it. Its output goes to `/var/lib/hearth/fleet/jobs/<id>.log`; the outcome is kept in
`<id>.json` once seen, so a reboot later does not lose it; finished jobs are pruned after a day. One
`apply` or `upgrade` runs at a time.

Every signed call and every refusal is one line in the journal under the identifier **hearth-fleet**
(`journalctl -t hearth-fleet`, or `hearth logs fleet`): the master's label, the peer address, the verb, the
result, the milliseconds -- `key=node1 from=203.0.113.9 GET /status ok exit=0 1840ms`,
`from=203.0.113.11 GET /status refused "unknown key" 1ms`.

The listener is the one Hearth daemon that runs as **root**: it runs `hearth status --json` as root and
starts systemd jobs. Its unit is hardened as far as that still works (`/usr`, `/boot`, `/etc` read-only,
no home, a private `/tmp` and `/dev`, no new privileges); `MOJO_REVERSE_PROXY` is not set, so the peer
address is the TCP peer's and no `X-Forwarded-For` is believed. The listener re-reads the configuration
when it changes on disk, so `hearth fleet allow` and `deny` take effect at once, without a restart.

## The verbs

```
hearth fleet key                       this node's master key (made once, root only); prints the line and the allow command
hearth fleet allow "<line>" --from <addr>[,<addr>...]   let that master ask this node from those addresses
hearth fleet allow                     the masters this node answers to, and when each last asked
hearth fleet deny <label|key>          stop answering a master
hearth fleet nodes                     every node in fleet.nodes: listener answering?, its certificate name, hearthd, last contact
hearth fleet ask <node> status|doctor|features   the node's hearth --json <verb>, printed as it printed it; exit code the node's
hearth fleet run <node> apply|upgrade [--no-wait]  start the job and follow its log to the end; exit code the job's
hearth fleet job <node> <id>           a job's state and log (after --no-wait, or later)
hearth fleet forget <node>             clear the certificate name pinned for a rebuilt node
```

`--json` on every one that prints data (`ask` prints the node's JSON always); `--dry-run` says what would
be written or started. `allow`, `deny`, `key`, `forget` and everything that signs need root (the key and
the state are root's).

## The config

```yaml
features:
  fleet:
    enabled: true
    address: 203.0.113.10      # where to listen; default: the fleet address (the fleet.nodes entry that is this
                               #  node's, else the address on the metrics node's network, else the first global IPv4)
    port: 8470
fleet:
  nodes: [203.0.113.9, 203.0.113.10]      # the nodes `hearth fleet nodes|status|doctor` go through
  masters:                                 # who may ask THIS node -- hearth fleet allow writes config.d/fleet-masters.yml
    - key: hearth-key ed25519 <base64> node1
      from: [203.0.113.9]                  # an address or a network (a.b.c.d/bits); required
```

Hearth owns `/etc/hearth/config.d/fleet-masters.yml`; `fleet.nodes` and the rest of the `fleet` block live
where you put them (the drop-ins merge). The **firewall** feature opens 8470 to the masters' addresses alone
-- never to everyone; with no masters, no port is opened. `hearth fleet allow` applies the firewall at once
when it is enabled here.

## Doctor and status

`hearth status` shows `answering on 203.0.113.10:8470, 2 masters`; `hearth doctor` checks that the
listener answers on its address, that the certificate carries the node's name, and reports a malformed
`fleet.masters` entry as a problem. Notes (not problems): no master allowed yet (and how to allow one), a
master that has never asked, no master key on this node (only needed to ask others).

## Files

| path | what |
|---|---|
| `/etc/hearth/fleet/master.key` | this node's master key (root, 0600; `hearth fleet key`) |
| `/etc/hearth/config.d/fleet-masters.yml` | who may ask this node (`hearth fleet allow` / `deny`) |
| `/var/lib/hearth/fleet/nodes.yml` | the certificate name pinned for each node asked from here |
| `/var/lib/hearth/fleet/seen.json` | which master asked last, and when (the doctor's note, `hearth fleet allow`) |
| `/var/lib/hearth/fleet/jobs/` | job records and logs, a day |
| `/etc/hearth/tls/node-fullchain.crt`, `node.key` | the certificates feature's; the listener serves them |

`hearth forget fleet` keeps `/var/lib/hearth/fleet` (`--data` removes it) and never touches the master key.

## This version

The fleet verbs **`status`, `doctor`, `upgrade` and `apply` still use ssh** (`fleet.user`, the ssh key
`/etc/hearth/fleet/id_ed25519` if one exists -- `hearth fleet key` does not make one any more), as do the
edge's route discovery, the metrics server's targets and the monitor's fleet check. The next version moves
them to the listener (`hearth fleet status` will then say "no listener: enable fleet there" for a node
without one), carries the master's line in `hearth export | import` so a joining node trusts its master
from the start, and removes the ssh path.
