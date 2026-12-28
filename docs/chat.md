# chat -- chat.<base_domain> (a placeholder for now)

`hearth enable chat` (needs `identity`, `login` and `web` enabled) runs Hearth's chat page,
`hearth-chat.service`, a small Mojolicious daemon (user `hearth-chat`, `127.0.0.1:8089`) fronted by the
web feature at `chat.<base_domain>`, behind the login. For now it serves one page in the suite's look --
the shared header with the app launcher and the account menu, the skin's stylesheet and footer
(`docs/theme.md`) -- whose body says:

> Coming end of Q1 2027 or before

A visitor who is not signed in is sent to the login and comes back to the page afterwards, as on every app.

## The launcher tile

Every app's launcher shows a **Chat** tile (a speech bubble, the icon `chat`) linking to
`//chat.<base_domain>/` as soon as the feature runs on any node of the suite: the tile is derived like every
app's (`Hearth::Theme::sites`, `docs/theme.md` "The launcher"), from the fleet overview in a fleet and from
the node's own config on a node alone. A suite with `theme.sites` set lists its tiles itself: add
`{ href: "//chat.example.com/", label: Chat, icon: chat }` there.

## Names, certificate, DNS

Nothing to set: the site comes from the module (`Hearth::Chat::http_sites`, like notes or search), so the
web feature renders `hearth-chat.conf`, the certificates feature puts `chat.<base_domain>` on the node's
certificate, the dns feature publishes the name (from the node's records, through the fleet listener when
the dns feature runs elsewhere) and the edge routes it to the nodes that serve it.

## Enabling it on a suite

On every node that should serve the page (one node, or each member of a pool such as the search or notes
trio -- the page needs no database of its own and no shared storage):

```
sudo hearth enable chat
```

then, where the suite's DNS and edges learn names from the nodes, nothing more: the dns nodes' refresh
timer and the edge refresh pick the new name up within minutes (`sudo hearth dns refresh` on a dns node and
`sudo hearth edge refresh` on an edge do it at once). With the suite certificate bundles
(`features.certificates.scope: suite`, `docs/certificates.md`) the wildcard `*.<base_domain>` already covers
the name; with a certificate per node, the enable reissues the node's certificate with the new name.

## Configuration

```yaml
features:
  chat:
    enabled: true
    listen: http://127.0.0.1:8089   # where the daemon listens (loopback; nginx proxies to it)
```

## API

`API: not (placeholder page, nothing to call)`. When chat itself ships it is reviewed for the API like every
feature (`docs/api.md`).

## The verbs

```
hearth chat status [--json]     is the daemon answering, which version, is its database there
hearth chat url                 where it is served
```

## Metrics

The daemon's own counters (`Hearth::App::Metrics`) at `/_hearth/metrics/chat/` on the node's default server,
for the metrics node, as every Hearth daemon's (`docs/metrics-exposed.md`).
