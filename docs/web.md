# web -- nginx with sites generated from base_domain

`hearth enable web` installs nginx, gates `nginx.service` under `hearth.target`, and writes the
sites you configure (plus a landing site) as `/etc/nginx/sites-available/hearth-<name>.conf`, linked
from `sites-enabled`. Files hearth did not write are never touched. Every change is tested with
`nginx -t` before nginx is reloaded; a rejected configuration is rolled back and reported.

```yaml
features:
  web:
    enabled: true
    landing: true           # a landing page at <base_domain> and www.<base_domain> (default true)
    default_server: true    # it answers for unknown hosts too and replaces nginx's stock "default"
                            # site (default true)
    landing_redirect: www   # the landing answers example.com only with a 301 to www.example.com (same
                            # path); `apex` the other way round; default off: both names serve the page
    listen: [127.0.0.1, 192.0.2.10, "::"]   # the addresses the sites answer on (default: every address);
                            # see "Addresses to answer on"
    sites:
      wiki:                 # -> /etc/nginx/sites-available/hearth-wiki.conf
        host: wiki          # a bare word is a name under base_domain (wiki.example.com);
        root: /srv/wiki     # a dotted name is used as is. Static files ...
      repo:
        host: repo
        root: /srv/repo
        autoindex: [/apt/]  # a directory listing under /apt/, files elsewhere (true: the whole site lists)
      assets:
        host: assets
        root: /srv/assets
        headers:            # response headers per path ("/" for the whole site); static sites only
          /theme/: { Cache-Control: "public, max-age=10" }
      app:
        host: app.example.net
        proxy: http://127.0.0.1:3000   # ... or a reverse proxy to a local service
      mail:
        host: mail
        redirect: https://webmail.example.com   # ... or a redirect: every request answered with a 301
                                                # to the same path there, on plain HTTP and TLS alike
```

A feature may bring a site that *yields*: it steps aside without complaint for a site of yours on the same
name (the webmail feature's `mail.<base_domain>` redirect is one).

## Listings and headers on a static site

`autoindex: true` makes a static site list every directory without an index file; `autoindex: [/apt/, /pool/]`
lists only under those paths (a package repository next to a plain site). `headers:` maps a path to the response
headers added there, `"/"` for the whole site; each path becomes a location nested in the site's `location /`, so it
keeps the site's `try_files` and its login check (`auth:`). Headers are added to successful answers and redirects,
not to error pages. **Mind nginx's rule:** a location with `add_header` lines of its own inherits none from above --
so Hearth says its safety headers (below) again inside every such location, and a path with headers of its own does
*not* get the ones set for `"/"`: list them there again if you want them. Both keys are for `root:` sites; a proxied
or redirected site has no locations to shape, and saying either there is a config problem. A path starts with `/`
and is plain (letters, digits, `.`, `_`, `~`, `-`, `/`); a header value is one line without quotes or backslashes.

Every host goes on the node certificate and gets an `A` record from the dns feature at the realm's public address(es)
(`docs/dns.md`) -- a bare word under `base_domain`, a dotted host in **another zone the realm serves**
(`features.dns.zones` on the dns node: `www.other.example` with `zones: [other.example]`) in that zone, wherever in the
fleet the web node and the dns node are. A dotted host in a zone the realm does not serve gets no record from Hearth
(its DNS is yours to keep elsewhere; the dns node's doctor notes it) -- the certificate still covers it, and with Let's
Encrypt that needs the zone served here (`docs/certificates.md`).

## The shared look

Every site hearth writes serves `/_theme/` (open, no sign-in): the stylesheet, logo, tab icon and shell
script of the skin in use, merged by `hearth apply` into `/var/lib/hearth/theme/`. `hearth web theme`
shows the skin and where each file comes from; `docs/theme.md` says how to change the look.

## Behind an edge

When `fleet.edges` names the edge nodes in front of this one (the `edge` feature, `docs/edge.md`), every
TLS site also listens on :8443 with the PROXY protocol, `set_real_ip_from` each edge and
`real_ip_header proxy_protocol`: a connection the edge passes on arrives with the client's address, and
only an edge may claim one. `hearth status --json` reports `edge_port: 8443` so the edge knows to use it;
the firewall feature opens :8443 to the edges only. Without TLS there is no edge listener (noted by
`hearth status`).

## Rate limits

A module's proxied site may ask for a **request-rate limit per client address**, kept by nginx itself
(`limit_req`), so a client that hammers a daemon is answered before the daemon sees the call. The `http_sites`
entry says so:

```perl
limit => { zone => 'hearth_api', rate => '20r/s', burst => 60,
           paths => { '/api/v1/auth/login' => { zone => 'hearth_api_login', rate => '5r/s', burst => 10 } } }
```

`zone` names the shared memory nginx counts in, `rate` is requests a second (`r/s`) or a minute (`r/m`), `burst` how
many requests over the rate are let through at once (none when unset); `paths` are exact paths that take a limit of
their own **on top of** the site's -- a sign-in path, since guessing a password is the one thing worth hammering. A
`limit_req_zone` cannot live in a server block, so the web feature collects the zones every site asks for and writes
them into nginx's http context as **`/etc/nginx/conf.d/hearth-limits.conf`** (`limit_req_zone $binary_remote_addr
zone=<name>:10m rate=<rate>;`, one line per zone; the file goes when no site asks for one). One zone is one rate: two
sites asking different rates of one zone is a problem `hearth doctor` names. The site gets `limit_req` for its zone,
`limit_req_status 429`, and an `error_page 429` to a named location that answers **`429` with the JSON body
`{"error": "too many requests"}`** (the sites that ask are the daemons' APIs); each path gets a `location =` of its own
with both limits (nginx takes a location's own `limit_req` in place of the server's) and the same pass to the daemon
as `location /`. Behind the edges the address nginx limits by is the client's own, since the PROXY protocol gives it
`$remote_addr` (above). The `api` feature's site asks for the limit shown; `hearth web render api` shows the result,
and nginx logs a refused request in the site's error log (`limiting requests, excess: ... by zone "hearth_api"`).
A `limit` of `paths` alone -- `limit => { paths => { '/oauth/token' => { ... } } }` -- limits those paths and nothing
else of the site: the server block gets the 429 handler but no `limit_req` of its own, and each path's location its
own limit alone. The login site does this for the OAuth 2.1 token and registration endpoints (`docs/login.md`, "Apps
and AI clients"), whose pages want no limit. A path may also say `log => 'off'` (the only value): its location
writes **no access log** -- for a path whose query string is private. The api site does this for
`/api/v1/mail/recipients` (zone `hearth_api_recipients`, 10 a second, burst 30), whose `q` is what a person is
typing in a To field (`docs/api.md`, "Recipient suggestions").

## Sites behind the login

Add `auth: true` to a site (the notes feature's site has it) and nginx asks the login service who the visitor is before serving anything
(`auth_request` against `/whoami`); strangers are sent to `http://login.<base_domain>/login?next=...`
(a stranger's request under `/api/` gets a plain 401 instead: scripts do not want a login page).
`auth: basic` is for a site that phones and programs talk to (the calendar feature's Radicale): the cookie
counts, and so does **email + password the HTTP way** (Basic authentication) -- nginx asks the login
service's `/auth`, which checks the password against the account; a stranger gets a 401 with
`WWW-Authenticate: Basic realm="<base_domain>"`, never a redirect. Either way the app receives
`X-Hearth-Account`, `X-Hearth-Email`, `X-Hearth-Roles` and `X-Remote-User` (what stock apps read).
and come back signed in. A proxied app receives `X-Hearth-Account`, `X-Hearth-Email` and
`X-Hearth-Roles` headers set by nginx from the login service's answer, so it never handles passwords.
Needs `hearth enable login`.

```yaml
    sites:
      docs:
        root: /srv/docs
        auth: true
```

Other features bring their own sites when they are enabled (a module's `http_sites()`), and
`hearth web sites` shows where each came from. A module's redirect site may drop the path asked for
(`keep_path => 0`: every request answers the target as given -- the api feature's `developer.<base_domain>`, a 301
to the reference's front page); a redirect of the config, like the webmail feature's `mail.<base_domain>`, keeps it.

## The landing page

The page at `<base_domain>` and `www.<base_domain>` is the realm's, like the skin, and lives beside it: put your
files -- `index.html`, a `css/` directory, images, whatever the page needs -- under **`/etc/hearth/theme/landing/`**
and run `hearth apply`. It builds the served root `/var/lib/hearth/landing/` from them over the stock page (the stock
page alone while the directory is absent; a `css/x.css` on its own joins the stock `index.html`), the way the skin is
merged into `/var/lib/hearth/theme/`: the whole tree is rebuilt when a file changes, so a file you remove is gone
from the site too, and nothing needs a reload (nginx reads the files as they are). Because the files are under
`/etc/hearth/theme/`, **`hearth export | hearth import` carries them** with the skin (`docs/theme.md`: text as text,
images as base64, 8 MB in all), so every web node of a realm serves the same page -- put the page on the first node
before the others join, or `export | import` again and `hearth apply` on each node that joined earlier. A page bigger
than that is a static site of its own (`features.web.sites`, `root:`).

```sh
sudo install -D -m 644 index.html /etc/hearth/theme/landing/index.html
sudo install -D -m 644 site.css   /etc/hearth/theme/landing/css/site.css
sudo hearth apply
hearth web theme              # "landing: 2 files from /etc/hearth/theme/landing/ over the stock page, served from ..."
```

Earlier versions had the page edited in place in `/var/www/hearth/landing/` on each node, and that stays as a fallback for
a while: a node with files of its own there (anything but the stock page hearth wrote) and nothing under
`/etc/hearth/theme/landing/` keeps serving them from there, and `hearth doctor` says *the landing's files live in
/var/www/hearth/landing on this node only: move them to /etc/hearth/theme/landing so hearth export | import carries
them*. Once they are moved the theme directory wins and the doctor notes what is left behind in the old place until
you remove it. `hearth web theme` names the source either way; `hearth forget web` removes the built root (apply
makes it again) and keeps `/var/www/hearth` as data unless `--data`.

**One name for the landing.** By default `<base_domain>` and `www.<base_domain>` both serve the page.
`landing_redirect: www` makes the apex answer only with a `301` to `https://www.<base_domain>` plus the same
path (plain `http://` while plain HTTP serves the site, i.e. without TLS or with `https_redirect: false`), on
plain HTTP and TLS alike -- one hop, never via the https redirect; `landing_redirect: apex` sends `www` to the
apex instead. The landing keeps both names: the certificate and the DNS records do not change, and the name that
serves the page stays the default server for unknown hosts (and the daemons' metrics paths). A site of yours
cannot take the apex -- the landing must stay the default server -- so this is how the apex gets a redirect.
`landing_redirect` with `landing: false` is a config problem (nothing to redirect).

## TLS
With the **certificates feature** enabled and its node certificate in place (`/etc/hearth/tls/node-fullchain.crt`),
every site also listens on **:443** with it (TLS 1.2/1.3). `features.web.https_redirect: true` makes :80 answer
only with a redirect to https; the default is on with `manager: letsencrypt` and off with the internal CA (not
every device trusts it yet). The sign-in link of sites behind the login becomes https too. See
`docs/certificates.md`.

## Addresses to answer on
By default every site listens on the wildcards (`listen 80` and `listen [::]:80`, the same for 443 and the
edge port). Linux will not give a program the IPv4 wildcard of a port while another program listens on one
address of that port -- a GitHub runner's egress proxy on `127.0.0.2:443` is one, a second web server bound to
one address another. nginx then cannot open the port: a reload logs `bind() to 0.0.0.0:443 failed (98: Address
already in use)` and `still could not bind()`, keeps serving its previous configuration, and systemd still calls
the reload done. `hearth apply` sees it in nginx's error log, puts the site files back to what nginx serves,
and fails with the line and the holder (from `ss`); `hearth doctor` says when a port the sites need is held by
another program and not by nginx. The remedy is to free the port, or to name the addresses the sites answer on:

```yaml
features:
  web:
    listen: [127.0.0.1, 192.0.2.10, "::"]   # IPv4 addresses as they are; IPv6 with or without brackets; "::" = every IPv6 address
```

Every port the sites use (80, 443, the edge port) is then opened on each address named, and on no other.
A reload cannot move nginx's listener between the wildcard and named addresses (the old socket stays open while
the new one is bound), so when the only holder in the way is nginx itself -- `listen` set or cleared, or nginx's
stock site still on the wildcard when the first sites are written -- the apply restarts nginx once and says so.

## Verbs

```
hearth web sites            every site hearth manages here: hosts, what it serves, source, state
hearth web render <name>    the nginx config hearth writes for a site
hearth web theme            the skin and where each of its files comes from; where the landing page comes from
sudo hearth web test        nginx -t
```

`hearth apply` (and `hearth enable web`) writes the files; `hearth status` counts the sites and flags
problems in the site configuration (an invalid host, a relative root, two sites claiming one host).

## Safety headers
Every site hearth writes sends `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN` and
`Referrer-Policy: strict-origin-when-cross-origin` (proxied answers included). With TLS and
`https_redirect` on, `Strict-Transport-Security: max-age=15552000` too -- browsers then refuse plain HTTP
for the names for 180 days, so turn the redirect on only once every site is meant to be https.

A module whose daemon sets the safety headers itself (its site record's `daemon_headers: {name: value}`; the chat's
`chat.<bd>`, docs/chat.md) gets none of these three from nginx on what the daemon answers -- one of each, the daemon's,
never two that disagree -- and nginx says the daemon's own on the answers it makes itself: the sign-in redirect (and
the 401 of an `/api/` path), the 429 of a rate limit, a 502 while the daemon is away, the theme's files. HSTS stays
nginx's (the daemon does not send it).

## Metrics it exposes
Two things for the fleet's metrics node (`docs/metrics-exposed.md`), while metrics are wanted here. The **`nginx`**
job on `:9113`: `prometheus-nginx-exporter`, installed and gated with the feature, reading nginx's `stub_status`
that hearth serves on `127.0.0.1:8099` (`conf.d/hearth-stub-status.conf`). And the **Hearth daemons'** own
counters: for every proxied site with a Hearth daemon behind it (the module's `http_sites` entry says
`metrics => <the daemon>`), a `location ^~ /_hearth/metrics/<site>/` on the **default server** (the landing),
first in the server, passed to the daemon's `/metrics`, allowed to `fleet.metrics` and denied to everyone else,
no login, not logged -- also on the landing's plain-HTTP server when that one otherwise only redirects to https.
The default server because the metrics node asks this node by address (Prometheus sends no Host of its own),
and the path by site name so the server can predict it; the daemon's own site answers 404 to `/metrics`, so its
counters never reach the site's visitors. Without `fleet.metrics` the locations deny everyone;
with no hearth site as the default (`landing` or `default_server` off) they are not written and `hearth doctor`
notes it. `hearth web render landing` shows them.
