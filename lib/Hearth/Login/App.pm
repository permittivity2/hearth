package Hearth::Login::App;
use Mojo::Base 'Mojolicious', -signatures;
use Hearth::App::Metrics ();
use Hearth;
use Hearth::Config;
use Hearth::Theme;
use Hearth::DB::Client;
use Hearth::Identity::Store;
use Hearth::Identity::Password;
use Hearth::Identity::Throttle ();
use Hearth::Identity::Security ();
use Hearth::Mailer;
use Hearth::Fleet::Overview ();
use POSIX ();
use Hearth::Util ();
use Hearth::Quotas ();
use Hearth::Identity::Account ();
use Hearth::Identity::Admin ();
use Hearth::Identity::Invites ();
use Hearth::Identity::Vault ();
use Hearth::Realm ();
use Hearth::Identity::TOTP ();
use Hearth::Identity::FactorMail ();
use Hearth::Identity::Lock ();
use Hearth::Security::Notice ();
use Hearth::API::Abilities ();
use Hearth::API::Reference ();
use Hearth::Markdown ();
use Hearth::App ();
use Hearth::Login::OAuth ();
# ---- app connect ----
use Hearth::Login::Connect ();
# ---- end app connect ----

# The login service: sign in with a realm account, get a session cookie that
# every site under base_domain can see. Runs as hearth-login behind nginx
# (login.<base_domain>, the web feature's reverse proxy).
#
#   GET  /healthz   {"ok":true,"hearthd":"0.6.0","db":"ok"}
#   GET  /login     the form (?next=/where/to/go, same base_domain only)
#   POST /login     email + password -> session cookie, 302 to next
#   GET  /whoami    the signed-in account as JSON (cookie or Authorization: Bearer -- a session id, or an API token of
#                   the realm's API: docs/api.md, "One token everywhere"), 401 otherwise
#                   ?role=admin: 403 unless the account has that role (a site for admins only)
#   GET  /auth      the same for nginx's auth_request on a site with auth: basic -- the cookie, a
#                   bearer (a session id or an API token), or HTTP Basic (email + password, for a phone's calendar client);
#                   401 with WWW-Authenticate otherwise. A checked password is remembered 10 minutes.
#   GET  /logout    end the session
#   GET  /          the account page when signed in, else the form
#
# Self-service, signed in (the account page at /account), in collapsible blocks (<details>: open with a few rows,
# "Show all N" past that; a filter box hides rows as you type -- plain HTML, the list is complete without the script):
# Your addresses (the masked addresses mail has come to, Block each), Blocked addresses (the block list every page
# shares: the partial blocklist, Unblock each), Your domains (the own domain and the catch-alls whose mail reaches
# the account), Block an address (typed in), The footer link in your mail (the per-account switch), Password, Recovery
# address (where a forgot-password link goes; identity 010), Sessions (a session the API made says so), Tokens (the
# personal tokens the API minted for the account: name, scope, when made, last used and until; Revoke each -- docs/api.md).
#   POST /account/password          change the password (current one required)
#   POST /account/block             block one of your masked addresses (an address at your own domain, an alias,
#                                   a catch-all hit): mail to it is refused from then on
#   POST /account/unblock           let it through again
#   POST /account/blocklink         on=1|0: the footer (block link + reply line) in your incoming mail
#   POST /account/sessions/clear    sign out everywhere else
#   POST /account/recovery          recovery_email: another address a forgot-password link may go to (empty clears it)
#   POST /account/tokens/revoke     id: revoke one of the account's personal API tokens
#   POST /account/app-passwords/create   name, scopes (mail calendar contacts files), device, code (with a second factor): a
#                                   new app password, shown once on the page that answers (docs/login.md "App passwords")
#   POST /account/app-passwords/rename   id, name
#   POST /account/app-passwords/revoke   id: that app password stops working at once
#   POST /account/app-passwords/require  on=1|0, code (with a second factor): the account's own requirement (the main
#                                   password refused on mail, calendar, contacts and files programs at once)
#   POST /account/apps/revoke       client_id: disconnect an app the account allowed in through OAuth (Connected apps: its
#                                   consent and every token of its go; docs/login.md "Apps and AI clients")
#   POST /account/second-factor/totp      start enrolling an authenticator app (Security): the page then shows the QR, the key
#                                         in letters and the ten recovery codes, once
#   POST /account/second-factor/confirm   code: the app's first code; the factor counts from then on
#   POST /account/second-factor/off       code (the app's, or a recovery code): the app and its codes go
#   POST /account/second-factor/mail/on   the mail factor on: a code mailed to the confirmed recovery address (outside the realm) is
#                                         the second factor, alone or beside the app
#   POST /account/second-factor/mail/off  code (a current code of any kind): the mail factor off
#   POST /account/second-factor/send      mail a code to the recovery address for this session (to turn a factor off, change the
#                                         recovery address, or step up on the admin page) -- three an hour
#   POST /account/second-factor/recovery-codes   code: ten new recovery codes for the app, shown once
#   POST /account/recovery/confirm        mail the recovery address its confirmation link
#   POST /account/browsers/forget         id (a trusted browser's handle) or all=1: the browser is asked for the factor again
# The second factor (docs/login.md, "The second factor"). After the password, an account with a confirmed factor is asked
# for it -- unless this browser was trusted for 30 days -- before any session exists:
#   GET  /login/second-factor       the challenge page: the app's code or a recovery code, "Send a code to a***@..." for the mail
#                                   factor, "Trust this browser for 30 days"; while a code is out, the page polls and continues
#                                   by itself once the mail's Approve button was pressed. The attempt is a cookie (hearth_attempt,
#                                   ten minutes) naming a challenge row; nobody is signed in yet.
#   POST /login/second-factor       code (six digits: the app; ten: the mailed code; else a recovery code), or approved=1 once the
#                                   link did it, or cancel=1 -> the session, 302 to next; trust=1 sets the trusted-browser cookie
#   POST /login/second-factor/send  mail the code and the approve link to the recovery address
#   GET  /login/second-factor/status  {"status": "open|sent|approved|refused|expired"} for the page's poll
#   GET  /approve/<token>           the approve page the mail links to: what asked, from where, when; Approve / This wasn't me.
#                                   GET changes nothing (link scanners fetch every URL in a message)
#   POST /approve/<token>           decision=approve|refuse: the waiting page continues, or the attempt ends. The clicker is
#                                   not signed in by it: the link approves one attempt, never the device that opened it
#   GET  /confirm/<token>           the recovery address's confirmation page (from the mail); POST /confirm/<token> confirms it
# An administrator's session proves the factor for the admin page once per the realm's second-factor lifetime (an hour by
# default; Settings below) -- under('/admin') sends a session whose proof ran out to /second-factor and back, and an admin
# without a factor to the account page's Security block to enrol:
#   GET  /second-factor             the code form (?next=/admin/... to go back to); with the mail factor, a Send button and the poll
#   POST /second-factor             code (six digits from the app, ten from the mail, or a recovery code) or approved=1 -> the
#                                   session's second_factor_at is now (good until now + the lifetime), back to next; a wrong code 401 and the form, five wrong in
#                                   ten minutes 429; POST /second-factor/send mails a code, GET /second-factor/status is the poll
#   GET  /account/api               the API as this account may use it (docs/login.md "The API"): the abilities from
#                                   Hearth::API::Abilities -- the user ones, and for an administrator the admin group marked as
#                                   needing the one-hour admin token -- each with its page (Hearth::API::Reference), how to install
#                                   hearth-cli from the realm's apt source, a token from a shell, the Claude Code skill
#   ---- app connect ----
#   GET  /app/connect?u=<email>     the phone app's connect link lands here (docs/login.md "The phone app: the connect link and the
#                                   QR"): for anyone, no session -- what the app is, "Open in the Hearth app" (hearth://connect?bd=<bd>
#                                   &u=<email>, and Chrome's intent link), the QR of this very link for a desktop, the store and source
#                                   links from features.login.app. The same page for any address: it never says whether an account
#                                   exists. 404 when features.login.app.enabled is false
#   GET  /app/qr?u=<email>          the QR of the connect link as a PNG (Imager::QRCode, about 320 px), cached a day; nginx limits it
#   GET  /.well-known/assetlinks.json   Android App Links: the app's package and signing fingerprints from features.login.app, [] until set
#   ---- end app connect ----
# Nobody makes aliases here: every account owns <local>.<domain> and any address at it is the account's
# already (docs/mail.md, "Every account's own domain"); the page shows that domain and the masked
# addresses mail has come to (the block links' records) with a Block/Unblock each.
# These POSTs must come from a page of ours: the Origin (or Referer) header has to be
# under base_domain, on top of the SameSite=Lax cookie.
#
# Forgotten passwords and invitations, by one-time link (identity.tokens):
#   GET  /forgot            ask for a reset link by email
#   POST /forgot            a link is mailed when the address is an active account (the answer is the
#                           same either way; 5 asks per client in 15 minutes)
#   GET  /reset/<token>     set a new password (a reset link, 2 hours; an invitation, 7 days)
#   POST /reset/<token>     password + password2 -> set, link spent, every session ended, back to /login
#   POST /admin/accounts/link    a reset link for an account: mailed, or shown to hand over
#   POST /admin/accounts/invite  a new account without a password, and its invitation link
#   POST /admin/accounts/vault   email, for: make the Vault available to the account (30d, 2d4h5m, 90 minutes, 0 = no end); .../vault/revoke
#   POST /admin/accounts/limit   email, feature=mail|drive, size: the account's mailbox or folder limit (500M, 2G, 1T, 0 =
#                                unlimited, default = the realm's) -- written to mail.quotas / drive.quotas straight through
#                                the login's handle (Hearth::Quotas; docs/login.md "Limits"): the mail and drive nodes read them
#   GET  /admin/limits           the realm's limits: recipients a day for a LIMITED account (good standing has none) and
#                                the invite numbers (Hearth::Login::App::Controller::Invites posts: /admin/limits/sends,
#                                /admin/invites/settings); POST /admin/accounts/send-limit sets one account's own number
#
# The fleet screen (docs/fleet.md, "The fleet screen"), for the admin role like the rest of /admin:
#   GET  /admin/fleet            every node of the fleet and every feature on it, ok/problem/down, from the overview
#                                hearth-fleet-refresh.timer writes every minute on a master of the realm -- read here
#                                from the realm's database (the row fleet.overview, through the login's own handle),
#                                else from the file /var/lib/hearth/fleet-overview.json (root:hearth 0640) when this
#                                node is a master too; nothing is asked of any node here (Hearth::Fleet::Overview::load);
#                                ?fragment=1 answers the grid alone, which the page fetches every 30 s to repaint
#   GET  /admin/fleet.json       the overview as written (written_by, written_at, source), plus age_seconds and stale
#                                (older than three minutes)
#
# The click-to-block link the mail feature's milter puts into inbound mail (mail.block_links,
# features.mail.block_link; the table is read straight through the login's handle, mail may
# run on another node):
#   GET  /block/<token>     "Manage blocked addresses", as old prod's page: signed out: off to /login and back
#                           here BEFORE the token is looked up (a stranger holding a forwarded link learns
#                           nothing, not even whether it is valid); signed in: the visitor's own addresses among
#                           the link's recipients that are not blocked yet, ticked, "Add to block list" -- an
#                           alias is paused, an address at the own domain or one only a catch-all matched gets an
#                           exact alias, paused; the account's own address is named as one that cannot be blocked;
#                           under it the account's whole block list (the partial blocklist: a filter box, Unblock
#                           per row, "blocked <when> from this message's link" on the rows this link made) and a
#                           Manage account button. A second click shows the address sitting in the list. Signed
#                           in as someone the message was not sent to: the page says so and offers nothing.
#                           GET never changes anything (link prescanners fetch every URL in a message).
#   POST /block/<token>     same origin, signed in, valid link, every chosen address the visitor's ->
#                           blocked (audit alias.blocked via block_link, the row remembers the token), back to GET
#   POST /block/<token>/unblock  address -> the paused row of theirs is resumed (it is offered again above), back to GET

has hearth       => sub ($self) { Hearth::Config->new->load };
has base_domain  => sub ($self) { $self->hearth->{base_domain} };
# the identity store on a database handle that is checked before use: a restart of
# postgres (hearth apply changing its listen addresses, an upgrade) must not leave the
# daemon answering 503 until someone restarts it
sub store ($self, @set) {
    if (@set) { $self->{store} = $set[0]; return $self }
    if (my $s = $self->{store}) {
        return $s unless $s->can('dbh') && $s->dbh && $s->dbh->can('ping');
        return $s if eval { $s->dbh->ping };
        delete $self->{store};
    }
    return $self->{store} = Hearth::Identity::Store->new(dbh => Hearth::DB::Client->connect($self->hearth));
}
# the click-to-block links, read through the same handle (a fake in tests)
sub blocklinks ($self, @set) {
    if (@set) { $self->{blocklinks} = $set[0]; return $self }
    return $self->{blocklinks} if $self->{blocklinks} && !$self->{blocklinks}->can('dbh');
    my $dbh = $self->store->dbh;
    return $self->{blocklinks} if $self->{blocklinks} && $self->{blocklinks}->dbh == $dbh;
    require Hearth::Mail::BlockLink::Store;
    return $self->{blocklinks} = Hearth::Mail::BlockLink::Store->new(dbh => $dbh);
}
has session_days => sub ($self) { my $f = $self->hearth->{features}{login}; (ref $f eq 'HASH' ? $f->{session_days} : undef) // 30 };
# the throttle (Hearth::Identity::Throttle): this many failed sign-ins from one client in 15 minutes (max_failures, 10), or
# for one account from every client (max_failures_account, 50), and sign-in is refused for the rest of the window
has max_failures => sub ($self) { (Hearth::Identity::Throttle::limits($self->hearth->{features}{login}))[0] };
has max_failures_account => sub ($self) { (Hearth::Identity::Throttle::limits($self->hearth->{features}{login}))[1] };
has cookie_name  => 'hearth_session';
has oauth_access_seconds => sub ($self) { my $f = $self->hearth->{features}{login}; (ref $f eq 'HASH' ? $f->{oauth_access_seconds} : undef) // 3600 };
has reset_hours  => sub ($self) { my $f = $self->hearth->{features}{login}; (ref $f eq 'HASH' ? $f->{reset_hours} : undef) // 2 };
# does the admin page ask administrators for the second factor (on unless features.login.admin_second_factor says false)
has admin_second_factor => sub ($self) { my $f = $self->hearth->{features}{login}; my $v = ref $f eq 'HASH' ? $f->{admin_second_factor} : undef; defined $v ? Hearth::Util::bool($v) : 1 };
# the days an account that must have a second factor gets to enrol one (features.login.second_factor_grace_days, 7; 0 = none):
# past them a sign-in without a factor is a session that may only enrol one (docs/login.md "The second factor")
has second_factor_grace_days => sub ($self) { Hearth::Identity::Admin::grace_days($self->hearth) };
has invite_days  => sub ($self) { my $f = $self->hearth->{features}{login}; (ref $f eq 'HASH' ? $f->{invite_days} : undef) // 7 };
# ---- app connect ----
sub app_settings ($self) { return Hearth::Login::Connect::settings($self->hearth) }    # features.login.app with its defaults (docs/login.md "The phone app")
# ---- end app connect ----
has mailer       => sub ($self) { Hearth::Mailer->for_suite($self->hearth) };
# invites and standing (Hearth::Identity::Standing) on the store's handle, following it when the store reconnects; undef
# where the store has no handle (a test's fake) -- a fake is set with ->standing($obj)
sub standing ($self, @set) {
    if (@set) { $self->{standing} = $set[0]; $self->{standing_set} = 1; return $self }
    return $self->{standing} if $self->{standing_set};
    my $dbh = eval { my $s = $self->store; $s->can('dbh') ? $s->dbh : undef };
    return undef unless ref $dbh && eval { $dbh->isa('DBI::db') };
    return $self->{standing} if $self->{standing} && $self->{standing}->dbh == $dbh;
    require Hearth::Identity::Standing;
    return $self->{standing} = Hearth::Identity::Standing->new(dbh => $dbh, cfg => sub { $self->hearth }, mailer => $self->mailer);
}
has fleet_overview_file => sub ($self) { Hearth::Fleet::Overview::file() };     # what the fleet feature's timer writes on a master (the fallback here)
# the fleet overview in the realm's database, read through the login's own handle (Hearth::Fleet::Store on the store's
# dbh, following it when the store reconnects); a fake in tests, or undef set by hand for none
sub fleet_store ($self, @set) {
    if (@set) { $self->{fleet_store} = $set[0]; $self->{fleet_store_set} = 1; return $self }
    return $self->{fleet_store} if $self->{fleet_store_set};
    my $dbh = eval { my $s = $self->store; $s->can('dbh') ? $s->dbh : undef } or return undef;
    return $self->{fleet_store} if $self->{fleet_store} && $self->{fleet_store}->dbh == $dbh;
    require Hearth::Fleet::Store;
    return $self->{fleet_store} = Hearth::Fleet::Store->new(dbh => $dbh);
}
# the mailbox and drive limits in the realm's database (Hearth::Quotas on the store's dbh, following it when the store
# reconnects): the admin page shows and sets them from here, where neither mail nor the drive runs; a fake in tests
sub quotas ($self, @set) {
    if (@set) { $self->{quotas} = $set[0]; $self->{quotas_set} = 1; return $self }
    return $self->{quotas} if $self->{quotas_set};
    my $dbh = eval { my $s = $self->store; $s->can('dbh') ? $s->dbh : undef } or return undef;
    return $self->{quotas} if $self->{quotas} && $self->{quotas}->dbh == $dbh;
    require Hearth::Quotas;
    return $self->{quotas} = Hearth::Quotas->new(dbh => $dbh);
}
# the realm's domains (Hearth::Domains::Store on the store's dbh, following it when the store reconnects; docs/domains.md):
# undef while the database has no identity.domains (schema identity 021), looked for again after a minute; a fake in tests
sub domains ($self, @set) {
    if (@set) { $self->{domains} = $set[0]; $self->{domains_set} = 1; return $self }
    return $self->{domains} if $self->{domains_set};
    my $dbh = eval { my $s = $self->store; $s->can('dbh') ? $s->dbh : undef } or return undef;
    my $r = $self->{domains_state} //= {};
    return $r->{obj} if $r->{dbh} && $r->{dbh} == $dbh && ($r->{obj} || time - $r->{checked} < 60);
    my $obj = eval { require Hearth::Domains::Store; my $q = Hearth::Domains::Store->new(dbh => $dbh); $q->table_ok ? $q : undef };
    %$r = (dbh => $dbh, obj => $obj, checked => time);
    return $obj;
}
# the admin requests and the features' facts (Hearth::Fleet::Requests on the store's dbh, following it when the store
# reconnects; docs/fleet.md "Admin requests"): undef while the realm's database has no fleet.requests table (nodes
# before 0.89.0, a realm whose fleet feature has no database) or the module is not installed -- every page then says so
# where a button would be. A table that is not there is looked for again after a minute, so a migration shows up
# without a restart. A fake in tests, or undef set by hand for none.
sub requests ($self, @set) {
    if (@set) { $self->{requests} = $set[0]; $self->{requests_set} = 1; return $self }
    return $self->{requests} if $self->{requests_set};
    my $dbh = eval { my $s = $self->store; $s->can('dbh') ? $s->dbh : undef } or return undef;
    my $r = $self->{requests_state} //= {};
    return $r->{obj} if $r->{dbh} && $r->{dbh} == $dbh && ($r->{obj} || time - $r->{checked} < 60);
    my $obj = eval { require Hearth::Fleet::Requests; my $q = Hearth::Fleet::Requests->new(dbh => $dbh); $q->table_ok ? $q : undef };
    %$r = (dbh => $dbh, obj => $obj, checked => time);
    return $obj;
}
# the cookie-signing secret every login node of the realm shares (docs/login.md): /etc/hearth/secrets/login.secret,
# made by `hearth enable login`, carried by hearth export | import, readable by the hearth group. Without it (a daemon
# run by hand, the tests) a random one -- good for this process alone.
has secret_file => sub { ($ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets') . '/login.secret' };
sub shared_secret ($self) {
    my $f = $self->secret_file;
    return undef unless -e $f;
    my $s = eval { Hearth::Util::read_secret($f) };
    $self->log->warn("cannot read the shared login secret $f (" . Hearth::Util::errmsg($@) . "): signing with a random one for this process; sudo hearth apply makes it readable by the hearth group") unless defined $s;
    return $s;
}
# the mail domains: base_domain and the mail feature's extra domains -- an account under one of them owns
# <local>.<domain> (Hearth::Util::own_domain), an account elsewhere has no domain of its own here
# -- and the domains table's mail domains (Hearth::Domains::Source, read through the store's handle at most once a minute;
# a test sets the list outright)
sub mail_domains ($self, @set) {
    if (@set) { $self->{mail_domains} = $set[0]; return $self }
    return $self->{mail_domains} if $self->{mail_domains};
    my $m = $self->hearth->{features}{mail};
    my $extra = ref $m eq 'HASH' ? $m->{domains} : undef;
    my $memo = $self->{mail_domains_memo};
    unless ($memo && time - $memo->{at} < 60) {
        require Hearth::Domains::Source;
        my @t = eval { my $s = $self->store; $s->can('dbh') && $s->dbh ? do { my @r = Hearth::Domains::Source::rows(cfg => $self->hearth, dbh => $s->dbh, cache_file => undef); $self->{mail_domains_gone} = [ Hearth::Domains::Source::out_of_mail(@r) ]; Hearth::Domains::Source::mail(@r) } : () };
        $memo = $self->{mail_domains_memo} = { at => time, domains => \@t };
    }
    my %seen;
    my %gone = map { $_ => 1 } @{ $self->{mail_domains_gone} // [] }; delete $gone{ lc $self->base_domain };      # less the tombstones (identity 023)
    return [ grep { !$gone{$_} && !$seen{$_}++ } map { lc } ($self->base_domain, (ref $extra eq 'ARRAY' ? @$extra : ()), @{ $memo->{domains} }) ];
}

sub startup ($self) {
    $self->secrets([ $self->shared_secret // _random(32) ]);   # only for Mojolicious' own flash/CSRF cookie; sessions live in the database
    Hearth::App::Metrics::install($self, app => 'login');   # /metrics for the metrics node (through nginx)
    $self->mode('production') unless $ENV{MOJO_MODE};
    push @{ $self->renderer->classes }, __PACKAGE__;
    $self->hook(before_server_start => sub ($server, $app) { require Hearth::Util; Hearth::Util::close_listeners_on_exec($server) });   # the listening sockets close on exec
    # the security notices say from where and by whom (Hearth::Security::Notice::$CONTEXT): this request's, around each action
    $self->hook(around_action => sub ($next, $c, $action, $last) {
        local $Hearth::Security::Notice::CONTEXT = { client => $c->tx->remote_address, ua => scalar $c->req->headers->user_agent, via => 'page',
                                                     actor => sub { my $s = $c->stash->{current}; ref $s eq 'HASH' ? $s->{email} : undef } };
        return $next->();
    });
    # who this is: the cookie, or a bearer -- a session id first, else an API token (Hearth::App::current_from_token: the same
    # hash a session gives, plus api_token, kind and scope), so nginx's auth_request passes a token to every site of the realm
    $self->helper(current => sub ($c) {
        return $c->stash->{current} if exists $c->stash->{current};
        my $id = $c->cookie($self->cookie_name);
        my $bearer;
        if (!$id && (my $auth = $c->req->headers->authorization)) { ($bearer) = $auth =~ /^Bearer\s+([A-Za-z0-9]+)$/; $id = $bearer }
        my $s = ($id && $id =~ /^[A-Za-z0-9]{32,128}$/) ? eval { $self->store->session($id) } : undef;
        $self->store->touch_session($id) if $s;
        $s //= Hearth::App::current_from_token($self->store, $bearer) if defined $bearer;
        return $c->stash->{current} = $s;
    });
    # the shared look (header, footer, stylesheet): the same helpers every app has -- and the invite box (docs/invites.md) for the
    # account the page is for (no box for an API token, an enrolment-only session or a banned account)
    Hearth::Theme::install($self, config => sub { $self->hearth }, login_base => sub ($c) { ($c->req->url->to_abs->scheme // 'http') . '://login.' . $self->base_domain },
        invite => sub ($c) {
            my $s = $c->current;
            return undef unless $s && !$s->{api_token} && !$s->{enrol_only} && ($s->{standing} // '') ne 'banned';
            my $st = $self->standing or return undef;
            return scalar eval { $st->invite_bar($s->{account_id}) };
        });
    # invites and standing: their own controller (Hearth::Login::Invites) with its pages
    require Hearth::Login::Invites;
    push @{ $self->renderer->classes }, 'Hearth::Login::App::Controller::Invites';
    # the realm's domains on the admin page (docs/domains.md): their own controller (Hearth::Login::Domains)
    require Hearth::Login::Domains;
    push @{ $self->renderer->classes }, 'Hearth::Login::App::Controller::Domains';
    my $r = $self->routes;
    $r->get('/healthz')->to('main#healthz');
    $r->get('/')->to('main#index');
    $r->get('/login')->to('main#form');
    $r->post('/login')->to('main#login');
    $r->any([qw(GET POST)] => '/logout')->to('main#logout');
    $r->get('/whoami')->to('main#whoami');
    $r->get('/auth')->to('main#auth');
    $r->get('/forgot')->to('main#forgot_form');
    $r->post('/forgot')->to('main#forgot');
    $r->get('/reset/:token')->to('main#reset_form');
    $r->post('/reset/:token')->to('main#reset');
    # the lock (docs/login.md "Locking an account"): a notice mail's Lock link (GET shows, POST from the page locks), and the way
    # back -- a code to the recovery address, or a request to the administrators (by the address, or by the lock mail's link)
    $r->get('/lock/:token')->to('main#lock_form');
    $r->under('/lock/:token')->to('main#same_origin')->post('/')->to('main#lock_link');
    $r->get('/unlock')->to('main#unlock_form');
    $r->get('/unlock/request/:token')->to('main#unlock_request_form');
    $r->under('/unlock/request/:token')->to('main#same_origin')->post('/')->to('main#unlock_request_token');
    my $ul = $r->under('/unlock')->to('main#same_origin');
    $ul->post('/')->to('main#unlock_with_code');
    $ul->post('/code')->to('main#unlock_send_code');
    $ul->post('/request')->to('main#unlock_request');
    # invites (docs/invites.md): the box in every page's header posts here (it checks the origin itself: CORS for the realm's
    # sites), the invite's page makes the account; a limited or banned account's page, and its words to the administrators
    $r->post('/invites/send')->to('invites#send_invite');
    $r->get('/invite/:token')->to('invites#invite_form');
    $r->under('/invite/:token')->to('main#same_origin')->post('/')->to('invites#invite_accept');
    $r->get('/standing')->to('invites#standing_page');
    $r->under('/standing')->to('main#same_origin')->post('/write')->to('invites#standing_write');
    # the account page and its actions: signed in, and the POSTs from a page of ours
    my $me = $r->under('/account')->to('main#signed_in');
    $me->get('/')->to('main#account');
    $me->get('/api')->to('main#account_api');
    my $act = $me->under('/')->to('main#same_origin');
    $act->post('/password')->to('main#password');
    $act->post('/block')->to('main#address_block');
    $act->post('/unblock')->to('main#address_unblock');
    $act->post('/blocklink')->to('main#blocklink_toggle');
    $act->post('/sessions/clear')->to('main#sessions_clear');
    $act->post('/recovery')->to('main#recovery_set');
    $act->post('/tokens/revoke')->to('main#token_revoke');
    $act->post('/app-passwords/create')->to('main#app_password_create');
    $act->post('/app-passwords/rename')->to('main#app_password_rename');
    $act->post('/app-passwords/revoke')->to('main#app_password_revoke');
    $act->post('/app-passwords/require')->to('main#app_passwords_require');
    $act->post('/apps/revoke')->to('main#app_revoke');
    $act->post('/invites/revoke')->to('invites#invite_revoke');
    $act->post('/second-factor/totp')->to('main#totp_enrol');
    $act->post('/second-factor/confirm')->to('main#totp_confirm');
    $act->post('/second-factor/off')->to('main#totp_off');
    $act->post('/second-factor/mail/on')->to('main#mail_factor_on');
    $act->post('/second-factor/mail/off')->to('main#mail_factor_off');
    $act->post('/second-factor/send')->to('main#account_send_code');
    $act->post('/second-factor/recovery-codes')->to('main#recovery_codes_new');
    $act->post('/recovery/confirm')->to('main#recovery_confirm_mail');
    $act->post('/browsers/forget')->to('main#browser_forget');
    $act->post('/lock')->to('main#account_lock');
    $me->get('/suggest')->to('main#account_suggest');      # the account's own addresses for the Block/Unblock box
    # BEGIN pim-contacts-identities: Your identities (the webmail's From lines) and AI approvals, each a page of its own
    $me->get('/identities')->to('main#account_identities');
    $me->get('/identities/:id' => [ id => qr/\d{1,10}/ ])->to('main#account_identity');
    $act->post('/identities/add')->to('main#identity_add');
    $act->post('/identities/:id' => [ id => qr/\d{1,10}/ ])->to('main#identity_save');
    $act->post('/identities/:id/remove' => [ id => qr/\d{1,10}/ ])->to('main#identity_remove');
    $me->get('/ai')->to('main#account_ai');
    $act->post('/ai/agree')->to('main#ai_agree');
    $act->post('/ai/withdraw')->to('main#ai_withdraw');
    # END pim-contacts-identities
    # the second factor at the sign-in (no session yet: the attempt cookie names the challenge), the approve page the mail links
    # to, the recovery address's confirmation page
    $r->get('/login/second-factor')->to('main#login_factor_form');
    $r->get('/login/second-factor/status')->to('main#login_factor_status');
    my $lf = $r->under('/login/second-factor')->to('main#same_origin');
    $lf->post('/')->to('main#login_factor');
    $lf->post('/send')->to('main#login_factor_send');
    $r->get('/approve/:token')->to('main#approve_form');
    $r->under('/approve/:token')->to('main#same_origin')->post('/')->to('main#approve');
    $r->get('/confirm/:token')->to('main#confirm_form');
    $r->under('/confirm/:token')->to('main#same_origin')->post('/')->to('main#confirm');
    # the admin page's step-up: the code form, the code (from a page of ours), a mailed code, the poll
    $r->get('/second-factor')->to('main#second_factor_form');
    $r->get('/second-factor/status')->to('main#second_factor_status');
    my $sfr = $r->under('/second-factor')->to('main#same_origin');
    $sfr->post('/')->to('main#second_factor');
    $sfr->post('/send')->to('main#second_factor_send');
    # the click-to-block link from a mail: GET only shows, POST (from a page of ours) blocks
    $r->get('/block/:token')->to('main#block_form');
    # OAuth2 for the realm's own apps that cannot ride the cookie (Roundcube): code, token, who, is-it-live -- and OAuth 2.1
    # for apps and AI clients (Hearth::Login::OAuth; docs/login.md "Apps and AI clients"): the metadata documents, the
    # registration, the consent page's answer (from a page of ours), the revocation
    $r->get('/oauth/authorize')->to('main#oauth_authorize');
    $r->under('/oauth/authorize')->to('main#same_origin')->post('/')->to('main#oauth_consent');
    $r->post('/oauth/token')->to('main#oauth_token');
    $r->post('/oauth/register')->to('main#oauth_register');
    $r->post('/oauth/revoke')->to('main#oauth_revoke');
    $r->get('/oauth/userinfo')->to('main#oauth_userinfo');
    $r->any([qw(GET POST)] => '/oauth/introspect')->to('main#oauth_introspect');
    $r->get('/.well-known/oauth-authorization-server')->to('main#oauth_metadata');
    $r->get('/.well-known/openid-configuration')->to('main#oauth_metadata');
    # ---- app connect ----
    $r->get('/app/connect')->to('main#app_connect');
    $r->get('/app/qr')->to('main#app_qr');
    $r->get('/.well-known/assetlinks.json')->to('main#assetlinks');
    # ---- end app connect ----
    my $blk = $r->under('/block/:token')->to('main#same_origin');
    $blk->post('/')->to('main#block');
    $blk->post('/unblock')->to('main#block_unblock');
    # the admin page (docs/login.md, "The admin page"): one shell with a menu at the left, for the admin role
    my $adm = $r->under('/admin')->to('main#admin_only');
    $adm->get('/')->to('main#admin');
    $adm->get('/fleet')->to('main#admin_fleet');
    $adm->get('/fleet.json')->to('main#admin_fleet_json');
    $adm->get('/accounts')->to('main#admin_accounts');
    $adm->get('/accounts/suggest')->to('main#admin_suggest');
    $adm->get('/accounts/show')->to('main#admin_account');
    $adm->get('/invite')->to('main#admin_invite_page');
    $adm->get('/features')->to('main#admin_features');
    $adm->get('/features/:name')->to('main#admin_feature');
    $adm->get('/limits')->to('main#admin_limits_page');
    $adm->get('/settings')->to('main#admin_settings');
    $adm->get('/domains')->to('domains#admin_domains');
    $adm->get('/domains/show')->to('domains#admin_domain');
    $adm->get('/domains/csv')->to('domains#admin_domains_csv');
    $adm->get('/domains/buy')->to('domains#admin_domain_buy_show');
    $adm->get('/activity')->to('main#admin_activity');
    $adm->get('/requests')->to('main#admin_requests');
    my $aact = $adm->under('/')->to('main#same_origin');
    $aact->post('/accounts')->to('main#admin_add');
    $aact->post('/accounts/status')->to('main#admin_status');
    $aact->post('/accounts/password')->to('main#admin_password');
    $aact->post('/accounts/role')->to('main#admin_role');
    $aact->post('/accounts/link')->to('main#admin_link');
    $aact->post('/accounts/invite')->to('main#admin_invite');
    $aact->post('/accounts/limit')->to('main#admin_limit');
    $aact->post('/accounts/vault')->to('main#admin_vault_grant');
    $aact->post('/accounts/vault/revoke')->to('main#admin_vault_revoke');
    $aact->post('/accounts/standing')->to('invites#admin_standing');
    $aact->post('/accounts/invites')->to('invites#admin_invites');
    $aact->post('/invites/settings')->to('invites#admin_invite_settings');
    $aact->post('/limits/sends')->to('invites#admin_send_settings');
    $aact->post('/accounts/send-limit')->to('invites#admin_send_limit');
    $aact->post('/accounts/delete')->to('main#admin_delete');
    $aact->post('/accounts/lock')->to('main#admin_lock');
    $aact->post('/accounts/unlock')->to('main#admin_unlock');
    $aact->post('/unlock-requests')->to('main#admin_unlock_answer');
    $aact->post('/settings/second-factor')->to('main#admin_settings_second_factor');
    $aact->post('/domains/check')->to('domains#admin_domain_check');
    $aact->post('/domains/add')->to('domains#admin_domain_add');
    $aact->post('/domains/assign')->to('domains#admin_domain_assign');
    $aact->post('/domains/glue')->to('domains#admin_domain_glue');
    $aact->post('/domains/remove')->to('domains#admin_domain_remove');
    $aact->post('/domains/restore')->to('domains#admin_domain_restore');
    $aact->post('/domains/buy')->to('domains#admin_domain_buy');
    $aact->post('/settings/domains-buy')->to('main#admin_settings_domains_buy');
    $aact->post('/settings/security')->to('main#admin_settings_security');
    $aact->post('/requests')->to('main#admin_request_add');
    $aact->post('/requests/cancel')->to('main#admin_request_cancel');
    # the words templates need: a stamp (unix seconds, or a database string) as "2026-12-23 10:40", a status in words
    # the realm's sign-in security settings and the shortest password, for every controller and template (Hearth::Identity::Security)
    $self->helper(security     => sub ($c) { Hearth::Login::App::Controller::Main::security($c) });
    $self->helper(password_min => sub ($c) { Hearth::Login::App::Controller::Main::password_policy($c)->{min} });
    $self->helper(when_text   => sub ($c, $x) { Hearth::Login::App::Controller::Main::when_text($x) });
    $self->helper(ago_text    => sub ($c, $x) { Hearth::Login::App::Controller::Main::ago_text($x) });
    $self->helper(status_word => sub ($c, $x) { Hearth::Login::App::Controller::Main::status_word($x) });
}

sub _random ($n) {
    my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9);
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, $n or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $c[ ord($_) % @c ] } split //, $bytes;
}

package Hearth::Login::App::Controller::Main;
use Mojo::Base 'Mojolicious::Controller', -signatures;
use Mojo::Util ();
use Mojo::URL;
use Hearth;
use Hearth::Identity::Password;
# the second factor's two cookies (identity 013): a browser the person trusted for 30 days, and a sign-in waiting for its factor
use constant BROWSER_COOKIE => 'hearth_browser';
use constant ATTEMPT_COOKIE => 'hearth_attempt';
# ...and its words
use constant NEED_FACTOR    => 'The admin page needs a second factor: set up an authenticator app (or the code by mail) here first.';
use constant CODE_WRONG     => 'That code is not right. Enter the six digits the app shows now, the ten from the mail, or a recovery code.';
use constant CODE_THROTTLED => 'Too many wrong codes. Wait ten minutes and try again.';
use constant CODE_BROKEN    => 'The second factor could not be checked on this node; its log says why.';
# the enrolment-only session (identity 014): the account must have a factor, the grace has run, it has none
use constant LIMITED_NOTICE => 'Your sign-in is limited to setting up a second factor: set up an authenticator app or the code by mail here, and you are through.';
use constant LIMITED_JSON   => 'this sign-in may only set up a second factor';
# a banned account (docs/invites.md): signed in, it sees one page -- /standing, why and a box to write to the administrators
use constant BANNED_JSON    => 'this account is banned';
sub banned ($s) { return ($s && ($s->{standing} // '') eq 'banned') ? 1 : 0 }
# an app's token (OAuth 2.1, kind app): good at the realm's sites through /auth, never at the account's own doors on this site --
# the account page and the admin page are the person's (as the API's not_for_apps says for the auth group)
use constant APP_TOKEN_REFUSED => 'an app\'s token may not use the account page or the admin page: they are the person\'s, in a browser or with hearth-cli';
sub app_token ($s) { return ($s && $s->{api_token} && ($s->{kind} // '') eq 'app') ? 1 : 0 }

sub healthz ($c) {
    my $db = eval { $c->app->store->count_sessions; 'ok' } // 'error';
    $c->res->headers->cache_control('no-store');
    $c->render(json => { ok => ($db eq 'ok' ? \1 : \0), hearthd => $Hearth::VERSION, db => $db }, status => ($db eq 'ok' ? 200 : 503));
}

sub index ($c) {
    my $s = $c->current or return $c->redirect_to('/login');
    return $c->redirect_to('/standing') if banned($s);
    return $c->redirect_to('/account');
}

# ---- the account page ---------------------------------------------------------------

# under('/account'): a session, or off to the form (and back here afterwards); an API token of scope read may not POST
sub signed_in ($c) {
    my $s = $c->current;
    if ($s) {
        if (banned($s)) { $c->redirect_to('/standing'); return undef }
        # else an app could set its own recovery address and reset the password (security review 2026-12-30, #1)
        if (app_token($s)) { $c->render(json => { error => APP_TOKEN_REFUSED }, status => 403); return undef }
        return 1 unless Hearth::App::token_may_only_read($c, $s);
        $c->render(json => { error => Hearth::App::READ_ONLY_TOKEN }, status => 403);
        return undef;
    }
    $c->redirect_to('/login?next=' . Mojo::Util::url_escape($c->req->url->path->to_string));
    return undef;
}

# the POSTs under /account must come from a page under base_domain
sub same_origin ($c) {
    my $src = $c->req->headers->origin // $c->req->headers->referrer // '';
    my ($host) = $src =~ m{^https?://([^/:]+)} ? lc $1 : ('');
    my $bd = $c->app->base_domain;
    return 1 if length $host && ($host eq $bd || $host =~ /\.\Q$bd\E$/ || $host eq lc($c->req->url->to_abs->host // ''));
    $c->render(text => "This request did not come from a page of $bd.\n", status => 403);
    return undef;
}

sub account ($c, %o) {
    my $s = $c->current;
    my $store = $c->app->store;
    my %d = $c->account_data;
    # the second factor (identity 011): the enrolled app, or a pending enrolment with its key for the QR; the last step-ups
    my $sf = $c->factor_of($s->{account_id});
    my $pending = ($sf && !$sf->{confirmed}) ? eval { $store->pending_totp($s->{account_id}) } : undef;
    my $otpauth = defined $pending ? Hearth::Identity::TOTP::otpauth($pending, $s->{email}, $c->app->base_domain) : undef;
    # the mail factor (identity 013): on or off, the recovery address and whether it is confirmed and outside the realm, the
    # trusted browsers (this one marked), a code mailed for this session; the last step-ups
    my $mf = $c->mail_factor_of($s->{account_id});
    my $rec = eval { $store->recovery_address($s->{account_id}) };
    my $in_suite = $rec ? Hearth::Identity::Store::in_suite($rec->{address}, $c->app->mail_domains) : 0;
    my $mine = Hearth::Identity::Store::browser_handle($c->cookie(BROWSER_COOKIE));
    my @browsers = map { +{ %$_, mine => (defined $mine && $_->{id} eq $mine) ? 1 : 0 } } eval { $store->trusted_browsers_of($s->{account_id}) };
    my $ch = eval { $store->challenge_of_session($s->{session_id}) };
    my $any = (($sf && $sf->{confirmed}) || $mf) ? 1 : 0;
    # the requirement's clock (identity 014): the grace left, or run -- this session may be the enrolment-only kind
    my $grace = Hearth::Identity::Store::second_factor_grace($s, $c->app->second_factor_grace_days);
    my @step_ups = $any ? map { audit_row($_) } eval { $store->step_ups($s->{email}, 5) } : ();
    # the Tokens block says what the identity 011 migration did to a personal token of scope admin, while that row is recent
    my @revoked_admin = grep { ($_->{detail}{reason} // '') =~ /admin token/ } map { audit_row($_) } eval { $store->audit_rows(email => $s->{email}, event => 'token.revoked', limit => 20) };
    $c->stash(s => $s, own_domain => $c->own_domain, %d, notice => $o{notice} // $c->flash('notice'), error => $o{error} // $c->flash('error'),
              sf => $sf, pending_key => $pending, otpauth => $otpauth, qr => (defined $otpauth ? qr_data_uri($otpauth) : undef),
              recovery_codes => $o{recovery_codes}, recovery_left => (($sf && $sf->{confirmed}) ? eval { $store->recovery_codes_left($s->{account_id}) } // 0 : 0),
              mf => $mf, rec => $rec, rec_in_suite => $in_suite, rec_masked => ($rec ? Hearth::Identity::Store::mask_address($rec->{address}) : ''), browsers => \@browsers,
              code_out => (($ch && $ch->{status} eq 'sent') ? $ch : undef), any_factor => $any, required => ($s->{second_factor_required} ? 1 : 0), grace => $grace, limited => ($s->{enrol_only} ? 1 : 0),
              step_ups => \@step_ups, admin_factor => ((is_admin($s) && $c->app->admin_second_factor) ? 1 : 0), revoked_admin => \@revoked_admin,
              connect => $c->connect_data($s->{email}),     # ---- app connect ---- the "Get the app" block (undef: off)
              new_app_password => $o{new_app_password},     # app passwords (identity 031): the one just made, shown once
              nav => $c->account_nav(\%d), nav_label => 'Your account', nav_anchors => 1);
    return $c->render('account', status => ($o{error} ? 400 : 200));
}

# what the account page's blocks and the bar at the left show: the masked addresses split into the delivering ones
# (an administrator's catch-all row is a domain, not an address) and the blocked ones, the domains, the sessions, the
# API's personal tokens (identity 010), and the click-to-block footer switch -- undef when the realm has no mail table
# for it; a row there = opted out
sub account_data ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    my @sessions = eval { $store->sessions_of($s->{account_id}) };
    my $tokens = eval { $store->personal_tokens_of($s->{account_id}) } // [];
    my $apps = eval { $store->consents_of($s->{account_id}) } // [];
    my $footer = Hearth::Identity::Account::footer_link(scalar eval { $c->app->blocklinks }, $s->{account_id});
    my @masked = $c->masked_addresses;
    my @delivering = grep { $_->{state} ne 'blocked' && !($_->{kind} eq 'catchall' && $_->{row}) } @masked;
    # standing, the score and the invites (identity 015, docs/invites.md): undef before the migration
    my $st = $c->app->standing;
    my $sum = ($st && $st->table_ok) ? eval { $st->summary($s->{account_id}) } : undef;
    my $inv = $sum ? (eval { $st->invites_of($s->{account_id}) } // []) : [];
    # app passwords (identity 031): the live ones, the rule on the main password, the devices one may be tied to; undef before 031
    my $app_pw;
    if ($c->app_passwords_ready) {
        my $pol = eval { Hearth::Identity::AppPasswords::policy($store, $s->{account_id}) } // { state => 'off' };
        $app_pw = { rows => [ eval { Hearth::Identity::AppPasswords::list($store, $s->{account_id}) } ], policy => $pol, words => Hearth::Identity::AppPasswords::policy_words($pol),
                    opted_in => (eval { Hearth::Identity::AppPasswords::opted_in($store, $s->{account_id}) } ? 1 : 0),
                    devices => [ eval { require Hearth::Identity::Devices; Hearth::Identity::Devices::ready($store) ? Hearth::Identity::Devices::list($store, $s->{account_id}) : () } ],
                    factor => (eval { $store->has_factor($s->{account_id}) } ? 1 : 0) };
    }
    return (delivering => \@delivering, blocked => [ blocked_rows(@masked) ], domains => [ $c->domains_of ], sessions => \@sessions, tokens => $tokens, apps => $apps, app_pw => $app_pw,
            blocklink => (defined $footer ? { on => $footer } : undef), standing_sum => $sum, invite_rows => $inv,
            space => $c->space_rows($s->{account_id}));
}
# the menu at the left: one item per block, with its count. On the account page itself the items are anchors and the first
# is marked -- the page's script moves the mark to the block chosen and opens it (the layout draws the menu from `nav`, as
# the admin pages'); on the API page they lead back to the account page's blocks and the API item is the one marked. The
# API item shows when the realm runs the api feature.
sub account_nav ($c, $d, $active = 'addresses') {
    my $to = sub ($id) { $active =~ /^(?:api|identities|ai)$/ ? "/account#$id" : "#$id" };     # from a page of its own, back to the account page's blocks
    my @nav = ((@{ $d->{space} // [] } ? { key => 'space', href => $to->('space'), label => 'Your space', badge => space_badge($d->{space}) } : ()),
               ($d->{standing_sum} ? ({ key => 'standing', href => $to->('standing'), label => 'Standing', badge => $d->{standing_sum}{score} },
                                       { key => 'invites', href => $to->('invites'), label => 'Invites', badge => ($d->{standing_sum}{invites}{unlimited} ? "\x{221e}" : $d->{standing_sum}{invites}{left}) }) : ()),
               { key => 'addresses',  href => $to->('addresses'),   label => 'Your addresses', badge => scalar @{ $d->{delivering} } },
               { key => 'blocked',    href => $to->('blocked'),     label => 'Blocked addresses', badge => scalar @{ $d->{blocked} } },
               { key => 'domains',    href => $to->('domains'),     label => 'Your domains', badge => scalar @{ $d->{domains} } },
               { key => 'block-one',  href => $to->('block-one'),   label => 'Block/Unblock an address' },
               ($d->{blocklink} ? { key => 'footer-link', href => $to->('footer-link'), label => 'The footer link in your mail' } : ()),
               { key => 'password',   href => $to->('password'),    label => 'Password' },
               { key => 'security',   href => $to->('security'),    label => 'Security' },
               { key => 'recovery',   href => $to->('recovery'),    label => 'Recovery address' },
               { key => 'sessions',   href => $to->('sessions'),    label => 'Sessions', badge => scalar @{ $d->{sessions} } },
               { key => 'tokens',     href => $to->('tokens'),      label => 'Tokens', badge => scalar @{ $d->{tokens} } },
               ($d->{app_pw} ? { key => 'app-passwords', href => $to->('app-passwords'), label => 'App passwords', badge => scalar @{ $d->{app_pw}{rows} } } : ()),
               { key => 'apps',       href => $to->('apps'),        label => 'Connected apps', badge => scalar @{ $d->{apps} // [] } },
               # ---- app connect ----
               ($c->app->app_settings->{enabled} ? { key => 'app', href => $to->('app'), label => 'Get the app' } : ()),
               # ---- end app connect ----
               # BEGIN pim-contacts-identities
               ($c->feature_in_suite('webmail') ? { key => 'identities', href => '/account/identities', label => 'Your identities' } : ()),
               { key => 'ai', href => '/account/ai', label => 'AI approvals' },
               # END pim-contacts-identities
               ($c->api_in_suite ? { key => 'api', href => '/account/api', label => 'API' } : ()));
    $_->{active} = $_->{key} eq $active ? 1 : 0 for @nav;
    return \@nav;
}

# the blocked ones among the masked addresses, newest block first (Hearth::Identity::Account)
sub blocked_rows (@masked) { return Hearth::Identity::Account::blocked_rows(@masked) }

# what a row of the block list says of its block: "blocked <when> from this message's link" (the link page, its own
# token), "... from a message's link", "... on the account page", "... by an administrator" (the cli), or '' when the
# row does not say (blocked before identity 008, or imported)
sub blocked_text ($b, $token = undef) {
    return '' unless defined $b->{blocked_at};
    my $via = $b->{blocked_via} // '';
    my $from = $via eq 'block_link' ? ((defined $token && defined $b->{blocked_link} && $b->{blocked_link} eq $token) ? " from this message's link" : " from a message's link")
             : $via eq 'page' ? ' on the account page' : $via eq 'cli' ? ' by an administrator' : '';
    return 'blocked ' . substr("$b->{blocked_at}", 0, 16) . $from;
}

# the domains whose mail reaches the account: its own domain and the catch-alls pointed at it (Hearth::Identity::Account)
sub domains_of ($c) {
    my $s = $c->current;
    return Hearth::Identity::Account::domains_of($c->app->store, $s->{account_id}, $c->own_domain);
}

# the signed-in account's own domain (ann@example.com: ann.example.com), or undef when its address is not
# under one of the mail domains (then no domain is served for it)
sub own_domain ($c) {
    my $s = $c->current or return undef;
    return Hearth::Identity::Account::own_domain($s->{email}, $c->app->mail_domains);
}

# The account's masked addresses for the page: its alias rows and the addresses the block links saw mail come to
# (Hearth::Identity::Account::masked_addresses, the same list the API gives): address, state (delivering | blocked),
# kind, when mail last came, and for a blocked one when and through what it was blocked
sub masked_addresses ($c) {
    my $s = $c->current;
    return Hearth::Identity::Account::masked_addresses($c->app->store, $s->{account_id}, own_domain => $c->own_domain, blocklinks => scalar eval { $c->app->blocklinks });
}

sub password ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    my ($cur, $new, $again) = map { $c->param($_) // '' } qw(current password password2);
    return $c->account(error => 'The current password is not right.') unless Hearth::Identity::Password::verify($cur, $store->password_hash($s->{account_id}));
    if (defined(my $why = $c->password_refusal($new, email => $s->{email}, name => $s->{display_name}))) { return $c->account(error => $why =~ s/^The password/The new password/r) }
    return $c->account(error => 'The two copies of the new password differ.') if $new ne $again;
    $store->set_password($s->{account_id}, Hearth::Identity::Password::hash($new));
    # "Also disconnect apps, revoke tokens and forget trusted browsers" (off by default): what a reset does, this session kept
    if (Hearth::Util::bool($c->param('revoke_all') // '')) {     # the box (ticked by default when the realm's revoke_all_default says so)
        my $n = $c->revoke_access($s->{account_id}, keep => $s->{session_id}, reason => 'change', via => 'page');
        $c->flash(notice => 'Password changed. ' . ucfirst(Hearth::Identity::Store::revoked_words($n)) . '.');
        return $c->redirect_to('/account');
    }
    $store->delete_other_sessions($s->{account_id}, $s->{session_id});
    # without the box: the personal tokens and app passwords made in the last 24 hours go too -- the time someone else with the
    # password could have made one; the long-standing ones stay (docs/login.md "What a new password ends")
    my $recent = $store->can('revoke_recent_credentials') ? $store->revoke_recent_credentials($s->{account_id}, hours => 24, via => 'page') : {};
    my @r = ((($recent->{tokens} // 0) ? "$recent->{tokens} personal API token" . ($recent->{tokens} == 1 ? '' : 's') : ()), (($recent->{app_passwords} // 0) ? "$recent->{app_passwords} app password" . ($recent->{app_passwords} == 1 ? '' : 's') : ()));
    $c->flash(notice => 'Password changed. Every other session was signed out' . (@r ? ', and ' . join(' and ', @r) . ' made in the last 24 hours ' . (@r == 1 && ($recent->{tokens} // 0) + ($recent->{app_passwords} // 0) == 1 ? 'was' : 'were') . ' revoked (tick the box to revoke every one)' : '') . '.');
    return $c->redirect_to('/account');
}

# Block one of your masked addresses: typed in, or one of the listed ones. An address at your own
# domain or one your catch-all took gets an exact row, paused; an alias of yours is paused. The store
# decides whose the address is (Hearth::Identity::Store::address_kind), the page only asks.
sub address_block ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    my $address = lc($c->param('address') // ''); $address =~ s/^\s+|\s+$//g;
    my $own = $c->own_domain;
    return $c->account(error => 'An address looks like ' . (defined $own ? "shop\@$own" : 'name@domain') . '.') unless $address =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    my $k = eval { $store->address_kind($s->{account_id}, $address, $c->app->mail_domains) };
    return $c->account(error => "$address is your own address; it cannot be blocked.") if $k && $k->{kind} eq 'primary';
    return $c->account(error => "$address is not one of your addresses" . (defined $own ? " (yours are anything\@$own)" : '') . '.') unless $k;
    if ($k->{alias} && !($k->{alias}{enabled} // 1)) { $c->flash(notice => "$address is blocked already: nothing to do."); return $c->redirect_to('/account') }
    eval { $store->block_alias($s->{account_id}, $address, via => 'page', domains => $c->app->mail_domains); 1 } or return $c->account(error => "$address could not be blocked: " . ($@ =~ s/\s+$//r));
    $c->flash(notice => "$address is blocked: mail to it is refused from now on.");
    return $c->redirect_to('/account');
}

# ...and let one through again
sub address_unblock ($c) {
    my $s = $c->current;
    my $address = lc($c->param('address') // ''); $address =~ s/^\s+|\s+$//g;
    my $n = eval { $c->app->store->unblock_alias($s->{account_id}, $address, via => 'page') };
    if (!$n) { $c->flash(notice => "$address is not blocked: nothing to do."); return $c->redirect_to('/account') }
    $c->flash(notice => "$address is unblocked: mail to it reaches you again.");
    return $c->redirect_to('/account');
}

# GET /account/suggest?q=  -> [ { address, blocked } ]: the account's own addresses (the delivering and the blocked ones the page
# lists) that contain the text, the ones starting with it first, ten at most, from two characters -- for the Block/Unblock box
sub account_suggest ($c) {
    $c->res->headers->cache_control('no-store');
    my $q = lc($c->param('q') // ''); $q =~ s/^\s+|\s+$//g;
    return $c->render(json => []) if length $q < 2;
    my @hit = sort { (CORE::index($b->{address}, $q) == 0) <=> (CORE::index($a->{address}, $q) == 0) || $a->{address} cmp $b->{address} } grep { CORE::index($_->{address}, $q) >= 0 } $c->masked_addresses;
    splice @hit, 10 if @hit > 10;
    return $c->render(json => [ map { { address => $_->{address}, blocked => ($_->{state} eq 'blocked' ? \1 : \0) } } @hit ]);
}

# the click-to-block link in your incoming mail: on (the default) or off for your account
sub blocklink_toggle ($c) {
    my $s = $c->current;
    my $want = ($c->param('on') // '') eq '1' ? 1 : 0;
    eval { Hearth::Identity::Account::set_footer_link($c->app->store, scalar eval { $c->app->blocklinks }, $s->{account_id}, $want); 1 } or return $c->account(error => Hearth::Util::errmsg($@));
    $c->flash(notice => $want ? 'Block links are back in your incoming mail.' : 'Your incoming mail carries no block link now; addresses can still be blocked here.');
    return $c->redirect_to('/account');
}

# a new password's revocations (Hearth::Identity::Store::revoke_access): { sessions, tokens, apps, browsers }; a store without
# it (a fake in a test) ends the sessions alone, as before
sub revoke_access ($c, $id, %o) {
    my $store = $c->app->store;
    return $store->revoke_access($id, %o) if $store->can('revoke_access');
    return { sessions => $store->delete_other_sessions($id, $o{keep} // '') + 0, tokens => 0, apps => 0, browsers => 0 };
}

sub sessions_clear ($c) {
    my $s = $c->current;
    my $n = $c->app->store->delete_other_sessions($s->{account_id}, $s->{session_id});
    $c->flash(notice => $n ? "Signed out of $n other session" . ($n == 1 ? '' : 's') . '.' : 'No other sessions.');
    return $c->redirect_to('/account');
}

# the recovery address (identity 010): another address of the person's that a forgot-password link may go to, instead
# of the mailbox here they may be locked out of; an empty box clears it. The store checks the shape and refuses the
# account's own address.
sub recovery_set ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    my $email = $c->param('recovery_email') // '';
    my $cur = eval { $store->recovery_address($s->{account_id}) };
    return $c->redirect_to('/account#recovery') if defined $cur && lc($email =~ s/^\s+|\s+$//gr) eq lc $cur->{address};     # unchanged: nothing to do, the confirmation stays
    # with a factor enrolled the change needs a current code: the recovery address is where the mail factor's codes go
    if ($c->any_factor($s->{account_id})) {
        return $c->account(error => CODE_THROTTLED) if $c->code_throttled($s);
        my $how = $c->code_ok($s, $c->param('code') // '');
        return $c->account(error => CODE_BROKEN) if $how && $how eq 'error';
        unless ($how) { $c->code_wrong($s); return $c->account(error => 'Changing the recovery address needs a current code: the app\'s six digits, a mailed code, or a recovery code.') }
    }
    # without a factor a new address needs the current password: a reset link goes there, so whoever holds a session or a
    # token must not be able to point it elsewhere and reset the password with it (security review 2026-12-30, #1);
    # clearing it (the links go to the mailbox here again) needs nothing
    elsif ($email =~ /\S/) {
        return $c->account(error => 'Changing the recovery address needs your current password.')
            unless Hearth::Identity::Password::verify($c->param('current') // '', $store->password_hash($s->{account_id}));
    }
    eval { $store->set_recovery_email($s->{account_id}, $email); 1 } or return $c->account(error => ucfirst($@ =~ s/\s+$//r) . '.');
    my $set = $email =~ /\S/ ? 1 : 0;
    my $notice = $set ? 'Recovery address saved. Confirm it (the link mailed to it): a forgot-password link goes there once it is confirmed' . ($c->any_factor($s->{account_id}) ? '' : ' and has stood ' . Hearth::Identity::Store::RECOVERY_SETTLE_DAYS . ' days -- until then, to your mailbox here') . '; confirmed, it can be a second factor.' : 'Recovery address cleared: a forgot-password link goes to your mailbox here.';
    $notice .= ' The mail factor is off: it was bound to the old address.' if $cur && $c->mail_factor_was($s);
    # the mailbox here hears of it, in case someone else did this with the password: the security notice (identity 030, queued by
    # the store, mailed to the old address too), else -- a database before 030 -- a mail at once
    unless (Hearth::Security::Notice::ready($store)) {
        eval { $c->app->mailer->send(to => $s->{email}, Hearth::Identity::FactorMail::recovery_changed(bd => $c->app->base_domain, email => $s->{email}, address => ($set ? lc($email =~ s/^\s+|\s+$//gr) : undef))); 1 }
            or $c->app->log->warn("the recovery-address notice to $s->{email} could not be sent: " . Hearth::Util::errmsg($@));
    }
    # the confirmation mail goes out at once when an address was set
    if ($set) {
        my $sent = eval { $c->send_confirmation($s) };
        $notice .= $sent ? ' A confirmation mail is on its way to it.' : ' The confirmation mail could not be sent: ' . Hearth::Util::errmsg($@);
    }
    $c->flash(notice => $notice);
    return $c->redirect_to('/account#recovery');
}
# did the account have the mail factor before the recovery address changed (the store removed it): the audit's last word
sub mail_factor_was ($c, $s) { my ($last) = eval { $c->app->store->audit_rows(email => $s->{email}, event => 'second_factor.removed', limit => 1) }; return $last && ($last->{details} // '') =~ /"reason":"the recovery address changed"/ ? 1 : 0 }
# POST /account/recovery/confirm: the confirmation link, mailed to the recovery address
sub recovery_confirm_mail ($c) {
    my $s = $c->current;
    my $rec = eval { $c->app->store->recovery_address($s->{account_id}) } or return $c->account(error => 'No recovery address is set.');
    return $c->account(notice => "$rec->{address} is confirmed already.") if $rec->{confirmed};
    eval { $c->send_confirmation($s); 1 } or return $c->account(error => 'The confirmation mail could not be sent: ' . Hearth::Util::errmsg($@));
    $c->flash(notice => "A confirmation mail is on its way to $rec->{address}: open its link and press Confirm. The link works once, for a day.");
    return $c->redirect_to('/account#recovery');
}
# the confirmation mail to the recovery address: a one-time link to /confirm/<token>; dies with the reason
sub send_confirmation ($c, $s) {
    my $store = $c->app->store;
    my $rec = $store->recovery_address($s->{account_id}) or die "no recovery address is set\n";
    my $raw = $store->recovery_confirm_token($s->{account_id});
    $c->app->mailer->send(to => $rec->{address}, Hearth::Identity::FactorMail::confirm_mail(bd => $c->app->base_domain, email => $s->{email}, link => $c->link_base . "/confirm/$raw", hours => 24));
    return 1;
}

# one of the account's personal API tokens, revoked by its handle (docs/api.md: the API mints them, this page lists
# and revokes); an unknown handle is a plain notice, not an error
sub token_revoke ($c) {
    my $s = $c->current;
    my $ok = eval { $c->app->store->revoke_personal_token($s->{account_id}, $c->param('id') // '') };
    $c->flash(notice => $ok ? 'The token is revoked: whatever held it is out of the API now.' : 'No such token of yours: nothing to do.');
    return $c->redirect_to('/account');
}

# ---- app passwords (identity 031; docs/login.md "App passwords"; Hearth::Identity::AppPasswords) -----------------------------
sub app_passwords_ready ($c) { my $st = $c->app->store; return ($st->can('dbh') && eval { require Hearth::Identity::AppPasswords; Hearth::Identity::AppPasswords::ready($st) }) ? 1 : 0 }
use constant APP_PW_NOT_READY => 'App passwords are not in the realm\'s database yet: an administrator runs sudo hearth apply on an identity node.';
# a fresh code from the second factor when the account has one, its current password (`current`) when it has none -- a
# session alone makes no app password (the review of 2026-12-31, S1b): undef when it may go on, else the page's error words
sub app_pw_code ($c, $s) {
    my $store = $c->app->store;
    unless (eval { $store->has_factor($s->{account_id}) }) {
        return undef if Hearth::Identity::Password::verify($c->param('current') // '', $store->password_hash($s->{account_id}));
        return 'That needs your current password.';
    }
    return CODE_THROTTLED if $c->code_throttled($s);
    my $code = $c->param('code') // '';
    return 'That needs a fresh code from your second factor: the app\'s six digits, ten from a mailed code, or a recovery code.' unless length($code =~ s/\s+//gr);
    my $how = $c->code_ok($s, $code);
    return CODE_BROKEN if $how && $how eq 'error';
    unless ($how) { $c->code_wrong($s); return CODE_WRONG }
    eval { $store->audit($s->{account_id}, 'step_up.confirmed', { purpose => 'app_passwords', method => $how, via => 'page', client => $c->tx->remote_address }) };
    return undef;
}
sub app_password_create ($c) {
    my $s = $c->current;
    return $c->account(error => APP_PW_NOT_READY) unless $c->app_passwords_ready;
    my $store = $c->app->store;
    my $name = $c->param('name') // '';
    return $c->account(error => 'Give the app password a name: the program or the device it is for.') unless length Hearth::Identity::AppPasswords::clean_name($name);
    my @sc = @{ $c->every_param('scopes') };
    return $c->account(error => 'Tick at least one service it may open.') unless @sc;
    my $scopes = eval { Hearth::Identity::AppPasswords::parse_scopes(\@sc) } or return $c->account(error => ucfirst(Hearth::Util::errmsg($@)) . '.');
    my $dev = $c->param('device') // '';
    if (defined(my $err = $c->app_pw_code($s))) { return $c->account(error => $err) }
    my $r = eval { Hearth::Identity::AppPasswords::create($store, $s->{account_id}, name => $name, scopes => $scopes, (length $dev ? (device => $dev) : ()), via => 'page', client => $c->tx->remote_address) }
        or return $c->account(error => ucfirst(Hearth::Util::errmsg($@) =~ s/\.?\s*$//r) . '.');
    $c->res->headers->cache_control('no-store');
    return $c->account(new_app_password => $r, notice => "The app password \"$r->{row}{name}\" is made. Copy it into the program now: it is not shown again.");
}
sub app_password_rename ($c) {
    my $s = $c->current;
    return $c->account(error => APP_PW_NOT_READY) unless $c->app_passwords_ready;
    my $r = eval { Hearth::Identity::AppPasswords::set_name($c->app->store, $s->{account_id}, $c->param('id') // '', $c->param('name') // '', via => 'page', client => $c->tx->remote_address) };
    return $c->account(error => ucfirst(Hearth::Util::errmsg($@) =~ s/\.?\s*$//r) . '.') if $@;
    $c->flash(notice => $r ? 'Renamed.' : 'No such app password of yours: nothing to do.');
    return $c->redirect_to('/account#app-passwords');
}
sub app_password_revoke ($c) {
    my $s = $c->current;
    return $c->account(error => APP_PW_NOT_READY) unless $c->app_passwords_ready;
    my $r = eval { Hearth::Identity::AppPasswords::revoke($c->app->store, $s->{account_id}, $c->param('id') // '', via => 'page', client => $c->tx->remote_address) };
    $c->flash(notice => $r ? "The app password \"$r->{name}\" is revoked: the program that held it is refused from now on." : 'No such app password of yours: nothing to do.');
    return $c->redirect_to('/account#app-passwords');
}
sub app_passwords_require ($c) {
    my $s = $c->current;
    return $c->account(error => APP_PW_NOT_READY) unless $c->app_passwords_ready;
    my $on = ($c->param('on') // '') eq '1' ? 1 : 0;
    if (defined(my $err = $c->app_pw_code($s))) { return $c->account(error => $err) }
    my $p = eval { Hearth::Identity::AppPasswords::set_opt_in($c->app->store, $s->{account_id}, $on, via => 'page', client => $c->tx->remote_address) }
        or return $c->account(error => ucfirst(Hearth::Util::errmsg($@) =~ s/\.?\s*$//r) . '.');
    $c->flash(notice => Hearth::Identity::AppPasswords::policy_words($p));
    return $c->redirect_to('/account#app-passwords');
}

# an app the account let in through OAuth (docs/login.md "Apps and AI clients"), disconnected: its consent and every token
# of its for this account go; an unknown client id is a plain notice
sub app_revoke ($c) {
    my $s = $c->current;
    my $id = $c->param('client_id') // '';
    my $ok = $id =~ /^[A-Za-z0-9_.-]{1,128}$/ ? eval { $c->app->store->revoke_consent($s->{account_id}, $id, via => 'page') } : 0;
    $c->flash(notice => $ok ? 'The app is disconnected: whatever it held of your account is out now. It will ask again if you use it.' : 'No such connected app: nothing to do.');
    return $c->redirect_to('/account#apps');
}

# ---- the second factor (docs/login.md, "The second factor") ----------------------------------------------------
#
# An authenticator app (TOTP) enrolled from the account page's Security block, with ten recovery codes shown once;
# the identity store does the arithmetic and keeps the rows. An administrator's session proves it once an hour for
# the admin page: admin_only sends a stale session to /second-factor and back. The wrong-code throttle is the store's
# count of second_factor.failed rows (five in ten minutes), as the sign-in's is.


# the account's factor, or undef -- a store that cannot say (the tables not there yet) counts as none enrolled
sub factor_of ($c, $id) { return scalar eval { $c->app->store->second_factor_of($id) } }
# has the session proved the factor within the hour
sub stepped_up ($s) { return Hearth::Identity::Store::step_up_live($s) }
# too many wrong codes for the account lately: refuse before looking at this one (and say so in the journal)
sub code_throttled ($c, $s) {
    return 0 if (eval { $c->app->store->second_factor_tries($s->{account_id}, 10) } // 0) < Hearth::Identity::Store::SECOND_FACTOR_TRIES;
    $c->app->log->warn('second-factor code refused for ' . Hearth::Util::one_line($s->{email}) . ' from ' . $c->tx->remote_address . ': too many wrong codes');
    $c->res->headers->header('Retry-After' => 600);
    return 1;
}
# a wrong code: the audit row the throttle counts, and a journal line
sub code_wrong ($c, $s) {
    eval { $c->app->store->second_factor_failed($s->{account_id}, client => $c->tx->remote_address, via => 'page') };
    $c->app->log->warn('second-factor code wrong for ' . Hearth::Util::one_line($s->{email}) . ' from ' . $c->tx->remote_address);
    return 1;
}
# the QR the authenticator app scans, as a PNG data URI -- when Imager::QRCode is installed (libimager-qrcode-perl, which
# the login feature installs); undef otherwise, and the key in letters with the otpauth link stand alone
sub qr_data_uri ($text) {
    return undef unless eval { require Imager::QRCode; 1 };
    my $img = eval { Imager::QRCode->new(size => 5, margin => 2, level => 'M', casesensitive => 1, lightcolor => Imager::Color->new(255, 255, 255), darkcolor => Imager::Color->new(0, 0, 0))->plot($text) } or return undef;
    my $png = '';
    $img->write(data => \$png, type => 'png') or return undef;
    return 'data:image/png;base64,' . Mojo::Util::b64_encode($png, '');
}

# GET /second-factor: the code form, for a signed-in account with a confirmed factor (one without is sent to enrol): the
# app's code or a recovery code, and with the mail factor a Send button -- while a code is out the page says so and polls
sub second_factor_form ($c, %o) {
    my $s = $c->current or return $c->redirect_to('/login?next=' . Mojo::Util::url_escape($c->req->url->to_string));
    my $f = $c->factor_of($s->{account_id});
    my $mf = $c->mail_factor_of($s->{account_id});
    unless (($f && $f->{confirmed}) || $mf) { $c->flash(notice => NEED_FACTOR); return $c->redirect_to('/account#security') }
    my $ch = $mf ? eval { $c->app->store->challenge_of_session($s->{session_id}) } : undef;
    $c->res->headers->cache_control('no-store');
    $c->stash(s => $s, next => $c->param('next') // '', error => $o{error}, notice => $o{notice} // $c->flash('notice'), totp => (($f && $f->{confirmed}) ? 1 : 0), mf => $mf,
              mf_masked => ($mf ? Hearth::Identity::Store::mask_address($mf->{address}) : ''), code_out => (($ch && $ch->{status} eq 'sent') ? $ch : undef), approved => (($ch && $ch->{status} eq 'approved') ? 1 : 0),
              mode => 'step-up', action => '/second-factor', status_url => '/second-factor/status', send_action => '/second-factor/send');
    return $c->render('second_factor', status => $o{status} // 200);
}
# POST /second-factor: the code (six digits: the app; ten: the mailed code; else a recovery code), or approved=1 once the
# mail's Approve button did it; right, and the session's proof is now, back to next (a page under /admin)
sub second_factor ($c) {
    my $s = $c->current or return $c->redirect_to('/login?next=%2Fsecond-factor');
    my $store = $c->app->store;
    my $how;
    if ($c->param('approved')) {
        my $ch = eval { $store->challenge_of_session($s->{session_id}) };
        return $c->second_factor_form(error => 'Not approved yet: press Approve in the mail, or type the code from it.', status => 409) unless $ch && $ch->{status} eq 'approved' && eval { $store->complete_challenge($ch->{challenge_id}) };
        $how = 'mail';
    }
    else {
        return $c->second_factor_form(error => CODE_THROTTLED, status => 429) if $c->code_throttled($s);
        $how = $c->code_ok($s, $c->param('code') // '');
        return $c->second_factor_form(error => CODE_BROKEN, status => 500) if $how && $how eq 'error';
        unless ($how) { $c->code_wrong($s); return $c->second_factor_form(error => CODE_WRONG, status => 401) }
    }
    $store->admin_step_up($s->{account_id}, $s->{session_id}, token => 0, method => $how, via => 'page', client => $c->tx->remote_address);
    return $c->redirect_to(_admin_next($c->param('next')));
}
# POST /second-factor/send: a code to the recovery address for this session, then the form again (which polls)
sub second_factor_send ($c) {
    my $s = $c->current or return $c->redirect_to('/login?next=%2Fsecond-factor');
    $c->mail_factor_of($s->{account_id}) or return $c->second_factor_form(error => 'The mail factor is not on for your account.', status => 400);
    my $m = eval { $c->mail_code_to_session($s, next => _admin_next($c->param('next'))) } or return $c->second_factor_form(error => ucfirst(Hearth::Util::errmsg($@)) . '.', status => 429);
    $c->flash(notice => 'A code is on its way to ' . Hearth::Identity::Store::mask_address($m->{to}) . '. Type it here, or press Approve in the mail: this page continues by itself.');
    return $c->redirect_to('/second-factor?next=' . Mojo::Util::url_escape($c->param('next') // ''));
}
# GET /second-factor/status: the session's challenge, for the page's poll
sub second_factor_status ($c) {
    $c->res->headers->cache_control('no-store');
    my $s = $c->current or return $c->render(json => { status => 'none' }, status => 401);
    my $ch = eval { $c->app->store->challenge_of_session($s->{session_id}) };
    return $c->render(json => { status => $ch ? $ch->{status} : 'none' });
}

# ---- the second factor at the sign-in: the challenge page, the approve page, the confirmation page ------------------------

# the sign-in attempt the cookie names, alive and not spent: the challenge row, or undef (the cookie is then dropped)
sub attempt ($c) {
    my $raw = $c->cookie(ATTEMPT_COOKIE) or return undef;
    my $ch = eval { $c->app->store->challenge_by_attempt($raw) };
    return $ch if $ch && $ch->{kind} eq 'login' && $ch->{status} =~ /^(?:open|sent|approved)$/;
    $c->cookie(ATTEMPT_COOKIE() => '', { %{ $c->_cookie_opts }, expires => 1 });
    return undef;
}
# the account of an attempt (its row is read fresh: a suspension in between counts)
sub attempt_account ($c, $ch) { my $a = eval { $c->app->store->find_by_id($ch->{account_id}) }; return ($a && $a->{status} eq 'active') ? $a : undef }
# GET /login/second-factor
sub login_factor_form ($c, %o) {
    my $ch = $c->attempt or do { $c->flash(notice => 'That sign-in has run out: sign in again.'); return $c->redirect_to('/login') };
    my $a = $c->attempt_account($ch) or return $c->redirect_to('/login');
    my $f = $c->factor_of($a->{account_id});
    my $mf = $c->mail_factor_of($a->{account_id});
    $c->res->headers->cache_control('no-store');
    $c->stash(s => { email => $a->{email} }, next => '', error => $o{error}, notice => $o{notice} // $c->flash('notice'), totp => (($f && $f->{confirmed}) ? 1 : 0), mf => $mf,
              mf_masked => ($mf ? Hearth::Identity::Store::mask_address($mf->{address}) : ''), code_out => ($ch->{status} eq 'sent' ? $ch : undef), approved => ($ch->{status} eq 'approved' ? 1 : 0),
              mode => 'login', action => '/login/second-factor', status_url => '/login/second-factor/status', send_action => '/login/second-factor/send');
    return $c->render('second_factor', status => $o{status} // 200);
}
# POST /login/second-factor: the code or the approval, then the session; cancel=1 drops the attempt
sub login_factor ($c) {
    my $store = $c->app->store;
    my $ch = $c->attempt or do { $c->flash(notice => 'That sign-in has run out: sign in again.'); return $c->redirect_to('/login') };
    if ($c->param('cancel')) { eval { $store->cancel_challenge($ch->{challenge_id}) }; $c->cookie(ATTEMPT_COOKIE() => '', { %{ $c->_cookie_opts }, expires => 1 }); return $c->redirect_to('/login') }
    my $a = $c->attempt_account($ch) or return $c->redirect_to('/login');
    my $how;
    if ($c->param('approved')) {
        return $c->login_factor_form(error => 'Not approved yet: press Approve in the mail, or type the code from it.', status => 409) unless $ch->{status} eq 'approved';
        $how = 'mail';
    }
    else {
        my $pseudo = { account_id => $a->{account_id}, email => $a->{email} };
        return $c->login_factor_form(error => CODE_THROTTLED, status => 429) if $c->code_throttled($pseudo);
        my $digits = Hearth::Identity::TOTP::normalize($c->param('code') // '');
        if ($digits =~ /^\d{10}$/) {
            $how = ($ch->{status} eq 'sent' && eval { $store->check_mail_code($ch->{challenge_id}, $digits) }) ? 'mail' : undef;
        }
        else {
            $how = eval { $store->second_factor_ok($a->{account_id}, $c->param('code') // '', via => 'page') };
            if (my $e = $@) { $c->app->log->error('second factor: ' . Hearth::Util::errmsg($e)); return $c->login_factor_form(error => CODE_BROKEN, status => 500) }
        }
        unless ($how) { $c->code_wrong($pseudo); return $c->login_factor_form(error => CODE_WRONG, status => 401) }
    }
    # the mailed code's challenge is approved by the check; the others approve it here, so one completion spends it
    eval { $store->mark_challenge_approved($ch->{challenge_id}, $how) } if $how ne 'mail';
    eval { $store->complete_challenge($ch->{challenge_id}) };
    $c->cookie(ATTEMPT_COOKIE() => '', { %{ $c->_cookie_opts }, expires => 1 });
    $c->trust_this_browser($a) if $c->param('trust');
    return $c->start_session($a, $ch->{next_path}, factor => $how, proved => 1);
}
# POST /login/second-factor/send
sub login_factor_send ($c) {
    my $ch = $c->attempt or do { $c->flash(notice => 'That sign-in has run out: sign in again.'); return $c->redirect_to('/login') };
    my $a = $c->attempt_account($ch) or return $c->redirect_to('/login');
    $c->mail_factor_of($a->{account_id}) or return $c->login_factor_form(error => 'The mail factor is not on for this account.', status => 400);
    my $m = eval { $c->mail_challenge($ch->{challenge_id}, $a->{email}, 'login') } or return $c->login_factor_form(error => ucfirst(Hearth::Util::errmsg($@)) . '.', status => 429);
    $c->flash(notice => 'A code is on its way to ' . Hearth::Identity::Store::mask_address($m->{to}) . '. Type it here, or press Approve in the mail: this page continues by itself.');
    return $c->redirect_to('/login/second-factor');
}
# GET /login/second-factor/status: the attempt's state, for the page's poll
sub login_factor_status ($c) {
    $c->res->headers->cache_control('no-store');
    my $raw = $c->cookie(ATTEMPT_COOKIE);
    my $ch = $raw ? eval { $c->app->store->challenge_by_attempt($raw) } : undef;
    return $c->render(json => { status => $ch ? $ch->{status} : 'none' });
}
# the session, once the password (and the factor, when there is one) checked: the cookie, and off to next -- or to the
# Security block when the account must have a factor and none is enrolled: within the grace a full session with a notice
# saying how long is left; past it (identity 014) an enrolment-only session, good for the account page and nothing else,
# until a factor is confirmed on it
sub start_session ($c, $a, $next, %o) {
    my $store = $c->app->store;
    # locked meanwhile (between the password and the second factor): nothing opens
    if ($store->can('lock_cols') && eval { Hearth::Identity::Lock::is_locked($store, $a->{account_id}) }) { return $c->locked_answer(scalar(eval { $store->find_by_id($a->{account_id}) }) // $a, $next) }
    $next = '/standing' if banned($a);     # a banned account (docs/invites.md) signs in to the page that says why, nothing else
    my $id = Hearth::Login::App::_random(48);
    my $grace = $c->any_factor($a->{account_id}) ? undef : Hearth::Identity::Store::second_factor_grace($a, $c->app->second_factor_grace_days);
    my $limited = ($grace && $grace->{over}) ? 1 : 0;
    $store->create_session(session_id => $id, account_id => $a->{account_id}, days => $c->app->session_days, client => $c->tx->remote_address, (defined $o{factor} ? (factor => $o{factor}) : ()), ($limited ? (enrol_only => 1) : ()));
    eval { $store->session_proved($id) } if $o{proved} && $store->can('session_proved');
    $c->cookie($c->app->cookie_name => $id, { %{ $c->_cookie_opts }, expires => time + $c->app->session_days * 86400 });
    if ($grace) {
        $c->app->log->info('sign-in of ' . Hearth::Util::one_line($a->{email}) . ' from ' . $c->tx->remote_address . ' limited to enrolling a second factor: the grace ended ' . when_text($grace->{ends_epoch})) if $limited;
        $c->flash(notice => $limited ? LIMITED_NOTICE
                          : $grace->{open} ? 'Your account must have a second factor: set up an authenticator app or the code by mail here.'
                          : 'Your account must have a second factor within ' . Hearth::Identity::Admin::days_word($grace->{days_left}) . ' (by ' . when_text($grace->{ends_epoch}) . '): set up an authenticator app or the code by mail here.');
        return $c->redirect_to('/account#security');
    }
    return $c->redirect_to($c->_safe_next($next));
}
# a factor was just confirmed on this session: an enrolment-only session is through (the same request)
sub session_through ($c, $s) {
    return 0 unless $s->{enrol_only} && $c->app->store->can('clear_enrol_only');
    eval { $c->app->store->clear_enrol_only($s->{session_id}) };
    return 1;
}
# the trusted browser the cookie names, for this account, or undef
sub trusted_browser_of ($c, $id) {
    my $raw = $c->cookie(BROWSER_COOKIE) or return undef;
    my $store = $c->app->store;
    return $store->can('trusted_browser') ? scalar eval { $store->trusted_browser($raw, $id) } : undef;
}
# the realm's sign-in security settings (Hearth::Identity::Security: identity.settings over features.login over the defaults),
# read once a request
sub security ($c) { return $c->stash->{'hearth.security'} //= Hearth::Identity::Security::current($c->app->store, $c->app->hearth) }
# what a password door asks: { min, weak } (the shortest password, whether easy ones are refused)
sub password_policy ($c) { my $v = eval { $c->security }; return $v ? { min => $v->{min_length}, weak => $v->{weak_check} } : { min => 10, weak => 1 } }
# a chosen password's refusal in the page's words, or undef: too short for the realm, or (when the check is on) too easy
sub password_refusal ($c, $pw, %who) {
    my $p = $c->password_policy;
    return "The password must be at least $p->{min} characters." if length($pw) < $p->{min};
    return $p->{weak} ? Hearth::Identity::Password::weak_words($pw, %who, realm => $c->app->base_domain) : undef;
}
# the throttle's count for this address and client (Hearth::Identity::Throttle::check: { client, account, by, minutes })
sub throttle ($c, $email, $client) {
    return Hearth::Identity::Throttle::check_realm($c->app->store, $c->app->hearth, $email, $client, settings => $c->security);
}
# the account-wide count is anyone's to trip (wrong guesses from many addresses): a browser the account's owner trusted (its
# cookie bound to that account) is let through it -- never through this client's own count. The password still has to be
# right (security review 2026-12-30, #6). $t is the throttle's answer; 1 when this browser may go on.
sub trusted_past_throttle ($c, $email, $client, $t = undef) {
    return 0 unless $c->cookie(BROWSER_COOKIE);
    my $store = $c->app->store;
    $t //= $c->throttle($email, $client);
    return 0 if ($t->{by} // '') eq 'client';
    my $a = $email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/ ? eval { $store->find($email) } : undef;
    return 0 unless $a && ($a->{status} // '') eq 'active';
    return $c->trusted_browser_of($a->{account_id}) ? 1 : 0;
}
# "Trust this browser for 30 days": a token of its own in a cookie, bound to the account
sub trust_this_browser ($c, $a) {
    my $raw = eval { $c->app->store->trust_browser($a->{account_id}, client => $c->tx->remote_address, user_agent => scalar $c->req->headers->user_agent, via => 'page') } or return 0;
    $c->cookie(BROWSER_COOKIE() => $raw, { %{ $c->_cookie_opts }, expires => time + Hearth::Identity::Store::TRUSTED_BROWSER_DAYS * 86400 });
    return 1;
}

# GET /approve/<token>: what is asking, from where, when -- and the two buttons. Nothing changes on a GET.
sub approve_form ($c) {
    $c->res->headers->cache_control('no-store');
    my $ch = eval { $c->app->store->challenge_by_link($c->param('token')) };
    return $c->render('approve_gone', status => 404) unless $ch && $ch->{status} eq 'sent';
    my $a = eval { $c->app->store->find_by_id($ch->{account_id}) } or return $c->render('approve_gone', status => 404);
    $c->stash(ch => $ch, email => $a->{email}, browser => Hearth::Identity::Store::browser_name($ch->{user_agent}), ago => ago_text($ch->{created_epoch}), done => undef);
    return $c->render('approve');
}
# POST /approve/<token>: decision=approve|refuse
sub approve ($c) {
    $c->res->headers->cache_control('no-store');
    my $store = $c->app->store;
    my $decision = $c->param('decision') // '';
    my $r = $decision eq 'approve' ? eval { $store->approve_challenge($c->param('token'), client => $c->tx->remote_address) }
          : $decision eq 'refuse'  ? eval { $store->refuse_challenge($c->param('token'), client => $c->tx->remote_address) } : undef;
    return $c->render('approve_gone', status => 410) unless $r;
    my $a = eval { $store->find_by_id($r->{account_id}) };
    $c->app->log->info("second-factor attempt of " . Hearth::Util::one_line($a ? $a->{email} : $r->{account_id}) . " ($r->{kind}) " . ($decision eq 'approve' ? 'approved' : 'refused') . ' from ' . $c->tx->remote_address);
    $c->stash(ch => $r, email => ($a ? $a->{email} : ''), browser => '', ago => '', done => $decision);
    return $c->render('approve');
}
# GET /confirm/<token>: the recovery address's confirmation page; POST confirms
sub confirm_form ($c) {
    $c->res->headers->cache_control('no-store');
    my $t = $c->_token;
    return $c->render('expired', status => 404) unless $t && $t->{kind} eq 'confirm' && $t->{status} eq 'active';
    my $rec = eval { $c->app->store->recovery_address($t->{account_id}) } or return $c->render('expired', status => 410);
    $c->stash(t => $t, address => $rec->{address}, done => 0);
    return $c->render('confirm');
}
sub confirm ($c) {
    $c->res->headers->cache_control('no-store');
    my $store = $c->app->store;
    my $t = $c->_token;
    return $c->render('expired', status => 410) unless $t && $t->{kind} eq 'confirm' && $t->{status} eq 'active';
    my $rec = eval { $store->recovery_address($t->{account_id}) } or return $c->render('expired', status => 410);
    $store->spend_token($c->param('token'));
    $store->confirm_recovery_email($t->{account_id}, via => 'page');
    $c->stash(t => $t, address => $rec->{address}, done => 1);
    return $c->render('confirm');
}
# where to go after the step-up: a page under /admin, else the admin home
sub _admin_next ($next) { return (defined $next && $next =~ m{^/admin(?:/[A-Za-z0-9_./-]*)?(?:\?[A-Za-z0-9_.%=&@+-]*)?$} && $next !~ m{//}) ? $next : '/admin' }

# POST /account/second-factor/totp: start enrolling; the page shows the QR, the key and the recovery codes, once
sub totp_enrol ($c) {
    my $s = $c->current;
    my $e = eval { $c->app->store->enrol_totp($s->{account_id}) } or return $c->account(error => ucfirst(Hearth::Util::errmsg($@)) . '.');
    return $c->account(recovery_codes => $e->{recovery_codes}, notice => 'Scan the code with your authenticator app and keep the recovery codes, then enter the code the app shows to finish.');
}
# POST /account/second-factor/confirm: the app's first code; the factor counts from now on
sub totp_confirm ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    return $c->account(error => CODE_THROTTLED) if $c->code_throttled($s);
    my $ok = eval { $store->confirm_totp($s->{account_id}, $c->param('code') // '', via => 'page') };
    if (my $e = $@) { $c->app->log->error('second factor: ' . Hearth::Util::errmsg($e)); return $c->account(error => CODE_BROKEN) }
    unless ($ok) { $c->code_wrong($s); return $c->account(error => CODE_WRONG) }
    my $through = $c->session_through($s);
    $c->flash(notice => 'Your authenticator app is enrolled.' . ($through ? ' Your sign-in is no longer limited: everything is open to you again.' : '') . ((is_admin($s) && $c->app->admin_second_factor) ? ' The admin page asks for a code from it once an hour.' : ''));
    return $c->redirect_to('/account#security');
}
# POST /account/second-factor/off: a current code (the app's, a mailed one, or a recovery code), and the app with its codes
# goes; the mail factor, when on, stays
sub totp_off ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    my $f = $c->factor_of($s->{account_id}) or return $c->account(error => 'No authenticator app is enrolled.');
    if ($f->{confirmed}) {
        return $c->account(error => CODE_THROTTLED) if $c->code_throttled($s);
        my $how = $c->code_ok($s, $c->param('code') // '');
        return $c->account(error => CODE_BROKEN) if $how && $how eq 'error';
        unless ($how) { $c->code_wrong($s); return $c->account(error => CODE_WRONG) }
    }
    ($store->can('remove_totp') ? $store->remove_totp($s->{account_id}, via => 'page') : $store->remove_second_factor($s->{account_id}, via => 'page'));
    my $mf = $c->mail_factor_of($s->{account_id});
    $c->flash(notice => 'The authenticator app is turned off and its recovery codes are void.' . ($mf ? " The code by mail to $mf->{address} stays your second factor." : (is_admin($s) && $c->app->admin_second_factor) ? ' Set one up again before using the admin page.' : ''));
    return $c->redirect_to('/account#security');
}

# ---- the mail factor, a mailed code for this session, new recovery codes, trusted browsers (identity 013) --------------


# the account's mail factor, or undef (a store without the function, or without the tables, counts as none)
sub mail_factor_of ($c, $id) { my $store = $c->app->store; return $store->can('mail_factor_of') ? scalar eval { $store->mail_factor_of($id) } : undef }
# any confirmed factor: the app or the mail
sub any_factor ($c, $id) { my $f = $c->factor_of($id); return (($f && $f->{confirmed}) || $c->mail_factor_of($id)) ? 1 : 0 }
# one code of any kind, typed by a signed-in person: six digits are the app's, ten a code mailed for this session (the
# Security block's "Send me a code", or the step-up's), anything else a recovery code. 'totp' | 'mail' | 'recovery' when it
# checks, undef when it does not, 'error' when the store could not say (logged). The caller counts a wrong one (code_wrong).
sub code_ok ($c, $s, $code) {
    my $store = $c->app->store;
    my $digits = Hearth::Identity::TOTP::normalize($code);
    if ($digits =~ /^\d{10}$/ && $store->can('challenge_of_session')) {
        my $ch = eval { $store->challenge_of_session($s->{session_id}) };
        if (my $e = $@) { $c->app->log->error('second factor: ' . Hearth::Util::errmsg($e)); return 'error' }
        return undef unless $ch && $ch->{status} eq 'sent';
        return undef unless eval { $store->check_mail_code($ch->{challenge_id}, $digits) };
        eval { $store->complete_challenge($ch->{challenge_id}) };
        return 'mail';
    }
    # the app's six digits or a recovery code: the one check (Hearth::Identity::StepUp, the API's too)
    require Hearth::Identity::StepUp;
    my $typed = $code // '';
    my $how = eval { (Hearth::Identity::StepUp::check($store, $s->{account_id}, ($digits =~ /^\d{6}$/ ? (code => $typed) : (recovery_code => $typed)), via => 'page'))[0] };
    if (my $e = $@) { $c->app->log->error('second factor: ' . Hearth::Util::errmsg($e)); return 'error' }
    return $how;
}
# a code mailed for the session (a step-up challenge; an earlier open one of the session is replaced): { to }, or dies
sub mail_code_to_session ($c, $s, %o) {
    my $store = $c->app->store;
    my $ch = $store->create_challenge($s->{account_id}, kind => 'step-up', session_id => $s->{session_id}, client => $c->tx->remote_address, user_agent => scalar $c->req->headers->user_agent, next => $o{next});
    return $c->mail_challenge($ch->{challenge_id}, $s->{email}, 'step-up');
}
# the mail for a challenge: the code and the approve link to the recovery address; { to }, or dies
sub mail_challenge ($c, $cid, $email, $kind) {
    my $store = $c->app->store;
    my $m = $store->mail_code_for($cid, client => $c->tx->remote_address, via => 'page');
    my $ch = $store->challenge($cid);
    $c->app->mailer->send(to => $m->{to}, Hearth::Identity::FactorMail::code_mail(bd => $c->app->base_domain, email => $email, code => $m->{code}, link => $c->link_base . "/approve/$m->{link}", kind => $kind,
                                                                                  client => $ch->{client}, browser => Hearth::Identity::Store::browser_name($ch->{user_agent}), minutes => Hearth::Identity::Store::MAIL_CODE_MINUTES));
    $c->app->log->info("second-factor code mailed for " . Hearth::Util::one_line($email) . " ($kind) to " . Hearth::Identity::Store::mask_address($m->{to}));
    return { to => $m->{to} };
}
# POST /account/second-factor/mail/on
sub mail_factor_on ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    my $r = eval { $store->enrol_mail_factor($s->{account_id}, domains => $c->app->mail_domains, via => 'page') } or return $c->account(error => ucfirst(Hearth::Util::errmsg($@)) . '.');
    my $f = $c->factor_of($s->{account_id});
    # the security notice says it (identity 030); before it, a mail at once
    unless (Hearth::Security::Notice::ready($store)) {
        eval { $c->app->mailer->send(to => $s->{email}, Hearth::Identity::FactorMail::mail_factor_on(bd => $c->app->base_domain, email => $s->{email}, address => $r->{address}, also_totp => ($f && $f->{confirmed}) ? 1 : 0)); 1 }
            or $c->app->log->warn("the mail-factor notice to $s->{email} could not be sent: " . Hearth::Util::errmsg($@));
    }
    my $through = $c->session_through($s);
    $c->flash(notice => "A code mailed to $r->{address} is your second factor from now on" . (($f && $f->{confirmed}) ? ', beside the authenticator app' : '') . '. A browser you have not trusted asks for it at sign-in.' . ($through ? ' Your sign-in is no longer limited: everything is open to you again.' : ''));
    return $c->redirect_to('/account#security');
}
# POST /account/second-factor/mail/off: a current code of any kind
sub mail_factor_off ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    $c->mail_factor_of($s->{account_id}) or return $c->account(error => 'The mail factor is not on.');
    return $c->account(error => CODE_THROTTLED) if $c->code_throttled($s);
    my $how = $c->code_ok($s, $c->param('code') // '');
    return $c->account(error => CODE_BROKEN) if $how && $how eq 'error';
    unless ($how) { $c->code_wrong($s); return $c->account(error => CODE_WRONG) }
    $store->remove_mail_factor($s->{account_id}, via => 'page');
    my $f = $c->factor_of($s->{account_id});
    $c->flash(notice => 'The code by mail is turned off.' . (($f && $f->{confirmed}) ? ' The authenticator app stays your second factor.' : (is_admin($s) && $c->app->admin_second_factor) ? ' Set a factor up again before using the admin page.' : ' Your account has no second factor now.'));
    return $c->redirect_to('/account#security');
}
# POST /account/second-factor/send: a code to the recovery address for this session
sub account_send_code ($c) {
    my $s = $c->current;
    $c->mail_factor_of($s->{account_id}) or return $c->account(error => 'The mail factor is not on: there is no address to send a code to.');
    my $m = eval { $c->mail_code_to_session($s) } or return $c->account(error => ucfirst(Hearth::Util::errmsg($@)) . '.');
    $c->flash(notice => 'A code is on its way to ' . Hearth::Identity::Store::mask_address($m->{to}) . '. It works for ten minutes, here and on the admin page.');
    return $c->redirect_to('/account#security');
}
# POST /account/second-factor/recovery-codes: a current code, and ten new ones are shown once
sub recovery_codes_new ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    return $c->account(error => CODE_THROTTLED) if $c->code_throttled($s);
    my $how = $c->code_ok($s, $c->param('code') // '');
    return $c->account(error => CODE_BROKEN) if $how && $how eq 'error';
    unless ($how) { $c->code_wrong($s); return $c->account(error => CODE_WRONG) }
    my $codes = eval { $store->new_recovery_codes($s->{account_id}, via => 'page') } or return $c->account(error => ucfirst(Hearth::Util::errmsg($@)) . '.');
    return $c->account(recovery_codes => $codes, notice => 'Ten new recovery codes; the earlier ones are void. They are not shown again.');
}
# POST /account/browsers/forget: one trusted browser by its handle, or all=1
sub browser_forget ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    if ($c->param('all')) {
        my $n = eval { $store->forget_browsers($s->{account_id}, via => 'page') } // 0;
        $c->flash(notice => $n ? "Forgot $n trusted browser" . ($n == 1 ? '' : 's') . ': every browser asks for the second factor at its next sign-in.' : 'No trusted browsers.');
    }
    else {
        my $ok = eval { $store->forget_browser($s->{account_id}, $c->param('id') // '', via => 'page') };
        $c->flash(notice => $ok ? 'The browser is forgotten: it asks for the second factor at its next sign-in.' : 'No such trusted browser: nothing to do.');
    }
    return $c->redirect_to('/account#security');
}

# GET /account/api: the API as this account may use it (docs/login.md "The API"). The abilities are Hearth::API::Abilities'
# records -- the contract the API daemon registers from; nothing is asked of the daemon, which may run on another node --
# the user ones for everyone and the admin group for an account holding the admin role, grouped as llms.txt groups them,
# each with its page (Hearth::API::Reference) rendered from its Markdown. Over them: hearth-cli from the realm's apt source
# (features.api.apt_source, else the line this node installed hearthd from), a token from a shell, the Claude Code skill.
sub account_api ($c) {
    my $s = $c->current;
    my $cfg = $c->app->hearth;
    my $own_ca = api_own_ca($cfg);
    my @abil = Hearth::API::Abilities::visible($s->{roles});
    my $ref = Hearth::API::Reference->new(abilities => \@abil, base_domain => $c->app->base_domain, own_ca => $own_ca,
                                          apt_source => Hearth::API::Abilities::apt_source($cfg), apt_key_url => Hearth::API::Abilities::apt_key_url($cfg));
    my @groups;
    for my $g ($ref->groups) {
        # the page without its title line (the row carries it) and its "Back to" foot, as HTML
        my @items = map { my $md = $ref->page($_) =~ s/\A# [^\n]*\n\n//r =~ s/\nBack to \[the index\][^\n]*\n\z//r;
                          +{ %$_, path_shown => Hearth::API::Reference::show_path($_), html => Hearth::Markdown::markdown($md) } } @{ $g->[1] };
        push @groups, { name => $g->[0], admin => ($items[0]{who} eq 'admin' ? 1 : 0), abilities => \@items };
    }
    my %d = $c->account_data;
    $c->stash(s => $s, groups => \@groups, ref => $ref, install => [ $ref->install_lines ], login_line => $ref->login_line($s->{email}), skill => [ $ref->skill_lines ],
              own_ca => $own_ca, api_on => $c->api_in_suite, own_domain => $c->own_domain, nav => $c->account_nav(\%d, 'api'), nav_label => 'Your account');
    return $c->render('account_api');
}
# BEGIN pim-contacts-identities ---------------------------------------------------------------------------------------
# GET /account/identities: the person's identities as the webmail keeps them (Hearth::Webmail::Identities, the same code as the
# API's mail-identity-* abilities; docs/webmail.md "Your identities, over the API and on the account page") -- a search box over
# them (an account with a thousand aliases has a thousand), fifty to a page, an Add form, each row opening its edit page
sub identities_handle ($c) {
    my $w = eval { require Hearth::Webmail::Identities; Hearth::Webmail::Identities->for_app($c->app) };
    return ($w, undef) if $w;
    my (undef, $msg) = Hearth::Webmail::Identities::failure($@);
    return (undef, $msg);
}
sub identities_render ($c, $template, %stash) {
    my $s = $c->current;
    my %d = $c->account_data;
    $c->stash(s => $s, own_domain => $c->own_domain, notice => $c->flash('notice'), error => undef, nav => $c->account_nav(\%d, $stash{nav_key} // 'identities'), nav_label => 'Your account', %stash);
    return $c->render($template, status => $stash{status} // 200);
}
sub account_identities ($c, %o) {
    my $s = $c->current;
    my ($w, $err) = $c->identities_handle;
    my $q = $c->param('q') // ''; $q =~ s/^\s+|\s+$//g; $q = substr($q, 0, 128);
    my $offset = ($c->param('offset') // '') =~ /^\d{1,6}$/ ? $c->param('offset') + 0 : 0;
    my $list = $w ? eval { $w->list($s->{email}, q => $q, limit => 50, offset => $offset) } : undef;
    $err //= (Hearth::Webmail::Identities::failure($@))[1] if $w && !$list;
    return $c->identities_render('account_identities', list => $list, q => $q, offset => $offset, error => $o{error} // $err, notice => $o{notice} // $c->flash('notice'),
                                 add_email => $o{add_email} // '', from_words => $c->from_short, status => ($o{error} ? 400 : 200));
}
# the addresses the account may write from (Hearth::Identity::Account::from_addresses, what the API's mail-identities answers)
sub from_rows ($c) {
    my $s = $c->current;
    return Hearth::Identity::Account::from_addresses($c->app->store, { account_id => $s->{account_id}, email => $s->{email}, display_name => $s->{display_name} }, $c->app->mail_domains);
}
# undef when the account may write from the address (the rule the submission port enforces), else the sentence
sub identity_refused ($c, $address) {
    my $s = $c->current;
    return undef if eval { $c->app->store->address_kind($s->{account_id}, $address, $c->app->mail_domains) };
    return "$address is not one of your addresses: you may write only from " . $c->from_short . '.';
}
# the rule in one short sentence (a thousand aliases are counted, not listed): "ann@example.com, any address at ann.example.com,
# your 3 aliases or any address at your 2 catch-all domains"
sub from_short ($c) {
    my @rows = $c->from_rows;
    my @w = map { $_->{kind} eq 'own' ? $_->{address} : $_->{address} =~ /^\*@(.+)$/ ? "any address at $1" : () } grep { $_->{kind} =~ /^(?:own|own-domain-pattern)$/ } @rows;
    my $n = grep { $_->{kind} eq 'alias' } @rows;
    my $d = grep { $_->{kind} eq 'catch-all-domain' } @rows;
    push @w, $n == 1 ? (map { $_->{address} } grep { $_->{kind} eq 'alias' } @rows) : "your $n aliases" if $n;
    push @w, $d == 1 ? (map { $_->{address} =~ s/^\*@/any address at /r } grep { $_->{kind} eq 'catch-all-domain' } @rows) : "any address at your $d catch-all domains" if $d;
    return @w <= 1 ? ($w[0] // '') : join(', ', @w[0 .. $#w - 1]) . ' or ' . $w[-1];
}
sub account_identity ($c, %o) {
    my $s = $c->current;
    my ($w, $err) = $c->identities_handle;
    my $row = $w ? eval { $w->get($s->{email}, $c->param('id')) } : undef;
    if (!$row) {
        my ($status, $msg) = $w ? Hearth::Webmail::Identities::failure($@) : (503, $err);
        $c->flash(notice => $msg);
        return $c->redirect_to('/account/identities');
    }
    $row = { %$row, %{ $o{form} } } if $o{form};
    return $c->identities_render('account_identity', row => $row, error => $o{error}, notice => $c->flash('notice'), status => ($o{error} ? 400 : 200));
}
# the form's fields: the text boxes as given, the two checkboxes as on or off
sub identity_form ($c) {
    my %b = map { $_ => scalar $c->param($_) } grep { defined $c->param($_) } qw(email name organization reply_to bcc signature);
    $b{html_signature} = $c->param('html_signature') ? 1 : 0;
    $b{default} = 1 if $c->param('default');
    return \%b;
}
sub identity_add ($c) {
    my $s = $c->current;
    my ($w, $err) = $c->identities_handle;
    return $c->account_identities(error => $err) unless $w;
    my $b = { email => $c->param('email') // '', name => ($c->param('name') // '') =~ /\S/ ? $c->param('name') : ($s->{display_name} // '') };
    my $f = eval { Hearth::Webmail::Identities::fields($b, create => 1) } or return $c->account_identities(error => (Hearth::Webmail::Identities::failure($@))[1], add_email => $b->{email});
    if (defined(my $no = $c->identity_refused($f->{email}))) { return $c->account_identities(error => $no, add_email => $b->{email}) }
    my $row = eval { $w->create($s->{email}, $f) } or return $c->account_identities(error => (Hearth::Webmail::Identities::failure($@))[1], add_email => $b->{email});
    eval { $c->app->store->_audit($s->{account_id}, 'identity.created', { via => 'page', identity => $row->{id}, address => $row->{email} }) };
    $c->flash(notice => "$row->{email} is an identity now: give it a name and a signature here, or leave it as it is.");
    return $c->redirect_to("/account/identities/$row->{id}");
}
sub identity_save ($c) {
    my $s = $c->current;
    my ($w, $err) = $c->identities_handle;
    return $c->account_identities(error => $err) unless $w;
    my $b = $c->identity_form;
    my $f = eval { Hearth::Webmail::Identities::fields($b) } or return $c->account_identity(error => (Hearth::Webmail::Identities::failure($@))[1], form => $b);
    if (defined $f->{email} && defined(my $no = $c->identity_refused($f->{email}))) { return $c->account_identity(error => $no, form => $b) }
    my $row = eval { $w->update($s->{email}, $c->param('id'), $f) } or return $c->account_identity(error => (Hearth::Webmail::Identities::failure($@))[1], form => $b);
    eval { $c->app->store->_audit($s->{account_id}, 'identity.changed', { via => 'page', identity => $row->{id}, address => $row->{email} }) };
    $c->flash(notice => "Saved: $row->{email}.");
    return $c->redirect_to("/account/identities/$row->{id}");
}
sub identity_remove ($c) {
    my $s = $c->current;
    my ($w, $err) = $c->identities_handle;
    return $c->account_identities(error => $err) unless $w;
    my $id = $c->param('id');
    my $row = eval { my $r = $w->get($s->{email}, $id); $w->remove($s->{email}, $id); $r };
    return $c->account_identity(error => (Hearth::Webmail::Identities::failure($@))[1]) unless $row;
    eval { $c->app->store->_audit($s->{account_id}, 'identity.removed', { via => 'page', identity => $row->{id}, address => $row->{email} }) };
    $c->flash(notice => "$row->{email} is gone from your identities (you may still write from it: it stays yours).");
    return $c->redirect_to('/account/identities');
}

# GET /account/ai: every use of the realm's AI that needs the person's agreement (Hearth::AI::Consents, the API's ai-consents):
# what each sends, its notice, agreed or not, a switch each (Agree posts the notice's sha; Withdraw)
sub ai_consents_store ($c) {
    require Hearth::AI::Consents;
    return Hearth::AI::Consents->new(dbh => $c->app->store->dbh, available => Hearth::AI::Consents::in_suite($c->app->hearth, scalar eval { $c->fleet_overview }));
}
sub account_ai ($c, %o) {
    my $s = $c->current;
    my $k = eval { $c->ai_consents_store };
    my $items = $k ? eval { $k->list($s->{account_id}) } : undef;
    return $c->identities_render('account_ai', items => $items // [], ai => ($k ? $k->{available} : 0), nav_key => 'ai',
                                 error => $o{error} // ($items ? undef : 'The database that keeps your agreements did not answer; try again in a moment.'), notice => $c->flash('notice'));
}
sub ai_agree ($c) {
    my $s = $c->current;
    my $use = $c->param('use') // '';
    my $item = eval { $c->ai_consents_store->agree($s->{account_id}, $use, scalar $c->param('sha')) };
    return $c->account_ai(error => ref $@ eq 'HASH' ? $@->{error} : 'The database that keeps your agreements did not answer; try again in a moment.') unless $item;
    eval { $c->app->store->_audit($s->{account_id}, 'ai.agreed', { via => 'page', use => $use }) };
    $c->flash(notice => "$item->{name}: on. You can withdraw here at any time.");
    return $c->redirect_to('/account/ai');
}
sub ai_withdraw ($c) {
    my $s = $c->current;
    my $use = $c->param('use') // '';
    my $item = eval { $c->ai_consents_store->withdraw($s->{account_id}, $use) };
    return $c->account_ai(error => ref $@ eq 'HASH' ? $@->{error} : 'The database that keeps your agreements did not answer; try again in a moment.') unless $item;
    eval { $c->app->store->_audit($s->{account_id}, 'ai.withdrawn', { via => 'page', use => $use }) };
    $c->flash(notice => "$item->{name}: off. Nothing more is sent to the AI for it (what was sent is not recalled).");
    return $c->redirect_to('/account/ai');
}
# END pim-contacts-identities -----------------------------------------------------------------------------------------
# ---- app connect ----
# what the account page's "Get the app" block and the connect page show (Hearth::Login::Connect): the links for the address (or
# for the realm alone), where the QR is, whether this node can draw one; undef when features.login.app.enabled is false
sub connect_data ($c, $email) {
    my $s = $c->app->app_settings;
    return undef unless $s->{enabled};
    my $bd = $c->app->base_domain;
    return { %$s, email => (defined $email ? lc $email : undef), connect_url => Hearth::Login::Connect::connect_url($bd, $email),
             qr_src => (defined $email ? '/app/qr?u=' . Mojo::Util::url_escape(lc $email) : undef), qr_ok => Hearth::Login::Connect::qr_available(),
             scheme_url => Hearth::Login::Connect::scheme_url($bd, $email), intent_url => Hearth::Login::Connect::intent_url($bd, $email, $s) };
}
# GET /app/connect?u=<email>: the page the connect link lands on (anyone, no session). The address is checked for its shape alone
# and never looked up: the page is the same for every address, so it tells nobody whether an account exists; one that is not an
# address at all gets the page for the realm alone, with a 400 and a line saying so
sub app_connect ($c) {
    return $c->render(text => "This realm does not offer the phone app.\n", status => 404) unless $c->app->app_settings->{enabled};
    my $u = $c->param('u'); $u = undef if defined $u && !length $u;
    my $bad = (defined $u && !Hearth::Login::Connect::email_ok($u)) ? 1 : 0;
    $c->stash(connect => $c->connect_data($bad ? undef : $u), bad => $bad);
    return $c->render('connect', status => ($bad ? 400 : 200));
}
# GET /app/qr?u=<email>: the QR of the connect link, a PNG about 320 px wide with a quiet zone of four modules, the same for a day
# (public: nothing in it but the address the link already shows); nginx limits the path (Hearth::Login::ACCOUNT_LIMIT)
sub app_qr ($c) {
    return $c->render(text => "This realm does not offer the phone app.\n", status => 404) unless $c->app->app_settings->{enabled};
    my $u = $c->param('u');
    return $c->render(text => "u must be an email address\n", status => 400) unless Hearth::Login::Connect::email_ok($u);
    my $png = Hearth::Login::Connect::qr_png(Hearth::Login::Connect::connect_url($c->app->base_domain, $u))
        or return $c->render(text => "The QR cannot be drawn on this node: libimager-qrcode-perl is not installed.\n", status => 503);
    $c->res->headers->cache_control('public, max-age=86400');
    return $c->render(data => $png, format => 'png');
}
# GET /.well-known/assetlinks.json: Android App Links -- the package and the signing fingerprints of features.login.app, [] until both are set
sub assetlinks ($c) {
    $c->res->headers->cache_control('public, max-age=3600');
    return $c->render(data => Hearth::Login::Connect::assetlinks_json($c->app->app_settings), format => 'json');
}
# ---- end app connect ----

# the realm signs its certificates with its own authority unless the certificates feature says letsencrypt: hearth-cli
# and curl then need the CA certificate
sub api_own_ca ($cfg) { my $f = ref $cfg->{features}{certificates} eq 'HASH' ? $cfg->{features}{certificates} : {}; return ($f->{manager} // 'internal') eq 'letsencrypt' ? 0 : 1 }
# does the realm run the API: the feature on this node, or on a node of the fleet overview (read from the realm's database)
# does the realm run a feature: here, or on a node of the fleet overview
sub feature_in_suite ($c, $name) {
    my $f = $c->app->hearth->{features}{$name};
    return 1 if ref $f eq 'HASH' && Hearth::Util::bool($f->{enabled});
    my $ov = eval { $c->fleet_overview } or return 0;
    return (grep { $_ eq $name } @{ $ov->{features} // [] }) ? 1 : 0;
}
sub api_in_suite ($c) {
    my $f = $c->app->hearth->{features}{api};
    return 1 if ref $f eq 'HASH' && Hearth::Util::bool($f->{enabled});
    my $ov = eval { $c->fleet_overview } or return 0;
    return (grep { $_ eq 'api' } @{ $ov->{features} // [] }) ? 1 : 0;
}

# ---- the admin page ---------------------------------------------------------------------
#
# One shell for every page under /admin (docs/login.md, "The admin page"): the menu at the left -- Home, Fleet,
# Accounts, Invite, Domains, Features (with Certificates, Backups, Mail and Fleet upgrades when the realm has them), Activity,
# Requests -- and the page at the right. A handler gathers its stash and calls admin_render, which adds what every
# page shares: the visitor, the menu with its active item, the flash notice or error. Nothing here asks a node
# anything: the fleet overview and the features' facts are read from the realm's database, and a button that needs a
# node writes a request there (Hearth::Fleet::Requests), which the node's hearth-fleet-requests.timer takes within a
# minute; without the requests table (nodes before 0.89.0) every page renders and says so where the button would be.

sub is_admin ($s) { return $s && grep { $_ eq 'admin' } split /,/, ($s->{roles} // '') }

# under('/admin'): signed in with the admin role, else off to the form (or 403); then the second factor, unless the realm
# switched it off -- a session that proved it within the hour goes on, one that has not is sent to /second-factor and
# back here, an administrator without an enrolled app to the Security block to enrol
sub admin_only ($c) {
    my $s = $c->current;
    if (!$s) { $c->redirect_to('/login?next=' . Mojo::Util::url_escape($c->req->url->path->to_string)); return undef }
    if (banned($s)) { $c->redirect_to('/standing'); return undef }
    # an app's token never, a read token never for a POST (with admin_second_factor off nothing else would stop either)
    if (app_token($s)) { $c->render(json => { error => APP_TOKEN_REFUSED }, status => 403); return undef }
    if (Hearth::App::token_may_only_read($c, $s)) { $c->render(json => { error => Hearth::App::READ_ONLY_TOKEN }, status => 403); return undef }
    unless (is_admin($s)) { $c->render(text => "The admin page is for accounts with the admin role.\n", status => 403); return undef }
    if ($s->{enrol_only}) { $c->flash(notice => LIMITED_NOTICE); $c->redirect_to('/account#security'); return undef }
    return 1 unless $c->app->admin_second_factor;
    unless ($c->any_factor($s->{account_id})) { $c->flash(notice => NEED_FACTOR); $c->redirect_to('/account#security'); return undef }
    return 1 if stepped_up($s);
    $c->redirect_to('/second-factor?next=' . Mojo::Util::url_escape($c->req->url->path_query));
    return undef;
}

# the sentence every page says where a button would be, without the requests table
use constant NO_QUEUE => 'The request queue is not set up on this realm yet (it needs hearthd 0.89.0 on the nodes and the fleet feature with a database).';

# ---- words: stamps, statuses, request kinds and audit events ---------------------------------------------------

# the words (Hearth::Identity::Admin, shared with the API): a stamp as "2026-12-23 10:40", "40 s ago", a status
sub when_text ($x) { return Hearth::Identity::Admin::when_text($x) }
sub ago_text ($x) { return Hearth::Identity::Admin::ago_text($x) }
sub status_word ($status) { return Hearth::Identity::Admin::status_word($status) }

# one request in words, its arguments summarized, an audit event in words -- Hearth::Identity::Admin's
sub request_words ($kind, $args = {}, $target = undef) { return Hearth::Identity::Admin::request_words($kind, $args, $target) }
sub args_text ($args) { return Hearth::Identity::Admin::args_text($args) }
sub event_words ($event, $d) { return Hearth::Identity::Admin::event_words($event, $d) }

# ---- the shell --------------------------------------------------------------------------------------------------

# the overview once per request (Hearth::Fleet::Overview::load reads the realm's database)
sub fleet_overview ($c) {
    return $c->stash->{_ov} if exists $c->stash->{_ov};
    return $c->stash->{_ov} = scalar Hearth::Fleet::Overview::load(store => $c->app->fleet_store, path => $c->app->fleet_overview_file);
}
# the facts the nodes wrote, once per request: all of them, or one feature's ([ { feature, node, facts, at } ] by node)
sub facts ($c, $feature = undef) {
    my $all = $c->stash->{_facts} //= do { my $rq = $c->app->requests; [ $rq ? eval { $rq->facts } : () ] };
    return @$all unless defined $feature;
    return grep { ($_->{feature} // '') eq $feature } @$all;
}
# the features the realm has, by name: the overview's columns and the facts' features
sub suite_features ($c) {
    my $ov = $c->fleet_overview;
    my %have = map { $_ => 1 } @{ $ov ? $ov->{features} // [] : [] };
    $have{ $_->{feature} }++ for grep { defined $_->{feature} } $c->facts;
    return \%have;
}
# the menu: every page's items, the active one marked, Requests with the in-flight count
sub admin_nav ($c, $active) {
    my $have = $c->suite_features;
    my $rq = $c->app->requests;
    my $inflight = $rq ? eval { $rq->in_flight } // 0 : 0;
    my @items = (
        { key => 'home',     href => '/admin',          label => 'Home' },
        { key => 'fleet',    href => '/admin/fleet',    label => 'Fleet' },
        { key => 'accounts', href => '/admin/accounts', label => 'Accounts' },
        { key => 'invite',   href => '/admin/invite',   label => 'Invite' },
        { key => 'domains',  href => '/admin/domains',  label => 'Domains' },
        { key => 'features', href => '/admin/features', label => 'Features' },
        ($have->{certificates} ? { key => 'certificates', href => '/admin/features/certificates', label => 'Certificates', sub => 1 } : ()),
        ($have->{backup}       ? { key => 'backups',      href => '/admin/features/backups',      label => 'Backups', sub => 1 } : ()),
        ($have->{mail}         ? { key => 'mail',         href => '/admin/features/mail',         label => 'Mail', sub => 1 } : ()),
        ($have->{fleet} || $have->{node} ? { key => 'upgrades', href => '/admin/features/fleet',  label => 'Fleet upgrades', sub => 1 } : ()),
        { key => 'limits',   href => '/admin/limits',   label => 'Limits' },
        { key => 'settings', href => '/admin/settings', label => 'Settings' },
        { key => 'activity', href => '/admin/activity', label => 'Activity' },
        { key => 'requests', href => '/admin/requests', label => 'Requests', badge => ($inflight ? $inflight : undef) },
    );
    $_->{active} = ($_->{key} eq $active) ? 1 : 0 for @items;
    return \@items;
}
# render a page of the shell: the template, which menu item is active, and the page's own stash; error => renders 400
sub admin_render ($c, $template, %o) {
    my $s = $c->current;
    my $active = delete $o{active} // ($template =~ s/^admin_//r);
    my $notice = delete $o{notice} // $c->flash('notice');
    my $error  = delete $o{error}  // $c->flash('error');
    my $status = delete $o{status} // (defined $error ? 400 : 200);
    $c->res->headers->cache_control('no-store');
    $c->stash(s => $s, nav => $c->admin_nav($active), nav_label => 'Admin', nav_foot => [ { href => '/account', label => 'Your account' } ],
              notice => $notice, error => $error, now => time, requests_ok => ($c->app->requests ? 1 : 0), %o);
    return $c->render($template, status => $status);
}
# where an account's page is
sub account_url ($a) { return '/admin/accounts/show?email=' . Mojo::Util::url_escape(lc($a->{email} // '')) }

# ---- Home ----------------------------------------------------------------------------------------------------------

# the problems from the overview, the accounts by status, the requests in flight, a search box
sub admin ($c, %o) {
    my $store = $c->app->store;
    my $ov = $c->fleet_overview;
    my $rq = $c->app->requests;
    $c->admin_render('admin_home', active => 'home', ov => $ov, problems => [ $ov ? Hearth::Fleet::Overview::problem_lines($ov) : () ],
                     counts => (eval { $store->counts } // { active => 0, disabled => 0, archived => 0, deleted => 0 }), over => $c->over_limit,
                     in_flight => ($rq ? eval { $rq->in_flight } // 0 : 0), recent => [ map { request_row($_) } ($rq ? eval { $rq->list(limit => 5) } : ()) ], %o);
}

# ---- limits: what each mailbox and drive folder holds and may hold (Hearth::Quotas, docs/login.md "Limits") ----------------

# { mail => undef | { default_mb, rows }, drive => ... } -- undef when the feature's schema is not in the realm's database
# (no such feature here: the page says so and shows nothing for it); every read in an eval, the page never fails for it
sub limits ($c) {
    my $q = $c->app->quotas or return { map { $_ => undef } Hearth::Quotas::features() };
    return { map { my $f = $_; $f => scalar eval { $q->summary($f) } } Hearth::Quotas::features() };
}
# the words of one account's row for a feature: "2.2 GB of 1 TB", with "over" when it is -- for the template
sub limit_words ($row, $default_mb) {
    return 'nothing recorded' unless $row;
    my $limit = $row->{limit_mb} // $default_mb // 0;
    my $used = defined $row->{bytes} ? Hearth::Util::bytes_text($row->{bytes}) : 'use not recorded';
    return $used . ' of ' . Hearth::Util::size_text($limit) . ($row->{over} ? ' -- OVER' : '');
}

# ---- your space: the account's own mailbox and drive folder, used and limit (the account page's "Your space" block;
# docs/login.md "Your space"; the API's account answer says the same in `space`) -----------------------------------------

# [ { feature, name, used, limit, unlimited, own, percent, width, over, counted, line, note } ] for mail then drive, as far as
# the realm's database has their tables (Hearth::Quotas::space); [] without the quotas or either table. Every read in an eval.
sub space_rows ($c, $id) {
    my $q = $c->app->quotas or return [];
    my $sp = eval { $q->space($id) } // {};
    return [ map { space_words($_, $sp->{$_}) } grep { $sp->{$_} } qw(mail drive) ];
}
# the words of one feature's row for the block: "2.2 GB of 100 GB (2.2 %)", "your own limit" or "the realm's default
# limit", "counted 4 minutes ago", and what over the limit means for it
my %SPACE_NAME = (mail => 'Mailbox', drive => 'Drive');
my %SPACE_OVER = (mail => 'Over the limit: your mailbox cannot take new mail, or move or copy what it has, until you make room (empty the Trash and Junk folders, delete large messages).',
                  drive => 'Over the limit: the drive refuses uploads until you make room (the trash counts too: empty it).');
sub space_words ($f, $r) {
    my $items = Hearth::Quotas::items_word($f);
    my $unlimited = $r->{limit_mb} ? 0 : 1;
    my $limit = $unlimited ? 'no limit' : Hearth::Util::size_text($r->{limit_mb});
    my $counted = defined $r->{bytes};
    my $used = $counted ? Hearth::Util::bytes_text($r->{bytes}) : undef;
    my $n = $counted && defined $r->{items} ? $r->{items} : undef;
    my $nf = $n // ''; 1 while $nf =~ s/^(\d+)(\d{3})/$1,$2/;
    my $in = defined $n ? " in $nf " . ($n == 1 ? ($items =~ s/s$//r) : $items) : '';
    my $line = !$counted ? ($unlimited ? "not counted yet; no limit" : "not counted yet; the limit is $limit")
             : $unlimited ? "$used used$in; no limit"
             : "$used of $limit used$in (" . (defined $r->{percent} ? $r->{percent} : 0) . ' %)';
    my $note = $unlimited ? ($r->{own} ? 'unlimited, set for your account' : "unlimited, the realm's default") : $r->{own} ? 'your own limit' : "the realm's default limit";
    $note .= " \x{b7} counted " . counted_words($r->{age}) if $counted;
    my $width = !$counted || $unlimited ? 0 : $r->{over} ? 100 : ($r->{percent} // 0);
    $width = 1 if $width > 0 && $width < 1;       # a sliver shows something is there
    return { feature => $f, name => $SPACE_NAME{$f}, used => $used, limit => $limit, unlimited => $unlimited, own => $r->{own}, percent => $r->{percent},
             width => $width, over => $r->{over} ? 1 : 0, counted => $counted ? 1 : 0, line => $line, note => $note, over_words => ($r->{over} ? $SPACE_OVER{$f} : undef) };
}
# "just now", "4 minutes ago", "2 hours ago", "3 days ago"
sub counted_words ($age) {
    return 'just now' if !defined $age || $age < 60;
    my ($n, $u) = $age < 3600 ? (int($age / 60), 'minute') : $age < 86400 ? (int($age / 3600), 'hour') : (int($age / 86400), 'day');
    return "$n $u" . ($n == 1 ? '' : 's') . ' ago';
}
# the menu item's badge: the fuller of the two in percent ("2%"), "over" when one is over, none when neither has a limit and a count
sub space_badge ($rows) {
    return 'over' if grep { $_->{over} } @$rows;
    my @p = sort { $b <=> $a } map { $_->{percent} } grep { defined $_->{percent} && !$_->{unlimited} } @$rows;
    return @p ? "$p[0]%" : undef;
}
# the accounts over a limit, with their addresses (Hearth::Quotas::over_quota joins the accounts): [ { account_id, email,
# feature, bytes, limit_mb } ] by address -- the Accounts page's shortcut and its list
sub over_limit ($c) {
    my $q = $c->app->quotas or return [];
    my @out;
    for my $f (Hearth::Quotas::features()) {
        next unless eval { $q->table_ok($f) };
        my $d = eval { $q->default_mb($f) };
        push @out, map { { %$_, feature => $f } } eval { $q->over_quota($f, $d) };
    }
    return [ sort { $a->{email} cmp $b->{email} || $a->{feature} cmp $b->{feature} } @out ];
}

# POST /admin/accounts/limit: email, feature (mail|drive), size ("500M", "2G", "1.5T", "0" or "unlimited", "default")
sub admin_limit ($c) {
    my $a = _admin_target($c, $c->param('email')) or return $c->admin_accounts(error => 'No such account.');
    my $f = $c->param('feature') // '';
    my $what = $f eq 'mail' ? 'mailbox' : 'drive folder';
    my $r = eval { Hearth::Identity::Admin::set_limit($c->app->quotas, $f, $a->{account_id}, $c->param('size')) } or return $c->admin_account_page($a, error => Hearth::Util::errmsg($@));
    if ($r->{default}) { $c->flash(notice => "$a->{email}: $what limit back to the realm's default" . (defined $r->{default_mb} ? ' (' . Hearth::Util::size_text($r->{default_mb}) . ').' : '.')) }
    else { $c->flash(notice => "$a->{email}: $what limit " . Hearth::Util::size_text($r->{mb}) . ($f eq 'mail' ? ' (Dovecot reads it at the next sign-in or delivery).' : ' (the drive reads it at once).')) }
    return $c->redirect_to(account_url($a));
}

# the Vault block of the account page (docs/vault.md): what the grants say now (availability, its end, enrolled yes or no and
# nothing else about an enrolment) and the last few grants; undef where the realm's database has no identity 034
sub vault_view ($c, $a) {
    my $store = $c->app->store;
    require Hearth::Identity::Vault; require Hearth::Realm;
    return undef unless Hearth::Identity::Vault::ready($store);
    my $default = Hearth::Realm::vault($c->app->hearth)->{available_to_all};
    my $st = Hearth::Identity::Vault::status($store, $a->{account_id}, realm_default => $default);
    my $l = Hearth::Identity::Vault::list($store, account_id => $a->{account_id}, limit => 5);
    return { status => $st, words => Hearth::Identity::Vault::words($st), default => $default, grants => $l->{items}, total => $l->{total}, name => Hearth::Realm::name($c->app->hearth) };
}
# POST /admin/accounts/vault: email, for (minutes, or units y mo w d h m; 0 = no end), note -- the Vault is available to the account for a term
sub admin_vault_grant ($c) {
    my $a = _admin_target($c, $c->param('email')) or return $c->admin_accounts(error => 'No such account.');
    my $row = eval { Hearth::Identity::Vault::grant($c->app->store, $a->{account_id}, for => scalar($c->param('for')), note => scalar($c->param('note')), by => $c->current->{email}, via => 'page', client => $c->tx->remote_address) }
        or return $c->admin_account_page($a, error => ucfirst Hearth::Util::errmsg($@));
    my $st = Hearth::Identity::Vault::status($c->app->store, $a->{account_id}, realm_default => Hearth::Realm::vault($c->app->hearth)->{available_to_all});
    $c->flash(notice => "$a->{email}: the Vault is " . Hearth::Identity::Vault::words($st) . '.');
    return $c->redirect_to(account_url($a));
}
# POST /admin/accounts/vault/revoke: email -- every running or waiting grant ends now
sub admin_vault_revoke ($c) {
    my $a = _admin_target($c, $c->param('email')) or return $c->admin_accounts(error => 'No such account.');
    my $n = eval { Hearth::Identity::Vault::revoke($c->app->store, $a->{account_id}, by => $c->current->{email}, via => 'page', client => $c->tx->remote_address) };
    return $c->admin_account_page($a, error => ucfirst Hearth::Util::errmsg($@)) unless defined $n;
    $c->flash(notice => "$a->{email}: " . ($n ? ($n == 1 ? '1 grant' : "$n grants") . ' ended' : 'no grant was running') . '.');
    return $c->redirect_to(account_url($a));
}

# ---- Settings: the realm's settings an administrator changes here (identity 019: identity.settings) ----------------

# GET /admin/settings: the second factor's lifetime (how long a step-up holds: this page and the API's admin token)
sub admin_settings ($c, %o) {
    my $st = eval { $c->app->store->step_up_setting } // { minutes => Hearth::Identity::Store::STEP_UP_MINUTES_DEFAULT, default => Hearth::Identity::Store::STEP_UP_MINUTES_DEFAULT,
                                                          min => Hearth::Identity::Store::STEP_UP_MINUTES_MIN, max => Hearth::Identity::Store::STEP_UP_MINUTES_MAX, stored => 0 };
    my $s = $c->current;
    my $left = defined $s->{second_factor_until_epoch} ? $s->{second_factor_until_epoch} - time : undef;
    return $c->admin_render('admin_settings', active => 'settings', sf => $st, sf_left => $left, factor_on => ($c->app->admin_second_factor ? 1 : 0), dbuy => $c->domains_buy_view,
                            sec => scalar(eval { Hearth::Identity::Security::current($c->app->store, $c->app->hearth) }), %o);
}
# the domain purchase guard (Hearth::Domains::Buy; docs/domains.md "Buying a domain"): the realm's settings over the domains
# nodes' config file (their facts); undef where the realm has no domains feature in sight (no table, no facts)
sub domains_buy_view ($c) {
    require Hearth::Domains::Buy;
    my $dst = $c->app->domains;
    my @facts = $c->facts('domains');
    return undef unless $dst || @facts;
    my $dbh = $dst ? $dst->dbh : ($c->app->store->can('dbh') ? $c->app->store->dbh : undef);
    return Hearth::Domains::Buy::settings_view($dbh, $c->app->hearth, config => Hearth::Domains::Buy::config_from_facts(\@facts, $c->app->hearth), candidates => [ Hearth::Domains::Buy::buy_registrars(\@facts) ]);
}
# POST /admin/settings/domains-buy: max_usd, per_day (a number, or default=max_usd|per_day|both for the config's); audited
sub admin_settings_domains_buy ($c) {
    require Hearth::Domains::Buy;
    my $s = $c->current;
    my $dst = $c->app->domains;
    my $dbh = $dst ? $dst->dbh : ($c->app->store->can('dbh') ? $c->app->store->dbh : undef);
    my $def = $c->param('default') // '';
    my %set = $def eq 'both' ? (max_usd => undef, per_day => undef) : $def eq 'max_usd' ? (max_usd => undef) : $def eq 'per_day' ? (per_day => undef)
            : (max_usd => scalar($c->param('max_usd')) // '', per_day => scalar($c->param('per_day')) // '');
    # an empty box leaves its number as it is (Save with one box filled changes that one)
    # and a box left at the config file's number stays the config file's (Save changes only what was changed)
    if (!length $def) {
        my $now = $c->domains_buy_view // {};
        for my $k (qw(max_usd per_day)) {
            my $v = $set{$k} =~ s/^\s+|\s+$//gr;
            my $same = $k eq 'max_usd' ? ((Hearth::Domains::Buy::usd_to_cents($v) // -1) == (Hearth::Domains::Buy::usd_to_cents($now->{max_usd}) // -2)) : ($v =~ /^\d+$/ && $v == ($now->{per_day} // -1));
            delete $set{$k} if !length $v || ($same && ($now->{from}{$k} // '') eq 'config');
        }
        return $c->admin_settings(notice => 'Nothing changed.') if !%set && ($c->param('max_usd') // '') ne '';
    }
    return $c->admin_settings(error => 'Give a ceiling in dollars or a number of orders a day.', status => 400) unless %set;
    my $store = $c->app->store;
    # the numbers are read before the code is checked (a typo must not spend a code), then money asks for a FRESH second
    # factor on top of the admin page's step-up (Hearth::Identity::StepUp, audited with the purpose)
    eval { Hearth::Domains::Buy::parse_max_usd($set{max_usd}) if exists $set{max_usd}; Hearth::Domains::Buy::parse_per_day($set{per_day}) if exists $set{per_day}; 1 }
        or return $c->admin_settings(error => ucfirst(Hearth::Util::errmsg($@) =~ s/\.?\s*$//r) . '.', status => 400);
    require Hearth::Identity::StepUp;
    my ($ok, $why, $reason) = Hearth::Identity::StepUp::confirm($store, $s->{account_id}, Hearth::Identity::StepUp::typed(scalar $c->param('code')), purpose => 'domains.buy-settings',
                                                                session_id => $s->{session_id}, client => $c->tx->remote_address, via => 'page');
    unless ($ok) {
        $c->app->log->warn('domain purchase guard: the step-up for ' . Hearth::Util::one_line($s->{email}) . " was refused: $reason");
        $c->res->headers->header('Retry-After' => 600) if $reason eq 'too_many';
        return $c->admin_settings(error => 'Changing the purchase guard needs a fresh code: ' . ucfirst($why) . '.', status => ($reason eq 'too_many' ? 429 : $reason eq 'missing' ? 400 : 403));
    }
    my $v = eval { Hearth::Domains::Buy::set_realm($dbh, $c->app->hearth, %set, by => { account_id => $s->{account_id}, email => $s->{email} }, via => 'page', audit => sub ($id, $event, $d) { $store->audit($id, $event, $d) }, candidates => [ Hearth::Domains::Buy::buy_registrars([ $c->facts('domains') ]) ]) }
        or return $c->admin_settings(error => ucfirst(Hearth::Util::errmsg($@) =~ s/\.?$//r) . '.', status => 400);
    $c->app->log->info('domain purchase guard set by ' . Hearth::Util::one_line($s->{email}) . ": max_usd $v->{max_usd}, per_day $v->{per_day}");
    $c->flash(notice => ($v->{on} ? "Buying domains is on: at most \$$v->{max_usd} an order" : 'Buying domains is off (the ceiling is 0)') . ", $v->{per_day} order" . ($v->{per_day} == 1 ? '' : 's') . ' in any 24 hours.');
    return $c->redirect_to('/admin/settings#domains-buy');
}
# POST /admin/settings/security: the realm's sign-in security (Hearth::Identity::Security). The form sends every field;
# only the ones changed from what holds now are written (a field left at the config file's or the default stays so);
# default=all puts every one back. A fresh second-factor code on top of the page's step-up (purpose settings.security).
sub admin_settings_security ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    my $now = Hearth::Identity::Security::current($store, $c->app->hearth);
    my %given;
    if (($c->param('default') // '') eq 'all') { %given = map { $_ => undef } grep { $now->{from}{$_} eq 'realm' } Hearth::Identity::Security::keys_all() }
    else {
        for my $k (Hearth::Identity::Security::keys_all()) {
            my $v = $c->param($k);
            next unless defined $v && length($v =~ s/^\s+|\s+$//gr);
            my $p = eval { Hearth::Identity::Security::parse($k, $v) };
            return $c->admin_settings(error => ucfirst(Hearth::Util::errmsg($@) =~ s/\.?\s*$//r) . '.', status => 400) unless defined $p;
            next if "$p" eq "$now->{$k}";
            $given{$k} = $p;
        }
    }
    return $c->admin_settings(notice => 'Nothing changed.') unless %given;
    my $to = eval { Hearth::Identity::Security::prepare($store, $c->app->hearth, \%given) }
        or return $c->admin_settings(error => ucfirst(Hearth::Util::errmsg($@) =~ s/\.?\s*$//r) . '.', status => 400);
    require Hearth::Identity::StepUp;
    my ($ok, $why, $reason) = Hearth::Identity::StepUp::confirm($store, $s->{account_id}, Hearth::Identity::StepUp::typed(scalar $c->param('code')), purpose => Hearth::Identity::Security::PURPOSE,
                                                                session_id => $s->{session_id}, client => $c->tx->remote_address, via => 'page');
    unless ($ok) {
        $c->app->log->warn('sign-in security settings: the step-up for ' . Hearth::Util::one_line($s->{email}) . " was refused: $reason");
        $c->res->headers->header('Retry-After' => 600) if $reason eq 'too_many';
        return $c->admin_settings(error => 'Changing the sign-in security settings needs a fresh code: ' . ucfirst($why) . '.', status => ($reason eq 'too_many' ? 429 : $reason eq 'missing' ? 400 : 403));
    }
    my $v = eval { Hearth::Identity::Security::apply($store, $c->app->hearth, $to, by => { account_id => $s->{account_id}, email => $s->{email} }, via => 'page') }
        or return $c->admin_settings(error => ucfirst(Hearth::Util::errmsg($@) =~ s/\.?$//r) . '.', status => 400);
    $c->app->log->info('sign-in security settings set by ' . Hearth::Util::one_line($s->{email}) . ': ' . join(', ', map { "$_=" . ($to->{$_} // 'default') } sort keys %$to));
    require Hearth::API::Admin;
    $c->flash(notice => Hearth::API::Admin::security_said($now, $v, $to));
    return $c->redirect_to('/admin/settings#security');
}
# POST /admin/settings/second-factor: minutes (5..1440) or default=1; new step-ups only, the ones made keep their expiry
sub admin_settings_second_factor ($c) {
    my $s = $c->current;
    my $v = $c->param('default') ? undef : ($c->param('minutes') // '');
    my $r = eval { $c->app->store->set_step_up_minutes($v, by => { account_id => $s->{account_id}, email => $s->{email} }, via => 'page') }
        or return $c->admin_settings(error => ucfirst(Hearth::Util::errmsg($@)) . '.', status => 400);
    $c->app->log->info('second-factor lifetime set to ' . $r->{minutes} . ' minutes by ' . Hearth::Util::one_line($s->{email}));
    $c->flash(notice => "The second factor now holds for $r->{minutes} minutes" . ($r->{custom} ? '' : ' (the default)') . ' after each step-up, here and for the API\'s admin token. Step-ups made before keep their own expiry.');
    return $c->redirect_to('/admin/settings');
}

# ---- Limits: the realm's limits in one place (docs/login.md "The admin page") ----------------------------------------

# GET /admin/limits: mail out for a limited account (identity 020: good standing has no limit) and the invite numbers
# (identity 018); each panel posts to its own route (/admin/limits/sends, /admin/invites/settings) and comes back here
sub admin_limits_page ($c, %o) {
    my $st = $c->app->standing;
    my $ok = ($st && $st->table_ok) ? 1 : 0;
    return $c->admin_render('admin_limits', active => 'limits', sends => ($ok ? scalar(eval { $st->send_settings }) : undef),
                            invite_numbers => ($ok ? scalar(eval { $st->invite_settings }) : undef), %o);
}

# ---- the fleet screen: the overview the masters' timer keeps, read, never asked for here --------------------------

sub admin_fleet ($c) {
    my $s = $c->current;
    my $compact = $c->param('compact') ? 1 : 0;
    $c->stash(s => $s, ov => $c->fleet_overview, now => time, compact => $compact);
    $c->res->headers->cache_control('no-store');
    return $c->render('fleet_grid', layout => undef) if $c->param('fragment');      # the page's repaint every 30 s
    return $c->admin_render('admin_fleet', active => 'fleet');
}

sub admin_fleet_json ($c) {
    $c->res->headers->cache_control('no-store');
    my $ov = $c->fleet_overview
        or return $c->render(json => { error => 'no fleet overview yet: no master of this realm has refreshed it (on a master -- sudo hearth fleet key, fleet.nodes in the config -- hearth-fleet-refresh.timer keeps it every minute in the realm\'s database, where every login node reads it)' }, status => 404);
    my $now = time;
    return $c->render(json => { %$ov, age_seconds => Hearth::Fleet::Overview::age($ov, $now), stale => (Hearth::Fleet::Overview::stale($ov, $now) ? \1 : \0) });
}

# ---- Accounts: the search, the list, the account page and its actions ------------------------------------------------

# the account an admin action names: anything but a deprovisioned one (Hearth::Identity::Admin::target)
sub _admin_target ($c, $email) { return Hearth::Identity::Admin::target($c->app->store, $email) }

# the search page: a box with suggestions, the shortcuts with their counts (suspended, archived, over a limit), and a
# list when asked for one -- ?q= the matches (50 at most), ?status=disabled|archived those, ?status=over the accounts
# over a limit. Never every account: that list grows for ever.
sub admin_accounts ($c, %o) {
    my $store = $c->app->store;
    my $q = $c->param('q') // ''; $q =~ s/^\s+|\s+$//g;
    my $status = $c->param('status') // '';
    my $over = $c->over_limit;
    my ($rows, $listing);
    if (length $q) { $rows = eval { $store->search($q, limit => 50) } // []; $listing = "matching '$q'" }
    elsif ($status =~ /^(disabled|archived)$/) { $rows = eval { $store->list(status => $status) } // []; $listing = $status eq 'disabled' ? 'suspended' : 'archived' }
    elsif ($status eq 'over') {
        my %by;
        for my $r (@$over) {
            my $row = $by{ $r->{email} } //= { email => $r->{email}, status => 'active', over => [] };
            push @{ $row->{over} }, ($r->{feature} eq 'mail' ? 'mailbox ' : 'drive ') . Hearth::Util::bytes_text($r->{bytes}) . ' of ' . Hearth::Util::size_text($r->{limit_mb});
        }
        $rows = [ map { $by{$_} } sort keys %by ]; $listing = 'over a limit';
    }
    my %over_who = map { $_->{email} => 1 } @$over;
    my $unlock = eval { Hearth::Identity::Lock::ready($store) ? Hearth::Identity::Lock::requests($store, state => 'open', limit => 50) : [] } // [];
    $c->admin_render('admin_accounts', active => 'accounts', q => $q, filter => $status, rows => $rows, listing => $listing, unlock_requests => $unlock,
                     counts => (eval { $store->counts } // { active => 0, disabled => 0, archived => 0, deleted => 0 }), over_count => scalar(keys %over_who), %o);
}
# the small mark a list row gets when the account must have a second factor and has none enrolled (identity 014: the list rows
# carry second_factor_required, its clock and the confirmed kinds): "second factor missing: the grace ends ..." / "... ended ..."
sub sf_mark ($c, $a) {
    return undef unless $a->{second_factor_required};
    return undef if exists $a->{second_factor_kinds} ? length($a->{second_factor_kinds} // '') : $c->any_factor($a->{account_id});     # a row without the column: ask
    my $g = Hearth::Identity::Store::second_factor_grace($a, $c->app->second_factor_grace_days) or return undef;
    return 'second factor missing' . ($g->{open} ? '' : $g->{over} ? ': the grace ended ' . when_text($g->{ends_epoch}) : ': the grace ends ' . when_text($g->{ends_epoch}));
}

# GET /admin/accounts/suggest?q=  -> [ { email, display_name, status } ], from two characters, ten at most
sub admin_suggest ($c) {
    $c->res->headers->cache_control('no-store');
    my $q = $c->param('q') // ''; $q =~ s/^\s+|\s+$//g;
    return $c->render(json => []) if length $q < 2;
    my $rows = eval { $c->app->store->search($q, limit => 10) } // [];
    splice @$rows, 10 if @$rows > 10;
    return $c->render(json => [ map { { email => $_->{email}, display_name => $_->{display_name}, status => $_->{status} } } @$rows ]);
}

# GET /admin/accounts/show?email=  -- the account page; a box submitted with something that is not an account becomes a search
sub admin_account ($c) {
    my $email = $c->param('email') // ''; $email =~ s/^\s+|\s+$//g;
    my $a = _admin_target($c, $email) or return $c->redirect_to(length $email ? '/admin/accounts?q=' . Mojo::Util::url_escape($email) : '/admin/accounts');
    return $c->admin_account_page($a);
}
# the page itself, for a handler that has the row: who, status in words with its stamp, roles, since, last sign-in,
# sessions, the limits, the recent activity, and the actions as panels (which ones depends on the status and on whether
# the account is the visitor's own)
sub admin_account_page ($c, $a, %o) {
    my $store = $c->app->store;
    my $s = $c->current;
    my @roles = eval { $store->roles_of($a->{account_id}) };
    my @sessions = eval { $store->sessions_of($a->{account_id}) };
    my @audit = eval { $store->audit_rows(email => $a->{email}, limit => 200) };
    my ($last_login) = grep { ($_->{event} // '') =~ /^login\.(ok|basic)$/ } @audit;
    my @recent = map { audit_row($_) } @audit[0 .. ($#audit < 9 ? $#audit : 9)];
    return $c->admin_render('admin_account', active => 'accounts', a => $a, roles => \@roles, sessions => scalar @sessions, last_login => $last_login, recent => \@recent,
                            limits => $c->limits, has_password => (eval { $store->password_hash($a->{account_id}) } ? 1 : 0), me => ($a->{account_id} == $s->{account_id} ? 1 : 0),
                            store_features => [ $c->store_features ], sf => $c->factor_of($a->{account_id}), mf => $c->mail_factor_of($a->{account_id}),
                            browsers => scalar(my @b = eval { $store->trusted_browsers_of($a->{account_id}) }), required => ($a->{second_factor_required} ? 1 : 0),
                            grace => Hearth::Identity::Store::second_factor_grace($a, $c->app->second_factor_grace_days),
                            vault_view => $c->vault_view($a),
                            standing_view => do { my $st = $c->app->standing; ($st && $st->table_ok) ? scalar eval { $st->admin_view($a->{account_id}) } : undef }, %o);
}

# POST /admin/accounts: a new account with a password (the Invite page's second form)
sub admin_add ($c) {
    my $store = $c->app->store;
    my $email = lc($c->param('email') // ''); $email =~ s/^\s+|\s+$//g;
    my $name  = $c->param('name') // ''; $name =~ s/^\s+|\s+$//g;
    my $pw    = $c->param('password') // '';
    my $admin = $c->param('admin') ? 1 : 0;
    return $c->admin_invite_page(error => "'$email' is not an email address.") unless $email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (defined(my $why = Hearth::Identity::Invites::reserved_refusal($email, Hearth::Identity::Invites::managed_domains($c->app->hearth)))) { return $c->admin_invite_page(error => $why) }
    if (defined(my $why = $c->password_refusal($pw, email => $email, name => $name))) { return $c->admin_invite_page(error => $why) }
    return $c->admin_invite_page(error => "$email exists already.") if $store->find($email) || $store->find_alias($email);
    my $id = eval { $store->create(email => $email, display_name => (length $name ? $name : undef), secret_hash => Hearth::Identity::Password::hash($pw), roles => [ 'user', ($admin ? 'admin' : ()) ], admin_second_factor => $c->app->admin_second_factor) };
    return $c->admin_invite_page(error => "$email could not be added: " . ($@ =~ s/\s+$//r)) unless defined $id;
    $c->flash(notice => "$email added" . ($admin ? ' with the admin role.' . $c->required_words : '.'));
    return $c->redirect_to(account_url({ email => $email }));
}

# POST /admin/accounts/status: email, status=active|disabled|archived -- Suspend / Unsuspend, Archive / Restore
sub admin_status ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    my $a = _admin_target($c, $c->param('email')) or return $c->admin_accounts(error => 'No such account.');
    my $to = $c->param('status') // '';
    return $c->admin_account_page($a, error => 'status must be active, disabled or archived.') unless $to =~ /^(active|disabled|archived)$/;
    return $c->admin_account_page($a, error => 'You cannot ' . ($to eq 'disabled' ? 'suspend' : 'archive') . ' your own account from here.') if $a->{account_id} == $s->{account_id} && $to ne 'active';
    my $was = $a->{status};
    eval { $store->set_status($a->{account_id}, $to); 1 } or return $c->admin_account_page($a, error => "Could not change the status: " . ($@ =~ s/\s+$//r));
    my %said = (active   => ($was eq 'archived' ? 'is restored: active again, back in the lists.' : 'is active again: they can sign in and get mail.'),
                disabled => 'is suspended: signed out everywhere; sign-in and mail are refused until unsuspended.',
                archived => 'is archived: locked out like a suspended account, everything kept, out of the lists. Restore brings it back.');
    $c->flash(notice => "$a->{email} $said{$to}");
    return $c->redirect_to(account_url($a));
}

sub admin_password ($c) {
    my $store = $c->app->store;
    my $a = _admin_target($c, $c->param('email')) or return $c->admin_accounts(error => 'No such account.');
    my $pw = $c->param('password') // '';
    if (defined(my $why = $c->password_refusal($pw, email => $a->{email}, name => $a->{display_name}))) { return $c->admin_account_page($a, error => $why =~ s/^The password/The new password/r) }
    $store->set_password($a->{account_id}, Hearth::Identity::Password::hash($pw), ($store->can('lock_cols') ? (via => 'admin') : ()));
    # an administrator sets a password when something went wrong: everything the account had signed in goes with the old one
    my $n = $c->revoke_access($a->{account_id}, keep => '', reason => 'admin', via => 'page', by => $c->current->{email});
    $c->flash(notice => "Password set for $a->{email}: " . Hearth::Identity::Store::revoked_words($n, all => 1) . '.');
    return $c->redirect_to(account_url($a));
}

sub admin_role ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    my $a = _admin_target($c, $c->param('email')) or return $c->admin_accounts(error => 'No such account.');
    my ($role, $what) = ($c->param('role') // '', $c->param('action') // '');
    return $c->admin_account_page($a, error => "Unknown role '$role'.") unless grep { $_->{role} eq $role } $store->known_roles;
    return $c->admin_account_page($a, error => 'action must be grant or revoke.') unless $what =~ /^(grant|revoke)$/;
    return $c->admin_account_page($a, error => 'You cannot take the admin role from your own account from here.') if $what eq 'revoke' && $role eq 'admin' && $a->{account_id} == $s->{account_id};
    $what eq 'grant' ? $store->grant($a->{account_id}, $role, admin_second_factor => $c->app->admin_second_factor) : $store->revoke($a->{account_id}, $role);
    $c->flash(notice => "$a->{email}: $role " . ($what eq 'grant' ? 'granted.' . ($role eq 'admin' ? $c->required_words : '') : 'revoked.'));
    return $c->redirect_to(account_url($a));
}
# what the admin role brings with it, for a notice: the second factor's requirement and the grace -- '' when the realm asks none
sub required_words ($c) {
    return '' unless $c->app->admin_second_factor && $c->app->store->can('grace_cols') && eval { $c->app->store->grace_cols };
    my $d = $c->app->second_factor_grace_days;
    return ' A second factor is required of an administrator: ' . ($d ? Hearth::Identity::Admin::days_word($d) . ' of grace to set one up, then a sign-in without one may only do that.' : 'without one a sign-in may only set one up.');
}

# the features that keep something of an account outside identity, as far as the realm has them (Hearth::Identity::Admin)
sub store_features ($c) { return Hearth::Identity::Admin::store_features($c->fleet_overview, $c->app->quotas) }

# POST /admin/accounts/delete: email, confirm (the address, typed) -- the delete walk of Hearth::Identity::Admin: the identity
# rows go now, one request per store feature asks the nodes to remove the mailbox, the drive folder, the calendars; without
# the requests table those stay and the notice names the command
sub admin_delete ($c) {
    my $s = $c->current;
    my $a = _admin_target($c, $c->param('email')) or return $c->admin_accounts(error => 'No such account.');
    my $typed = lc($c->param('confirm') // ''); $typed =~ s/^\s+|\s+$//g;
    return $c->admin_account_page($a, error => "Type the address $a->{email} to confirm the deletion.") unless $typed eq lc $a->{email};
    return $c->admin_account_page($a, error => 'You cannot delete your own account from here.') if $a->{account_id} == $s->{account_id};
    my @features = $c->store_features;
    my $rq = $c->app->requests;
    my $r = eval { Hearth::Identity::Admin::delete_account(store => $c->app->store, requests => $rq, account => $a, features => \@features, asked_by => $s->{email}) }
        or return $c->admin_account_page($a, error => Hearth::Util::errmsg($@));
    return $c->admin_accounts(error => "$a->{email} is deleted and locked out, but its rows could not be removed: $r->{purge_error}") if defined $r->{purge_error};
    $c->flash(notice => Hearth::Identity::Admin::delete_words($a, $r, \@features, $rq ? 1 : 0));
    return $c->redirect_to('/admin/accounts');
}

# ---- Invite: the invitation form and the add-account form ------------------------------------------------------------

sub admin_invite_page ($c, %o) { return $c->admin_render('admin_invite', active => 'invite', %o) }

# a reset link for an account, or an invitation when it has no password yet: mailed to the address, or shown for the
# admin to hand over any other way
sub admin_link ($c) {
    my $store = $c->app->store;
    my $a = _admin_target($c, $c->param('email')) or return $c->admin_accounts(error => 'No such account.');
    my $how  = ($c->param('how') // 'show') eq 'mail' ? 'mail' : 'show';
    my $kind = $store->password_hash($a->{account_id}) ? 'reset' : 'invite';
    my $raw  = $store->create_token($a->{account_id}, $kind, $kind eq 'reset' ? $c->app->reset_hours : $c->app->invite_days * 24);
    my $link = $c->link_base . "/reset/$raw";
    my $life = $kind eq 'reset' ? $c->app->reset_hours . ' hours' : $c->app->invite_days . ' days';
    if ($how eq 'mail') {
        eval { $c->app->mailer->send(to => $a->{email}, ($kind eq 'reset' ? $c->reset_mail($a, $link) : $c->invite_mail($a, $link))); 1 }
            or do { my $e = $@ =~ s/\s+$//r; eval { $store->mail_failed($a->{account_id}, $kind, $e) }; return $c->admin_account_page($a, error => "Could not mail $a->{email} ($e). Hand the link over yourself; it works once, for $life: $link") };
        $c->flash(notice => ($kind eq 'reset' ? 'A reset link' : 'An invitation') . " was mailed to $a->{email}; it works once, for $life.");
        return $c->redirect_to(account_url($a));
    }
    return $c->admin_account_page($a, notice => ($kind eq 'reset' ? 'Reset link' : 'Invitation link') . " for $a->{email}, once, for $life -- hand it over yourself: $link");
}

# a new account without a password, and its invitation link (mailed, or shown)
sub admin_invite ($c) {
    my $store = $c->app->store;
    my $email = lc($c->param('email') // ''); $email =~ s/^\s+|\s+$//g;
    my $name  = $c->param('name') // ''; $name =~ s/^\s+|\s+$//g;
    my $admin = $c->param('admin') ? 1 : 0;
    my $how   = ($c->param('how') // 'mail') eq 'show' ? 'show' : 'mail';
    return $c->admin_invite_page(error => "'$email' is not an email address.") unless $email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (defined(my $why = Hearth::Identity::Invites::reserved_refusal($email, Hearth::Identity::Invites::managed_domains($c->app->hearth)))) { return $c->admin_invite_page(error => $why) }
    return $c->admin_invite_page(error => "$email exists already.") if $store->find($email) || $store->find_alias($email);
    my $id = eval { $store->create(email => $email, display_name => (length $name ? $name : undef), secret_hash => undef, roles => [ 'user', ($admin ? 'admin' : ()) ], admin_second_factor => $c->app->admin_second_factor) };
    return $c->admin_invite_page(error => "$email could not be added: " . ($@ =~ s/\s+$//r)) unless defined $id;
    my $a = { account_id => $id, email => $email, display_name => (length $name ? $name : undef) };
    my $raw  = $store->create_token($id, 'invite', $c->app->invite_days * 24);
    my $link = $c->link_base . "/reset/$raw";
    my $life = $c->app->invite_days . ' days';
    my $made = eval { $store->find($email) } // { %$a, status => 'active' };
    if ($how eq 'mail') {
        eval { $c->app->mailer->send(to => $email, $c->invite_mail($a, $link)); 1 }
            or do { my $e = $@ =~ s/\s+$//r; eval { $store->mail_failed($id, 'invite', $e) }; return $c->admin_account_page($made, error => "$email added, but the invitation could not be mailed ($e). Hand the link over yourself; it works once, for $life: $link") };
        $c->flash(notice => "$email added" . ($admin ? ' with the admin role' : '') . "; an invitation was mailed, it works once, for $life.");
        return $c->redirect_to(account_url($a));
    }
    return $c->admin_account_page($made, notice => "$email added" . ($admin ? ' with the admin role' : '') . ". Invitation link, once, for $life -- hand it over yourself: $link");
}

# ---- Features: what the nodes report, and the buttons that ask them for something -----------------------------------

# the number in a version, for sorting; "in 12 days" / "expired 3 days ago" (Hearth::Identity::Admin)
sub vnum ($v) { return Hearth::Identity::Admin::vnum($v) }
sub days_text ($d) { return Hearth::Identity::Admin::days_text($d) }

# one card per feature of the overview (and any feature only the facts know), with a headline from the facts
sub admin_features ($c) {
    my $ov = $c->fleet_overview;
    return $c->admin_render('admin_features', active => 'features', cards => [ Hearth::Identity::Admin::feature_cards($ov, [ $c->facts ]) ], ov => $ov);
}

# /admin/features/<certificates|backups|mail|fleet>: the feature's page from its facts, with its buttons
sub admin_feature ($c) {
    my $name = $c->param('name') // '';
    return $c->admin_certificates if $name eq 'certificates';
    return $c->admin_backups      if $name eq 'backups';
    return $c->admin_mail         if $name eq 'mail';
    return $c->admin_upgrades     if $name eq 'fleet';
    return $c->reply->not_found;
}
# the bundles (one row per name) with Renew now, then every node's installed certificates
sub admin_certificates ($c) {
    my $r = Hearth::Identity::Admin::certificates([ $c->facts ]);
    return $c->admin_render('admin_certificates', active => 'certificates', bundles => $r->{bundles}, nodes => $r->{nodes});
}
# per node: the last archive (when, size, ok), the repository, how many archives, Back up now
sub admin_backups ($c) { return $c->admin_render('admin_backups', active => 'backups', nodes => [ Hearth::Identity::Admin::backups([ $c->facts ]) ]) }
# per node: the queue, the mailboxes and when their use was counted, the DKIM selectors
sub admin_mail ($c) { return $c->admin_render('admin_mail', active => 'mail', nodes => [ Hearth::Identity::Admin::mail([ $c->facts ]) ]) }
# every node's hearthd and the apt candidate, and Upgrade the fleet when a candidate is newer than some node's hearthd
sub admin_upgrades ($c) {
    my $r = Hearth::Identity::Admin::upgrades($c->fleet_overview, [ $c->facts ]);
    return $c->admin_render('admin_upgrades', active => 'upgrades', nodes => $r->{nodes}, candidate => $r->{candidate}, behind => $r->{behind}, masters => $r->{masters});
}

# ---- Activity: the identity audit log, newest first ------------------------------------------------------------------

# one audit row for the page: when, who, the event in words, the client (Hearth::Identity::Admin)
sub audit_row ($r) { return Hearth::Identity::Admin::audit_row($r) }
sub admin_activity ($c) {
    my $email = $c->param('email') // ''; $email =~ s/^\s+|\s+$//g;
    my $last = $c->param('last') // 50; $last = $last =~ /^\d+$/ ? $last + 0 : 50; $last = 500 if $last > 500; $last = 1 if $last < 1;
    my @rows = map { audit_row($_) } eval { $c->app->store->audit_rows((length $email ? (email => $email) : ()), limit => $last) };
    return $c->admin_render('admin_activity', active => 'activity', rows => \@rows, email => $email, last => $last);
}

# ---- Requests: the queue, and the POSTs that add to it -----------------------------------------------------------------

# a request row for the table
sub request_row ($r) { return Hearth::Identity::Admin::request_row($r) }

sub admin_requests ($c, %o) {
    my $rq = $c->app->requests;
    my @rows = map { request_row($_) } ($rq ? eval { $rq->list(limit => 50) } : ());
    $c->stash(rows => \@rows, requests_ok => ($rq ? 1 : 0), now => time);
    if ($c->param('fragment')) { $c->res->headers->cache_control('no-store'); return $c->render('requests_table', layout => undef) }
    return $c->admin_render('admin_requests', active => 'requests', %o);
}

# where a POST goes back to: a page of ours under /admin, else the queue
sub _admin_back ($back) { return (defined $back && $back =~ m{^/admin(?:/[A-Za-z0-9_./-]*)?(?:\?[A-Za-z0-9_.%=&@+-]*)?$} && $back !~ m{//}) ? $back : '/admin/requests' }

# POST /admin/requests: kind (one a button queues), its fields, target for a kind that names a node, back
sub admin_request_add ($c) {
    my $s = $c->current;
    my $kind = $c->param('kind') // '';
    my ($args, $target) = eval { Hearth::Identity::Admin::request_args($kind, sub ($f) { $c->param($f) }) };
    return $c->admin_requests(error => Hearth::Util::errmsg($@)) if $@;
    my $rq = $c->app->requests or return $c->admin_requests(error => NO_QUEUE);
    my $id = eval { $rq->add(kind => $kind, args => $args, target => $target, asked_by => $s->{email}) };
    return $c->admin_requests(error => 'Could not queue the request: ' . ($@ =~ s/\s+$//r)) unless defined $id;
    $c->flash(notice => 'queued: ' . request_words($kind, $args, $target) . '; a node takes it within a minute.');
    return $c->redirect_to(_admin_back($c->param('back')));
}

# POST /admin/requests/cancel: request_id -- a queued request only
sub admin_request_cancel ($c) {
    my $rq = $c->app->requests or return $c->admin_requests(error => NO_QUEUE);
    my $id = $c->param('request_id') // '';
    return $c->admin_requests(error => 'Which request?') unless $id =~ /^\d+$/;
    my $n = eval { $rq->cancel($id + 0) };
    $c->flash(notice => $n ? "Request $id is cancelled." : "Request $id was not queued any more: nothing to cancel.");
    return $c->redirect_to('/admin/requests');
}

sub form ($c) {
    # a session that may only set up a second factor (identity 014) is sent where that is done, not shown the form: an app that
    # bounced the person here lands them on the Security block, and the Security block alone
    if (my $s = $c->current) { if ($s->{enrol_only}) { $c->flash(notice => LIMITED_NOTICE); return $c->redirect_to('/account#security') } return $c->redirect_to('/standing') if banned($s) }
    # ?email= prefills the address (an app's login_hint through /oauth/authorize, or a link made for one person) when it is an address
    my $email = lc($c->param('email') // ''); $email =~ s/^\s+|\s+$//g; $email = '' unless $email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/ && length $email <= 254;
    $c->stash(error => undef, email => $email, next => $c->param('next') // '', notice => $c->flash('notice'));
    $c->render('form');
}

# ---- the click-to-block link -------------------------------------------------------------------

# the link the token names, or undef (unknown, too old, malformed, or no mail.block_links anywhere in the realm)
sub _block_link ($c) {
    my $raw = $c->param('token') // '';
    return undef unless $raw =~ /^[0-9a-f]{64}$/;
    return eval { $c->app->blocklinks->find($raw) };
}

# the link's recipients that are the visitor's, each with what the page can do about it:
#   block    an alias of theirs, still enabled; or an address at their own domain or one their catch-all
#            took (add a paused row; `kind` says which)
#   blocked  an alias of theirs that is paused already
#   primary  the account's own address: nothing to block
sub _block_entries ($c, $link, $s) {
    my $store = $c->app->store;
    my @out;
    for my $r (@{ $link->{recipients} // [] }) {
        next unless ref $r eq 'HASH' && ($r->{account_id} // -1) == $s->{account_id} && defined $r->{address};
        my $addr = lc $r->{address};
        if (($r->{kind} // '') eq 'primary' || lc($s->{email}) eq $addr) { push @out, { address => $addr, state => 'primary' }; next }
        my $a = eval { $store->find_alias($addr) };
        if ($a && $a->{account_id} != $s->{account_id}) { next }                  # became somebody else's since: not ours to touch
        push @out, { address => $addr, state => ($a && !($a->{enabled} // 1)) ? 'blocked' : 'block', kind => ($a ? 'alias' : ($r->{kind} // 'alias')) };
    }
    return @out;
}

# the page: mode owner (an address of the visitor's is on the link) or guest; offer = the visitor's addresses on the
# link not blocked yet, main = their own address when the message came to it, all_blocked = nothing left to offer
# because every one is blocked; the account's block list under it (blocked_rows), this link's token for "from this
# message's link". GET renders it; a POST that cannot go through renders it with the error.
sub _block_page ($c, $s, $link, %o) {
    my @entries = $c->_block_entries($link, $s);
    my @offer = grep { $_->{state} eq 'block' } @entries;
    my @main  = grep { $_->{state} eq 'primary' } @entries;
    my $mode  = @entries ? 'owner' : 'guest';
    $c->stash(s => $s, mode => $mode, offer => \@offer, main => \@main, all_blocked => (!@offer && grep { $_->{state} eq 'blocked' } @entries) ? 1 : 0,
              blocked => [ $mode eq 'owner' ? blocked_rows($c->masked_addresses) : () ],
              error => $o{error}, notice => $o{notice} // $c->flash('notice'));
    return $c->render('block', status => $o{status} // 200);
}

sub block_form ($c) {
    $c->res->headers->cache_control('no-store');
    my $s = $c->current or return $c->redirect_to('/login?next=' . Mojo::Util::url_escape($c->req->url->path->to_string));
    my $link = $c->_block_link or return $c->render('block_invalid', status => 404);
    return $c->_block_page($s, $link);
}

# same_origin ran already; then the sign-in, the link, and that every chosen address is the visitor's. Done, back to
# the page (a redirect, so a reload repeats nothing), where the addresses now sit in the block list.
sub block ($c) {
    $c->res->headers->cache_control('no-store');
    my $s = $c->current or return $c->redirect_to('/login?next=' . Mojo::Util::url_escape($c->req->url->path->to_string));
    my $link = $c->_block_link or return $c->render('block_invalid', status => 404);
    my %can = map { $_->{address} => $_ } grep { $_->{state} eq 'block' } $c->_block_entries($link, $s);
    my @chosen = grep { length } map { lc } @{ $c->every_param('address') };
    return $c->_block_page($s, $link, error => 'Tick at least one address to block.', status => 400) unless @chosen;
    if (my @bad = grep { !$can{$_} } @chosen) { return $c->_block_page($s, $link, error => "Not one of your addresses on this link: @bad", status => 403) }
    my $store = $c->app->store;
    my (@done, @failed);
    for my $addr (@chosen) {
        eval { $store->block_alias($s->{account_id}, $addr, via => 'block_link', link => $link->{token}, domains => $c->app->mail_domains); push @done, $addr; 1 } or push @failed, "$addr (" . ($@ =~ s/\s+$//r) . ')';
    }
    return $c->_block_page($s, $link, error => 'Could not block: ' . join('; ', @failed), status => 400) if @failed && !@done;
    $c->flash(notice => 'Blocked: ' . join(', ', @done) . '. Mail to ' . (@done == 1 ? 'it' : 'them') . ' is refused from now on.' . (@failed ? ' Could not block: ' . join('; ', @failed) : ''));
    return $c->redirect_to('/block/' . $link->{token});
}

# ...and a row's Unblock on the same page: the paused row of theirs is resumed, back to the page, where the address
# is offered again above (a fresh visit would offer it too)
sub block_unblock ($c) {
    $c->res->headers->cache_control('no-store');
    my $s = $c->current or return $c->redirect_to('/login?next=' . Mojo::Util::url_escape($c->req->url->path->to_string));
    my $link = $c->_block_link or return $c->render('block_invalid', status => 404);
    my $address = lc($c->param('address') // ''); $address =~ s/^\s+|\s+$//g;
    my $n = eval { $c->app->store->unblock_alias($s->{account_id}, $address, via => 'block_link') };
    return $c->_block_page($s, $link, error => "$address is not a blocked address of yours.", status => 400) unless $n;
    $c->flash(notice => "$address is unblocked: mail to it reaches you again.");
    return $c->redirect_to('/block/' . $link->{token});
}

# ---- forgotten passwords and invitations ----------------------------------------------------------

# where our links start: the address this request came to (nginx hands the scheme over)
# ---- the lock (docs/login.md "Locking an account"; Hearth::Identity::Lock) -------------------------------------------------

# the sign-in page's answer to a locked account whose password was right: the words (an administrator's account: the one line
# that says where to unlock it, nothing else), 403, no session
sub locked_answer ($c, $a, $next) {
    my $store = $c->app->store;
    eval { $store->audit($a->{account_id}, 'login.refused', { client => $c->tx->remote_address, reason => 'locked' }) } if $store->can('audit');
    my %w = Hearth::Identity::Lock::words($store, $c->app->hearth, $a, base => $c->link_base);
    $c->stash(error => $w{error}, email => $a->{email}, next => $next);
    return $c->render('form', status => 403);
}
# the public doors' throttle: 429 with the page, or 0 when the client may go on
sub lock_throttled ($c, $template, %stash) {
    return 0 unless Hearth::Identity::Lock::throttled($c->app->store, $c->tx->remote_address);
    $c->res->headers->header('Retry-After' => Hearth::Identity::Lock::CLIENT_MINUTES * 60);
    $c->stash(error => 'Too many tries from here. Wait ' . Hearth::Identity::Lock::CLIENT_MINUTES . ' minutes and try again.', notice => undef, %stash);
    $c->render($template, status => 429);
    return 1;
}
# GET /lock/<token>: what the button does, for whom; changes nothing (link scanners fetch every URL in a message)
sub lock_form ($c) {
    $c->res->headers->cache_control('no-store');
    my $t = eval { Hearth::Identity::Lock::token($c->app->store, $c->param('token'), 'lock') };
    $c->stash(t => $t, done => undef, error => undef);
    return $c->render('lock', status => ($t ? 200 : 404));
}
# POST /lock/<token>: locked, the link spent
sub lock_link ($c) {
    $c->res->headers->cache_control('no-store');
    return if $c->lock_throttled('lock', t => undef, done => undef);
    my $r = eval { Hearth::Identity::Lock::lock_by_link($c->app->store, $c->param('token'), client => $c->tx->remote_address) };
    $c->app->log->error('the lock link could not lock: ' . Hearth::Util::errmsg($@)) if $@;
    unless ($r) { $c->stash(t => undef, done => undef, error => undef); return $c->render('lock', status => 404) }
    $c->app->log->warn('account ' . Hearth::Util::one_line($r->{email}) . ' locked from a notice mail\'s link by ' . $c->tx->remote_address);
    my $a = eval { $c->app->store->find_by_id($r->{account_id}) } // { account_id => $r->{account_id}, email => $r->{email} };
    $c->stash(t => { email => $r->{email} }, done => 1, error => undef, how => Hearth::Identity::Lock::unlock_how($c->app->store, $c->app->hearth, $a, base => $c->link_base));
    return $c->render('lock');
}
# GET /unlock: the ways back -- a code to the recovery address, or a request to the administrators
sub unlock_form ($c, %o) {
    $c->res->headers->cache_control('no-store');
    $c->stash(error => $o{error}, notice => $o{notice}, email => $o{email} // ($c->param('email') // ''), step => $o{step} // '');
    return $c->render('unlock', status => $o{status} // 200);
}
sub _unlock_email ($c) { my $e = lc($c->param('email') // ''); $e =~ s/^\s+|\s+$//g; return $e }
# POST /unlock/code: the same words whatever the address is
sub unlock_send_code ($c) {
    my $email = $c->_unlock_email;
    return if $c->lock_throttled('unlock', email => $email, step => '');
    my $sent = eval { Hearth::Identity::Lock::send_code($c->app->store, $c->app->hearth, $email, client => $c->tx->remote_address, mailer => $c->app->mailer, base => $c->link_base) };
    $c->app->log->warn('an unlock code could not be sent: ' . Hearth::Util::errmsg($@)) if $@;
    return $c->unlock_form(email => $email, step => 'code', notice => "If $email is a locked account with a confirmed recovery address, a code is on its way there: type it below. It works for " . Hearth::Identity::Lock::CODE_MINUTES . ' minutes.');
}
# POST /unlock: the address and the code
sub unlock_with_code ($c) {
    my $email = $c->_unlock_email;
    return if $c->lock_throttled('unlock', email => $email, step => 'code');
    my $a = eval { Hearth::Identity::Lock::unlock_with_code($c->app->store, $email, $c->param('code'), client => $c->tx->remote_address) };
    return $c->unlock_form(email => $email, step => 'code', error => 'That code is not right, or it ran out. Ask for a new one, or ask the administrators below.', status => 403) unless $a;
    $c->app->log->info('account ' . Hearth::Util::one_line($a->{email}) . ' unlocked with a mailed code from ' . $c->tx->remote_address);
    $c->flash(notice => "$a->{email} is unlocked. Sign in -- and if you did not lock it yourself, change your password now.");
    return $c->redirect_to('/login');
}
# POST /unlock/request: by the address; the same words whatever it is
sub unlock_request ($c) {
    my $email = $c->_unlock_email;
    return if $c->lock_throttled('unlock', email => $email, step => '');
    eval { Hearth::Identity::Lock::request($c->app->store, email => $email, note => scalar $c->param('note'), client => $c->tx->remote_address, via => 'page') };
    $c->app->log->warn('an unlock request could not be recorded: ' . Hearth::Util::errmsg($@)) if $@;
    return $c->unlock_form(email => '', notice => "If $email is a locked account, the administrators have your request now. You hear from them by mail; nothing else to do here.");
}
# GET /unlock/request/<token> (the lock mail's link): a box for a few words; POST files the request
sub unlock_request_form ($c) {
    $c->res->headers->cache_control('no-store');
    my $t = eval { Hearth::Identity::Lock::token($c->app->store, $c->param('token'), 'unlockreq') };
    $c->stash(t => $t, done => undef, error => undef);
    return $c->render('unlock_request', status => ($t ? 200 : 404));
}
sub unlock_request_token ($c) {
    $c->res->headers->cache_control('no-store');
    return if $c->lock_throttled('unlock_request', t => undef, done => undef);
    my $t = eval { Hearth::Identity::Lock::token($c->app->store, $c->param('token'), 'unlockreq') };
    my $rid = $t ? eval { Hearth::Identity::Lock::request($c->app->store, token => scalar $c->param('token'), note => scalar $c->param('note'), client => $c->tx->remote_address) } : undef;
    $c->stash(t => $t, done => ($rid ? 1 : undef), error => ($t && !$rid ? 'The request could not be filed: the account is not locked any more.' : undef));
    return $c->render('unlock_request', status => ($t ? 200 : 404));
}
# POST /account/lock: the signed-in person locks their own account (the session and everything else goes with it)
sub account_lock ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    return $c->account(error => 'Type LOCK to confirm.') unless uc($c->param('confirm') // '') eq 'LOCK';
    my $r = eval { Hearth::Identity::Lock::lock($store, $s->{account_id}, how => 'page', client => $c->tx->remote_address, why => scalar $c->param('why')) }
        or return $c->account(error => 'The account could not be locked: ' . Hearth::Util::errmsg($@));
    $c->cookie($c->app->cookie_name => '', { %{ $c->_cookie_opts }, expires => 1 });
    my $a = eval { $store->find_by_id($s->{account_id}) } // $s;
    $c->stash(t => { email => $s->{email} }, done => 1, error => undef, how => Hearth::Identity::Lock::unlock_how($store, $c->app->hearth, $a, base => $c->link_base));
    return $c->render('lock');
}
# POST /admin/accounts/lock and /admin/accounts/unlock: email (why for a lock)
sub admin_lock ($c) {
    my $s = $c->current;
    my $a = _admin_target($c, $c->param('email')) or return $c->admin_accounts(error => 'No such account.');
    return $c->admin_account_page($a, error => 'Lock your own account from your account page (Security), not from here.') if $a->{account_id} == $s->{account_id};
    my $r = eval { Hearth::Identity::Lock::lock($c->app->store, $a->{account_id}, how => 'admin', by => $s->{email}, why => scalar $c->param('why'), client => $c->tx->remote_address) }
        or return $c->admin_account_page($a, error => 'Could not lock it: ' . Hearth::Util::errmsg($@));
    $c->flash(notice => $r->{already} ? "$a->{email} was locked already." : "$a->{email} is locked: signed out everywhere, " . Hearth::Identity::Store::revoked_words($r->{revoked}, all => 1) . '; nothing signs in or is sent until it is unlocked; mail still arrives.');
    return $c->redirect_to(account_url($a));
}
sub admin_unlock ($c) {
    my $s = $c->current;
    my $a = _admin_target($c, $c->param('email')) or return $c->admin_accounts(error => 'No such account.');
    my $r = eval { Hearth::Identity::Lock::unlock($c->app->store, $a->{account_id}, how => 'admin', by => $s->{email}) }
        or return $c->admin_account_page($a, error => 'Could not unlock it: ' . Hearth::Util::errmsg($@));
    $c->flash(notice => $r->{already} ? "$a->{email} was not locked." : "$a->{email} is unlocked: it can sign in again; it was told by mail.");
    return $c->redirect_to(account_url($a));
}
# POST /admin/unlock-requests: id, answer=approve|deny, note
sub admin_unlock_answer ($c) {
    my $s = $c->current;
    my $r = eval { Hearth::Identity::Lock::answer($c->app->store, scalar $c->param('id'), scalar $c->param('answer'), by => $s->{email}, note => scalar $c->param('note'), via => 'page') }
        or return $c->admin_accounts(error => ucfirst(Hearth::Util::errmsg($@) =~ s/\.?\s*$//r) . '.');
    $c->flash(notice => "The request of $r->{email} is " . ($r->{state} eq 'approved' ? 'approved: the account is unlocked and was told by mail.' : 'turned down: the account stays locked and was told by mail.'));
    return $c->redirect_to('/admin/accounts#unlock-requests');
}

sub link_base ($c) {
    my $u = $c->req->url->to_abs;
    my $scheme = $c->req->headers->header('X-Forwarded-Proto') // $u->scheme // 'http';
    my $host = $u->host // ('login.' . $c->app->base_domain);
    my $port = $u->port;
    return "$scheme://$host" . (($port && $port != 80 && $port != 443) ? ":$port" : '');
}

# $recovery: the message goes to the account's recovery address, not its own, and says so
sub reset_mail ($c, $a, $link, $recovery = 0) {
    my $bd = $c->app->base_domain;
    return (subject => "Reset your password at $bd",
            body => "Hello,\n\nSomeone -- hopefully you -- asked to reset the password of $a->{email} at $bd.\nSet a new one here; the link works once, for " . $c->app->reset_hours . " hours:\n\n  $link\n\n"
                  . ($recovery ? "This message came to you because this address is the recovery address of $a->{email}.\n" : '')
                  . "If that was not you, nothing happens: your password stays as it is.\n");
}
sub invite_mail ($c, $a, $link) {
    my $bd = $c->app->base_domain;
    my %m = (subject => "Your account at $bd",
             body => 'Hello' . (defined $a->{display_name} && length $a->{display_name} ? " $a->{display_name}" : '') . ",\n\nAn account was made for you at $bd: $a->{email}.\nSet your password here; the link works once, for " . $c->app->invite_days . " days:\n\n  $link\n\nThen sign in at " . $c->link_base . "/login\n");
    # ---- app connect ---- the phone app's connect link, and its QR attached (Hearth::Login::Connect; nothing when features.login.app is off)
    my %w = Hearth::Login::Connect::welcome_parts($c->app->hearth, $a->{email});
    if (%w) { $m{body} .= "\n$w{text}"; $m{attachments} = $w{attachments} if $w{attachments} }
    # ---- end app connect ----
    return %m;
}

sub forgot_form ($c) {
    $c->stash(error => undef, notice => undef, email => '');
    $c->render('forgot');
}

# the answer is the same whether or not the address has an account; the mail goes only when it does
sub forgot ($c) {
    my $email = lc($c->param('email') // ''); $email =~ s/^\s+|\s+$//g;
    my $store = $c->app->store;
    my $client = $c->tx->remote_address;
    my $asked = eval { $store->recent_token_requests($client, 15) } // 0;
    if ($asked >= 5) {
        $c->res->headers->header('Retry-After' => 900);
        $c->stash(error => 'Too many requests from here. Wait 15 minutes and try again.', notice => undef, email => $email);
        return $c->render('forgot', status => 429);
    }
    $store->reset_requested($email, $client);
    my $a = $email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/ ? eval { $store->find($email) } : undef;
    if ($a && $a->{status} eq 'active') {
        my $raw  = $store->create_token($a->{account_id}, 'reset', $c->app->reset_hours);
        my $link = $c->link_base . "/reset/$raw";
        # to the recovery address when one is set (identity 010): the mailbox here is what the person may be locked out of --
        # but only a CONFIRMED one, and one confirmed RECOVERY_SETTLE_DAYS ago or more (or the account has a second factor,
        # which the change of address needed): an address someone else pointed the account at with a stolen session must not
        # receive the link (the review of 2026-12-31, S1). Otherwise the mailbox here; the page says the same either way.
        my $rec = $store->can('recovery_address') ? eval { $store->recovery_address($a->{account_id}) } : undef;
        my $to = ($rec && $rec->{confirmed} && ($rec->{settled} || $c->any_factor($a->{account_id}))) ? $rec->{address} : $a->{email};
        my %mail = $c->reset_mail($a, $link, lc $to ne lc $a->{email});
        my ($app, $id, $who) = ($c->app, $a->{account_id}, $a->{email});
        # the mail goes once the answer is out: the time the page takes must not say whether the address has an account
        # (security review 2026-12-30, #10)
        $c->tx->once(finish => sub (@) {
            eval { $app->mailer->send(to => $to, %mail); 1 } or do {
                my $e = $@; $app->log->error("reset mail to $who failed: $e");
                eval { $store->mail_failed($id, 'reset', $e) };
            };
        });
    }
    $c->stash(notice => "If $email has an account here, a message with a link is on its way. The link works for " . $c->app->reset_hours . ' hours.', error => undef, email => '');
    return $c->render('forgot');
}

sub _token ($c) {
    my $raw = $c->param('token') // '';
    return undef unless $raw =~ /^[A-Za-z0-9]{32,128}$/;
    return eval { $c->app->store->token($raw) };
}

# a link that sets a password: a reset or an invitation -- never another kind of one-time link (a recovery address's
# confirmation, a notice's lock link: identity 030), whose holder must not get a password out of it
sub _password_token ($c) { my $t = $c->_token; return ($t && ($t->{kind} // '') =~ /^(?:reset|invite)$/) ? $t : undef }
sub reset_form ($c) {
    my $t = $c->_password_token or return $c->render('expired', status => 404);
    $c->stash(t => $t, error => undef);
    return $c->render('reset');
}

sub reset ($c) {
    my $t = $c->_password_token or return $c->render('expired', status => 404);
    my $store = $c->app->store;
    my ($new, $again) = map { $c->param($_) // '' } qw(password password2);
    $c->stash(t => $t);
    if (defined(my $why = $c->password_refusal($new, email => $t->{email}, name => $t->{display_name}))) { return $c->render('reset', error => $why, status => 400) }
    return $c->render('reset', error => 'The two copies differ.', status => 400) if $new ne $again;
    # a locked (identity 030), suspended or archived account takes no password from a link: an intruder's link must not
    # overtake the lock or the administrator (the review of 2026-12-31, S9); the words say so, the link stays unspent
    if (defined $t->{locked_at}) {
        my %w = Hearth::Identity::Lock::words($store, $c->app->hearth, $t, base => $c->link_base);
        return $c->render('reset', error => 'This account is locked: a link cannot set its password. ' . ($w{admin} ? $w{error} : Hearth::Identity::Lock::unlock_how($store, $c->app->hearth, $t, base => $c->link_base)), status => 403);
    }
    return $c->render('reset', error => "This account is $t->{status}: its password cannot be set with a link. An administrator restores it first.", status => 410) unless $t->{status} eq 'active';
    $store->set_password($t->{account_id}, Hearth::Identity::Password::hash($new), ($store->can('lock_cols') ? (link => $t->{kind}) : ()));
    $store->spend_token($c->param('token'));
    # a reset is for someone who may have lost control of the account: every session, personal API token, connected app
    # (the phone apps included: they sign in again) and trusted browser goes with the old password (security review
    # 2026-12-30, #2); the page says what went
    my $sec = $c->security;
    my $n = $c->revoke_access($t->{account_id}, keep => '', reason => $t->{kind} eq 'invite' ? 'invite' : 'reset', via => 'page',
                              tokens => $sec->{reset_revokes_tokens}, apps => $sec->{reset_revokes_apps}, browsers => $sec->{reset_revokes_browsers});
    $c->flash(notice => $t->{kind} eq 'invite' ? 'Your password is set. Sign in with it.'
                      : 'Password changed. ' . ucfirst(Hearth::Identity::Store::revoked_words($n, all => 1)) . '. Sign in with the new password' . ($n->{apps} ? '; apps you disconnected here ask you to allow them again' : '') . '.');
    return $c->redirect_to('/login');
}

sub login ($c) {
    my $email = $c->param('email') // '';
    my $pw    = $c->param('password') // '';
    my $next  = $c->param('next') // '';
    my $store = $c->app->store;
    # too many failures lately, for this address or from this client: refuse before even checking
    my $client = $c->tx->remote_address;
    my $t = $c->throttle($email, $client);
    if ($t->{by} && !$c->trusted_past_throttle($email, $client, $t)) {
        eval { $store->login_throttled($email, $client) };
        # one journal line per refusal, for the badips feature's rules (docs/badips.md): "throttled" only when this client's own
        # failures reached the limit -- an account under attack from elsewhere must not get its owner's address banned
        $c->app->log->warn(Hearth::Util::throttle_words($email, $client, $t->{by} eq 'client'));
        $c->stash(error => "Too many failed sign-ins for this address or from here. Wait $t->{minutes} minutes and try again.", email => $email, next => $next);
        $c->res->headers->header('Retry-After' => $t->{minutes} * 60);
        return $c->render('form', status => 429);
    }
    my $a = $email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/ ? eval { $store->find($email) } : undef;
    # an unknown address or an inactive account costs the same password check as a wrong password (security review 2026-12-30, #10)
    my $ok = ($a && $a->{status} eq 'active') ? Hearth::Identity::Password::check($pw, $store->password_hash($a->{account_id})) : Hearth::Identity::Password::check($pw, undef);
    if (!$ok) {
        $store->login_failed($email, $c->tx->remote_address);
        $c->app->log->warn('sign-in failed for ' . Hearth::Util::one_line($email) . " from $client");
        $c->stash(error => 'That email and password do not match an active account.', email => $email, next => $next);
        return $c->render('form', status => 401);
    }
    # a locked account (identity 030): the right password hears that it is locked and how to unlock it, and nothing opens
    return $c->locked_answer($a, $next) if defined $a->{locked_at};
    # the second factor (identity 011/013): an account with a confirmed factor is asked for it before any session exists --
    # unless this browser was trusted for 30 days (the cookie's token, bound to the account)
    if ($c->any_factor($a->{account_id})) {
        my $trusted = $c->trusted_browser_of($a->{account_id});
        unless ($trusted) {
            my $ch = eval { $store->create_challenge($a->{account_id}, kind => 'login', client => $client, user_agent => scalar $c->req->headers->user_agent, next => $c->_safe_next($next)) };
            if ($ch) {
                $c->cookie(ATTEMPT_COOKIE() => $ch->{attempt}, { %{ $c->_cookie_opts }, expires => time + Hearth::Identity::Store::MAIL_CODE_MINUTES * 60 });
                return $c->redirect_to('/login/second-factor');
            }
            $c->app->log->error('the second factor could not be asked for: ' . Hearth::Util::errmsg($@));
            $c->stash(error => 'The second factor could not be asked for on this node; its log says why.', email => $email, next => $next);
            return $c->render('form', status => 500);
        }
        return $c->start_session($a, $next, factor => 'trusted');
    }
    return $c->start_session($a, $next);
}

sub logout ($c) {
    if (my $id = $c->cookie($c->app->cookie_name)) { eval { $c->app->store->delete_session($id) } }
    $c->cookie($c->app->cookie_name => '', { %{ $c->_cookie_opts }, expires => 1 });
    return $c->redirect_to('/login');
}

sub whoami ($c) {
    $c->res->headers->cache_control('no-store');
    my $s = $c->current or return $c->render(json => { error => 'not signed in' }, status => 401);
    # an enrolment-only session (identity 014) is nobody to every other site: 401, and the login sends them to enrol
    return $c->render(json => { error => LIMITED_JSON }, status => 401) if $s->{enrol_only};
    # a banned account is nobody to every other site: 401, and the login sends it to its page
    return $c->render(json => { error => BANNED_JSON }, status => 401) if banned($s);
    # a site for one role asks for it (?role=admin, from the web feature's role => on the site): 403 keeps the door
    # shut without sending the account to sign in again (it is signed in; it is just not that)
    if (my $need = $c->param('role')) { return $c->render(json => { error => "needs the $need role" }, status => 403) unless grep { $_ eq $need } split /,/, ($s->{roles} // '') }
    # headers too: nginx's auth_request hands them to the protected app
    my $h = $c->res->headers;
    $h->header('X-Hearth-Account' => $s->{account_id});
    $h->header('X-Hearth-Email' => $s->{email});
    $h->header('X-Hearth-Roles' => $s->{roles} // '');
    $c->render(json => { account_id => $s->{account_id}, email => $s->{email}, display_name => $s->{display_name},
                         roles => [ grep { length } split /,/, $s->{roles} // '' ], expires_at => "$s->{expires_at}" });
}

# ---- OAuth2 provider --------------------------------------------------------------------
# The authorization-code flow with a userinfo endpoint, nothing more: a registered client (its id, secret
# hash and the one redirect URI it may use are in identity.oauth_clients) sends the browser here; a signed-in
# visitor gets a code at once, a stranger signs in first (the same session as every other site). The client
# trades the code for tokens; the access token answers /oauth/userinfo (the client) and /oauth/introspect
# (Dovecot, for XOAUTH2 mail sign-ins). Tokens die with the session: one logout, everywhere.

sub _oauth_redirect ($c, $uri, %q) {
    my $u = Mojo::URL->new($uri);
    $u->query->merge(map { defined $q{$_} && length $q{$_} ? ($_ => $q{$_}) : () } sort keys %q);
    $c->res->headers->cache_control('no-store');
    return $c->redirect_to($u->to_string);
}

# the client an authorize request names, or undef after a plain 400 (there is no trusted place to send the error yet)
sub _oauth_client_named ($c) {
    my $id = $c->param('client_id') // '';
    my $client = length $id ? eval { $c->app->store->oauth_client($id) } : undef;
    $c->render(text => "Unknown OAuth client.\n", status => 400) unless $client;
    return $client;
}
sub oauth_authorize ($c) {
    $c->res->headers->cache_control('no-store');
    my $client = $c->_oauth_client_named or return;
    # an app that registered itself (or was registered as one): OAuth 2.1 -- PKCE, the consent page (Hearth::Login::OAuth)
    return Hearth::Login::OAuth::authorize($c, $client) if ($client->{kind} // 'suite') eq 'app';
    my %p = map { $_ => ($c->param($_) // '') } qw(response_type client_id redirect_uri scope state);
    return $c->render(text => "The redirect URI is not the one registered for this client.\n", status => 400) unless $p{redirect_uri} eq $client->{redirect_uri};
    return $c->_oauth_redirect($p{redirect_uri}, error => 'unsupported_response_type', state => $p{state}) unless $p{response_type} eq 'code';
    my $s = $c->current;
    $s = undef if $s && ($s->{enrol_only} || banned($s));      # a session that may only enrol a factor (or a banned account) opens no app (the login then sends it on)
    $s or return $c->redirect_to(Hearth::Login::OAuth::login_url($c, $c->req->url->to_string));   # login_hint prefills the address
    my $code = Hearth::Login::App::_random(48);
    $c->app->store->create_oauth_code(code => $code, client_id => $client->{client_id}, session_id => $s->{session_id}, account_id => $s->{account_id}, redirect_uri => $p{redirect_uri}, minutes => 5);
    return $c->_oauth_redirect($p{redirect_uri}, code => $code, state => $p{state});
}

# POST /oauth/authorize: the consent page's Allow or Deny (an app's flow alone; a realm client has no consent page)
sub oauth_consent ($c) {
    $c->res->headers->cache_control('no-store');
    my $client = $c->_oauth_client_named or return;
    return $c->render(text => "This client has no consent page.\n", status => 400) unless ($client->{kind} // 'suite') eq 'app';
    return Hearth::Login::OAuth::consent($c, $client);
}
sub oauth_register ($c) { return Hearth::Login::OAuth::register($c) }
sub oauth_revoke ($c)   { return Hearth::Login::OAuth::revoke($c) }
sub oauth_metadata ($c) { return Hearth::Login::OAuth::render_metadata($c, Hearth::Login::OAuth::metadata($c->app->base_domain, registration => Hearth::Login::OAuth::settings($c->app)->{registration})) }

sub oauth_token ($c) {
    $c->res->headers->cache_control('no-store');
    my $store = $c->app->store;
    # the client: its id and secret in the body or as HTTP Basic -- a public client (an app) by its id alone, a realm client
    # with its secret (Hearth::Login::OAuth::client_of)
    my ($client, $why) = Hearth::Login::OAuth::client_of($c);
    return $c->render(json => { error => 'invalid_client', error_description => $why }, status => 401) unless $client;
    return Hearth::Login::OAuth::token($c, $client) if ($client->{kind} // 'suite') eq 'app';
    my $grant = $c->param('grant_type') // '';
    my ($session_id, $account_id);
    if ($grant eq 'authorization_code') {
        my $code = $store->take_oauth_code($c->param('code'));
        return $c->render(json => { error => 'invalid_grant' }, status => 400)
            unless $code && $code->{client_id} eq $client->{client_id} && ($c->param('redirect_uri') // '') eq $code->{redirect_uri};
        ($session_id, $account_id) = @$code{qw(session_id account_id)};
    }
    elsif ($grant eq 'refresh_token') {
        my $raw = $c->param('refresh_token');
        my $t = $store->oauth_token($raw, 'refresh');
        return $c->render(json => { error => 'invalid_grant' }, status => 400) unless $t && $t->{client_id} eq $client->{client_id};
        $store->delete_oauth_token($raw);                      # one use: the new pair replaces it
        ($session_id, $account_id) = @$t{qw(session_id account_id)};
    }
    else { return $c->render(json => { error => 'unsupported_grant_type' }, status => 400) }
    my ($access, $refresh) = (Hearth::Login::App::_random(48), Hearth::Login::App::_random(48));
    my $ttl = $c->app->oauth_access_seconds;
    $store->create_oauth_token(token => $access,  kind => 'access',  client_id => $client->{client_id}, session_id => $session_id, account_id => $account_id, seconds => $ttl);
    $store->create_oauth_token(token => $refresh, kind => 'refresh', client_id => $client->{client_id}, session_id => $session_id, account_id => $account_id, seconds => $c->app->session_days * 86400);
    return $c->render(json => { access_token => $access, token_type => 'Bearer', expires_in => $ttl, refresh_token => $refresh, scope => 'email' });
}

sub _oauth_bearer ($c) {
    my ($raw) = ($c->req->headers->authorization // '') =~ /^Bearer\s+([A-Za-z0-9._~+\/=-]+)$/;
    $raw //= $c->param('token');
    return (defined $raw && length $raw) ? eval { $c->app->store->oauth_token($raw, 'access') } : undef;
}

sub oauth_userinfo ($c) {
    $c->res->headers->cache_control('no-store');
    my $t = $c->_oauth_bearer or do { $c->res->headers->www_authenticate('Bearer'); return $c->render(json => { error => 'invalid_token' }, status => 401) };
    return $c->render(json => { sub => "$t->{account_id}", email => $t->{email}, email_verified => \1, name => $t->{display_name} // $t->{email} });
}

# RFC 7662 shape; Dovecot's oauth2 passdb asks with the token as a bearer (introspection_mode = auth)
sub oauth_introspect ($c) {
    $c->res->headers->cache_control('no-store');
    my $t = $c->_oauth_bearer or return $c->render(json => { active => \0 });
    return $c->render(json => { active => \1, username => $t->{email}, email => $t->{email}, sub => "$t->{account_id}", client_id => $t->{client_id}, exp => $t->{expires} + 0, token_type => 'Bearer' });
}

# nginx's auth_request for a site with auth: basic. Cookie or bearer first; else
# HTTP Basic: email + password against the account, with the sign-in throttle, the
# password check remembered for 10 minutes (a calendar client sends it with every
# request; the account's status is read every time, so disabling it works at once).
sub auth ($c) {
    $c->res->headers->cache_control('no-store');
    my $s = $c->current;
    if (!$s && (my ($cred) = ($c->req->headers->authorization // '') =~ /^Basic\s+([A-Za-z0-9+\/=]+)\s*$/)) {
        my ($email, $pw) = split /:/, Mojo::Util::b64_decode($cred), 2;
        $s = $c->basic_session($email, $pw) if defined $pw && length $email;
        return if $c->res->code;                       # throttled: answered already
    }
    unless ($s) {
        $c->res->headers->www_authenticate('Basic realm="' . $c->app->base_domain . '"');
        return $c->render(json => { error => 'not signed in' }, status => 401);
    }
    # an enrolment-only session (identity 014): 401 to every site behind the login, which sends the person to the login and the
    # login to the Security block -- the one place such a session may go
    return $c->render(json => { error => LIMITED_JSON }, status => 401) if $s->{enrol_only};
    # a banned account is nobody to every other site: 401, and the login sends it to its page
    return $c->render(json => { error => BANNED_JSON }, status => 401) if banned($s);
    # a site for one role asks for it (?role=admin, from the web feature's role => on the site): 403 keeps the door
    # shut without sending the account to sign in again (it is signed in; it is just not that)
    if (my $need = $c->param('role')) { return $c->render(json => { error => "needs the $need role" }, status => 403) unless grep { $_ eq $need } split /,/, ($s->{roles} // '') }
    my $h = $c->res->headers;
    $h->header('X-Hearth-Account' => $s->{account_id});
    $h->header('X-Hearth-Email' => $s->{email});
    $h->header('X-Hearth-Roles' => $s->{roles} // '');
    $h->header('X-Remote-User' => lc $s->{email});      # one spelling for the stock apps behind it (Radicale's folder is named by it)
    $c->render(json => { account_id => $s->{account_id}, email => $s->{email}, display_name => $s->{display_name},
                         roles => [ grep { length } split /,/, $s->{roles} // '' ], via => ($s->{basic} ? 'basic' : $s->{api_token} ? 'token' : 'session'),
                         ($s->{basic} ? (credential => (defined $s->{app_password} ? 'app_password' : 'password')) : ()) });
}

sub basic_session ($c, $email, $pw) {
    my $store = $c->app->store;
    my $client = $c->tx->remote_address;
    my $t = $c->throttle($email, $client);
    if ($t->{by}) {
        eval { $store->login_throttled($email, $client) };
        $c->app->log->warn(Hearth::Util::throttle_words($email, $client, $t->{by} eq 'client'));
        $c->res->headers->header('Retry-After' => $t->{minutes} * 60);
        $c->render(json => { error => "too many failed sign-ins; wait $t->{minutes} minutes" }, status => 429);
        return undef;
    }
    my $a = $email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/ ? eval { $store->find($email) } : undef;
    unless ($a && $a->{status} eq 'active') { Hearth::Identity::Password::check($pw, undef); return $c->_basic_fail($email, $client) }   # the same time as a wrong password
    # a locked account opens nothing (identity 030); not a failure of the password, so not counted
    if (defined $a->{locked_at}) { Hearth::Identity::Password::check($pw, undef); return undef }
    my $cache = $c->app->{basic_cache} //= {};
    my $now = time;
    my $cached = sub ($key) { return ($cache->{$key} && $cache->{$key}{until} > $now && $cache->{$key}{account_id} == $a->{account_id}) ? 1 : 0 };
    my $remember = sub ($key, @audit) {
        return if $cached->($key);
        delete @$cache{ grep { $cache->{$_}{until} <= $now } keys %$cache } if keys %$cache > 500;
        $cache->{$key} = { account_id => $a->{account_id}, until => $now + 600 };
        eval { $store->basic_ok($a->{account_id}, $client, @audit) };
    };
    my $who = sub (%more) { return { account_id => $a->{account_id}, email => $a->{email}, display_name => $a->{display_name}, status => $a->{status},
                                     roles => join(',', eval { $store->roles_of($a->{account_id}) }), basic => 1, %more } };
    # App passwords (identity 031; docs/login.md "App passwords"): on a service door -- calendar.<bd> (CalDAV and CardDAV) and
    # the webdav daemon (files), which say so in X-Hearth-Service -- an app password of that scope opens it, tried first (only
    # text shaped like one, and only a live row with its first four characters costs a hash); then the account's rule on the
    # main password: refused once the requirement holds and its grace is over, a notice a day while the grace runs. Any other
    # site behind HTTP Basic takes the main password alone, as before.
    my $svc = $c->req->headers->header('X-Hearth-Service') // '';
    $svc = ($svc =~ /^(calendar|files)$/) ? $1 : undef;
    my $grace;
    if (defined $svc && $store->can('dbh') && eval { require Hearth::Identity::AppPasswords; Hearth::Identity::AppPasswords::ready($store) }) {
        if (defined(my $typed = Hearth::Identity::AppPasswords::normalize($pw))) {
            if (my $cand = eval { Hearth::Identity::AppPasswords::candidate($store, $a->{account_id}, $typed, $svc) }) {
                my $key = Mojo::Util::sha1_sum(lc($a->{email}) . "\0app\0$cand->{id}\0" . $typed . "\0" . $cand->{secret_hash});
                if ($cached->($key) || Hearth::Identity::Password::verify($typed, $cand->{secret_hash})) {
                    eval { Hearth::Identity::AppPasswords::touch($store, $cand->{id}, $client, $svc) };
                    $remember->($key, app_password => $cand->{id}, service => $svc);
                    return $who->(app_password => $cand->{id} + 0);
                }
            }
        }
        my $pol = eval { Hearth::Identity::AppPasswords::policy($store, $a->{account_id}) } // { state => 'off' };
        if ($pol->{state} eq 'on') {
            # the main password is not even looked at: no hash spent, nothing said of whether it was right; counted as a failure
            eval { $store->login_failed($email, $client) };
            $c->app->log->warn('sign-in refused for ' . Hearth::Util::one_line($email) . " from $client ($svc): the account requires app passwords here; the main password is not taken");
            $c->res->headers->www_authenticate('Basic realm="' . $c->app->base_domain . '"');
            $c->render(json => { error => 'this account requires an app password here: the main password does not work for mail, calendar, contacts or files programs -- make an app password on the account page (App passwords) and use it in this program' }, status => 401);
            return undef;
        }
        $grace = $pol->{state} eq 'grace' ? 1 : 0;
    }
    # a good check is remembered ten minutes -- keyed by the stored hash too, so a password changed anywhere (a reset, the
    # account page, the admin, another node) ends it at the next request (security review 2026-12-30, #2)
    my $hash = $store->password_hash($a->{account_id});
    my $key = Mojo::Util::sha1_sum(lc($a->{email}) . "\0" . $pw . "\0" . ($hash // ''));
    my $ok = $cached->($key) ? 1 : Hearth::Identity::Password::check($pw, $hash);
    return $c->_basic_fail($email, $client) unless $ok;
    $remember->($key);
    eval { Hearth::Identity::AppPasswords::main_used($store, $a->{email}, $svc, $client) } if $grace;     # one notice a day, by the database's own count
    return $who->();
}
sub _basic_fail ($c, $email, $client) {
    eval { $c->app->store->login_failed($email, $client) };
    $c->app->log->warn('sign-in failed for ' . Hearth::Util::one_line($email) . " from $client");
    return undef;
}

# One cookie for every site under base_domain (when the request came for one);
# HttpOnly; Secure once we are behind TLS.
sub _cookie_opts ($c) {
    my $bd = $c->app->base_domain;
    my $host = $c->req->url->to_abs->host // '';
    my %o = (path => '/', httponly => 1, samesite => 'Lax');
    $o{domain} = $bd if $host eq $bd || $host =~ /\.\Q$bd\E$/;
    $o{secure} = 1 if ($c->req->headers->header('X-Forwarded-Proto') // $c->req->url->to_abs->scheme // '') eq 'https';
    return \%o;
}

# Only go where we are told if it stays home: a relative path, or a URL under base_domain. The authority of a URL is
# everything between // and the first / ? or # -- the browser's reading: `https://evil.test?.<bd>` goes to evil.test -- and
# it must be a plain host[:port], no user info, no escapes; a backslash, a space or a control character anywhere is
# refused (a browser reads `/\evil.test` as `//evil.test`). Security review 2026-12-30, #4.
sub _safe_next ($c, $next) {
    return '/' unless defined $next && length $next;
    return '/' if $next =~ /[\\\x00-\x20\x7f]/;
    return $next if $next =~ m{^/(?!/)};
    if (my ($auth) = $next =~ m{^https?://([^/?#]*)}i) {
        my ($h) = $auth =~ /^([A-Za-z0-9.-]+)(?::\d{1,5})?$/ or return '/';
        $h = lc $h;
        my $bd = $c->app->base_domain;
        return $next if $h eq $bd || $h =~ /\.\Q$bd\E$/;
    }
    return '/';
}

1;

package Hearth::Login::App;   # the templates below belong to the app class, not the controller

__DATA__

@@ layouts/hearth.html.ep
<!doctype html>
<html lang="en"><head><%= theme_head(title) %>
<style>
.narrow{max-width:28rem;margin-inline:auto}
/* the account and admin pages take the width a desktop has (the theme's container cap); the rows of
   aliases and accounts use it, a form's fields and a paragraph keep a readable measure */
.wide{max-width:var(--container-max-width);margin-inline:auto}.wide .form-row .form-input,.wide .form-row .form-select{max-width:40rem}.wide .lead,.wide .panel__body>p,.wide p.form-hint{max-width:72rem}
h1{margin-bottom:var(--space-4)}h1 small,.panel__title small{color:var(--text-muted);font-weight:var(--weight-normal);font-size:var(--app-sm)}
.lead{color:var(--text-secondary);margin-bottom:var(--space-6);overflow-wrap:anywhere}
.banner{margin-bottom:var(--space-4);overflow-wrap:anywhere}
.panel+.panel{margin-top:var(--space-6)}.panel__body>p{color:var(--text-secondary);margin-bottom:var(--space-4)}.panel__body h3{margin:var(--space-6) 0 var(--space-2)}
.form-label small{text-transform:none;letter-spacing:0}.form-row:last-child{margin-bottom:0}
form+form{margin-top:var(--space-6)}.check{min-height:40px;margin-right:var(--space-4)}
.rows{display:flex;flex-direction:column;margin-bottom:var(--space-4)}
.item{display:flex;flex-wrap:wrap;align-items:center;gap:var(--space-2) var(--space-4);padding:var(--space-3) 0;border-top:1px solid var(--border)}.item:first-child{border-top:none;padding-top:0}
.item .who{flex:1 1 14rem;min-width:0;overflow-wrap:anywhere}.item .who small{display:block;color:var(--text-muted)}
.item .acts{display:flex;flex-wrap:wrap;gap:var(--space-2);align-items:center;margin-left:auto}.item .acts form{display:contents}.item .acts form.pw{display:flex;gap:var(--space-2);flex:1 1 14rem}
.item.paused .addr{color:var(--text-muted);text-decoration:line-through}.item.disabled .who{color:var(--text-muted)}
/* the limits of an account (admin): mailbox and drive, use of limit, each with its own small form; an account over a limit
   says so in words and in the skin's error colour (--error) */
.limits-default{color:var(--text-secondary);margin-bottom:var(--space-4)}.limits-default span{margin-right:var(--space-4)}.limits-default small{display:block;color:var(--text-muted)}
.limits{display:flex;flex-wrap:wrap;gap:var(--space-2) var(--space-6);font-size:var(--app-sm);color:var(--text-secondary)}
.limits form.limit{display:flex;flex-wrap:wrap;align-items:center;gap:var(--space-2)}.limits .limit__words{min-width:14rem}.limits .form-input{width:12rem;min-height:32px;padding:2px 8px}
.limits form.limit--over .limit__words{color:var(--error);font-weight:var(--weight-semibold)}.item.over .addr{color:var(--error)}
/* your space (the account page): one row per feature -- the words, the skin's progress bar, the note; over a limit in --error */
.space{display:flex;flex-direction:column;gap:var(--space-4);max-width:40rem}.space__line{display:flex;flex-wrap:wrap;gap:var(--space-2);align-items:baseline;margin-bottom:var(--space-2);overflow-wrap:anywhere}
.space__words{color:var(--text-secondary)}.space__note{display:block;color:var(--text-muted);margin-top:var(--space-1)}
.space__row--over .space__words,.space__over{color:var(--error)}.space__row--over .progress__bar{background:var(--error)}.space__over{margin:var(--space-2) 0 0}
/* the admin shell: the menu's sub-items (the Features pages) sit in from the left; the Features cards; an account's key/value
   list and its action panels in a grid; the shortcut row; a status or a request's state in the skin's colours, never alone */
.sidenav__item--sub{padding-left:calc(var(--space-3) + 1.25rem);font-size:var(--app-sm)}.sidenav--tree .sidenav__item--sub{min-height:34px}
.crumbs{margin-bottom:var(--space-2);font-size:var(--app-sm)}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(17rem,1fr));gap:var(--space-4)}.cards .panel+.panel{margin-top:0}.cards--home{margin-top:var(--space-6)}
.card__name{font-size:var(--app-md);color:var(--silver-bright);font-weight:var(--weight-semibold)}.card__line{color:var(--text-secondary);font-size:var(--app-sm);margin:var(--space-2) 0 0;overflow-wrap:anywhere}
.card__line--ok{color:var(--success)}.card__line--bad{color:var(--error)}.card__counts{display:flex;flex-wrap:wrap;gap:var(--space-2);margin-top:var(--space-2)}
.cards .fleet__problems{margin-top:var(--space-2)}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:var(--space-2) var(--space-6);margin:0}.kv dt{color:var(--text-muted);font-size:var(--app-sm)}.kv dd{margin:0;overflow-wrap:anywhere}
.actions{display:grid;grid-template-columns:repeat(auto-fill,minmax(19rem,1fr));gap:var(--space-4);margin-top:var(--space-6)}.actions .panel+.panel{margin-top:0}
.actions .panel__body p{font-size:var(--app-sm)}.actions .form-actions{flex-wrap:wrap}.actions form+form{margin-top:0}.danger-zone{border-color:rgba(216,92,92,.5)}
.shortcuts{display:flex;flex-wrap:wrap;align-items:center;gap:var(--space-2);margin:var(--space-4) 0 0}.shortcuts .badge{margin-left:var(--space-1)}
.search-row{display:flex;flex-wrap:wrap;gap:var(--space-2);align-items:flex-start}.search-row .suggest{flex:1 1 20rem}.search-row .form-select{width:auto}
.status--active{color:var(--success)}.status--disabled{color:var(--warning)}.status--archived{color:var(--text-muted)}.status--deleted{color:var(--error)}
.state--queued{color:var(--info)}.state--running{color:var(--warning)}.state--done{color:var(--success)}.state--failed{color:var(--error)}.state--cancelled{color:var(--text-muted)}
.result{white-space:pre-wrap;font-size:var(--app-xs);color:var(--text-secondary);max-width:32rem;overflow-wrap:anywhere}
.table small.sub{display:block;color:var(--text-muted);font-size:var(--app-xs)}
/* the admin page's Domains: the filters in a grid that folds to one column on a phone, the sortable headers as links, the pager */
.filters{display:grid;grid-template-columns:repeat(auto-fill,minmax(9.5rem,1fr));gap:var(--space-2) var(--space-3);align-items:end;margin:var(--space-6) 0 var(--space-3)}.filters .form-row{margin:0}
.filters .form-label{font-size:var(--app-xs)}.filters .filters__q{grid-column:1/-1}.filters .form-select,.filters .form-input{width:100%}.filters__actions{display:flex;flex-wrap:wrap;gap:var(--space-2);align-items:center}
.table th.sortable a.sort-link{color:inherit;text-decoration:none}.table th.sortable a.sort-link:hover{text-decoration:underline}
.pager{display:flex;flex-wrap:wrap;align-items:center;gap:var(--space-2);margin:var(--space-3) 0}.pager__range{color:var(--text-secondary);margin-right:var(--space-2)}.pager .is-disabled{opacity:.45;pointer-events:none}
.listbar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:var(--space-2);margin-bottom:var(--space-2)}.listbar .text-muted{font-size:var(--app-sm)}
@media (max-width:860px){.kv{grid-template-columns:1fr}.kv dt{margin-top:var(--space-2)}}
.sessions{list-style:none;color:var(--text-secondary);font-size:var(--app-sm)}.sessions li{padding:var(--space-2) 0;border-top:1px solid var(--border);overflow-wrap:anywhere}.sessions li:first-child{border-top:none;padding-top:0}
/* the second factor: the QR on a white card (an app's camera wants contrast), the key in groups, the recovery codes as a block to copy */
img.qr{display:block;background:#fff;padding:var(--space-2);border-radius:var(--radius-sm);width:200px;height:200px;image-rendering:pixelated}
/* ---- app connect ---- the connect link: the field with its Copy, the QR at a size a camera reads from a screen */
.copyrow{display:flex;gap:var(--space-2);align-items:center;max-width:40rem;margin-bottom:var(--space-4)}.copyrow .form-input{flex:1 1 auto;min-width:0}html:not(.js) button.copy{display:none}
img.qr--connect{width:240px;height:240px}img.qr--page{width:min(320px,100%);height:auto;margin:0 auto var(--space-4)}
.connect__actions{display:flex;flex-wrap:wrap;gap:var(--space-2);align-items:center;margin-bottom:var(--space-4)}.connect .form-hint{margin-top:var(--space-4)}
/* ---- end app connect ---- */
code.key{font-size:var(--app-md);letter-spacing:.06em;overflow-wrap:anywhere}pre.codes{font-size:var(--app-md);line-height:1.6;padding:var(--space-3) var(--space-4);background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-sm);max-width:20rem;user-select:all}
.app__main .btn{min-height:40px}code{font-size:var(--app-sm)}
/* a row the filter box hid (.item is a flex box, so [hidden] alone would not do) */
.item[hidden]{display:none}.item .check{min-height:0;margin:0}.item .check>span{overflow-wrap:anywhere}
/* the account page's blocks: a <details> styled as a panel, its summary the head -- the count in the title, "Show all N" /
   "Hide" at the right; open by default with a few rows, closed past that. Script-free. */
details.block>summary{display:flex;align-items:center;justify-content:space-between;gap:var(--space-3);padding:var(--space-4) var(--space-6);cursor:pointer;list-style:none}
details.block>summary::-webkit-details-marker{display:none}details.block[open]>summary{border-bottom:1px solid var(--border)}
details.block .more{flex:none;font-size:var(--app-sm);color:var(--text-muted);white-space:nowrap}details.block .more::before{content:"\25B8";display:inline-block;margin-right:var(--space-2);transition:transform .15s}details.block[open] .more::before{transform:rotate(90deg)}
details.block[open] .when-closed,details.block:not([open]) .when-open{display:none}
.page-actions{margin:var(--space-6) 0 0}.rows .nomatch{padding:var(--space-3) 0}
@media (max-width:860px){.item .acts{margin-left:0;width:100%}.form-actions{flex-wrap:wrap}details.block>summary{padding:var(--space-3) var(--space-4)}}
/* the account page's API section: the getting-started panel, one panel per group of abilities, each ability a row that opens
   on its page (rendered from the reference's Markdown: a parameters table, the example body and answer, the cURL and Perl) */
.api h3{margin:var(--space-4) 0 var(--space-2);font-size:var(--app-md)}.api .panel__body h3:first-child{margin-top:0}
.api pre{overflow:auto;padding:var(--space-3);background:var(--black-secondary);border:1px solid var(--border);border-radius:var(--radius-sm);font-size:var(--app-xs);line-height:1.5;margin:0 0 var(--space-3)}
.api-group .panel__head{flex-wrap:wrap;gap:var(--space-2)}.api-group .pill{margin-left:auto}
details.api-ability{border-top:1px solid var(--border);padding:var(--space-2) 0}details.api-ability:first-of-type{border-top:none}
details.api-ability>summary{display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--space-2) var(--space-3);cursor:pointer;min-height:40px;list-style:none}
details.api-ability>summary::-webkit-details-marker{display:none}details.api-ability>summary::before{content:"\25B8";color:var(--text-muted);transition:transform .15s}details.api-ability[open]>summary::before{transform:rotate(90deg)}
details.api-ability>summary small{color:var(--text-muted);flex:1 1 20rem}
.api-page{padding:var(--space-2) 0 var(--space-3)}.api-page h2{font-size:var(--app-md);margin:var(--space-4) 0 var(--space-2)}.api-page p,.api-page li{color:var(--text-secondary)}.api-page p{margin:0 0 var(--space-3)}
.api-page table{width:100%;border-collapse:collapse;font-size:var(--app-sm);margin-bottom:var(--space-3)}.api-page th,.api-page td{text-align:left;vertical-align:top;padding:var(--space-2);border-bottom:1px solid var(--border)}
/* the fleet grid (admin/fleet, and its compact form on admin): rows the nodes, columns the features; the status
   colours are the skin's tokens, and every cell also says its state in a word -- never a colour alone */
.fleet .panel__head{flex-wrap:wrap}.fleet__age{margin-left:auto;font-size:var(--app-sm);color:var(--text-muted);font-variant-numeric:tabular-nums}.fleet__age.is-stale{color:var(--warning)}
.fleet__stats{margin-bottom:var(--space-4)}.stat--bad .stat__value{color:var(--error)}.stat--ok .stat__value{color:var(--success)}
.fleet__wrap{max-height:70vh}.fleet__grid{font-size:var(--app-xs);white-space:nowrap}.fleet__grid th,.fleet__grid td{padding:var(--space-2) var(--space-3);text-align:center}
.fleet__grid th.fleet__host,.fleet__grid td.fleet__host{position:sticky;left:0;z-index:2;text-align:left;background:var(--surface);border-right:1px solid var(--border);min-width:14rem;font-size:var(--app-sm)}
.fleet__grid thead th.fleet__host{z-index:3;background:var(--black-secondary)}.fleet__grid tbody tr:hover td.fleet__host{background:var(--surface-hover)}
.fleet__grid th.fleet__f{font-weight:var(--weight-normal);text-transform:none;letter-spacing:0}
.fleet__name{display:block;color:var(--silver-bright);font-weight:var(--weight-semibold)}.fleet__host small{display:block;color:var(--text-muted);white-space:normal;overflow-wrap:anywhere}.fleet__host .pill{margin-top:var(--space-1)}
.fleet__cell--ok{color:var(--success);background:rgba(92,158,124,.10)}.fleet__cell--problem{color:var(--error);background:rgba(216,92,92,.16);font-weight:var(--weight-semibold)}
.fleet__cell--down{color:#fff;background:rgba(216,92,92,.55);font-weight:var(--weight-semibold)}.fleet__cell--off{color:var(--text-muted)}.fleet__role{font-weight:var(--weight-normal);opacity:.8}
.fleet__grid tr.fleet__node--unreachable td.fleet__host{box-shadow:inset 3px 0 0 var(--error)}td.fleet__unreachable{text-align:left;color:var(--error);background:rgba(216,92,92,.16);white-space:normal;overflow-wrap:anywhere}
.fleet__problems{list-style:none;margin-top:var(--space-4);font-size:var(--app-sm)}.fleet__problems li{padding:var(--space-2) 0;border-top:1px solid var(--border);overflow-wrap:anywhere}.fleet__problems li:first-child{border-top:none}.fleet__problems b{color:var(--silver-bright);font-weight:var(--weight-medium)}
.fleet__legend{margin-top:var(--space-3);font-size:var(--app-xs);color:var(--text-muted)}.fleet__legend span{display:inline-block;margin-right:var(--space-3);padding:0 var(--space-2);border-radius:var(--radius-sm)}
.fleet__cards{display:none}.fleet__card{padding:var(--space-3) 0;border-top:1px solid var(--border)}.fleet__card:first-child{border-top:none}.fleet__card--unreachable{box-shadow:inset 3px 0 0 var(--error);padding-left:var(--space-3)}
.fleet__card .fleet__name{display:inline;margin-right:var(--space-2)}.fleet__card small{display:block;color:var(--text-muted);overflow-wrap:anywhere}.fleet__card .fleet__err{color:var(--error);font-size:var(--app-sm);overflow-wrap:anywhere}
.fleet__versions{margin-top:var(--space-6);padding-top:var(--space-4);border-top:1px solid var(--border)}.fleet__versions h2{font-size:var(--app-md);margin:0 0 var(--space-2)}
.fleet__versions-line{margin:0 0 var(--space-3);font-size:var(--app-sm)}.fleet__versions-line--ok{color:var(--success)}.fleet__versions-line--warn{color:var(--warning)}.fleet__vtable td,.fleet__vtable th,.fleet__ptable td,.fleet__ptable th{white-space:nowrap}
.pill--warn{color:var(--warning);border-color:var(--warning)}
.fleet__chips{display:flex;flex-wrap:wrap;gap:var(--space-1) var(--space-2);margin-top:var(--space-2)}.fleet__chip{display:inline-block;padding:1px var(--space-2);border-radius:var(--radius-sm);font-size:var(--app-xs);border:1px solid var(--border-strong)}
.fleet__chip--ok{color:var(--success);border-color:rgba(92,158,124,.4)}.fleet__chip--problem{color:var(--error);border-color:rgba(216,92,92,.5);background:rgba(216,92,92,.12)}.fleet__chip--down{color:#fff;background:rgba(216,92,92,.55);border-color:transparent}
@media (max-width:860px){.fleet__wrap{display:none}.fleet__cards{display:block}}
</style></head><body class="app<%= stash('nav') ? ' has-pane' : '' %>">
<%= theme_header app => (stash('app_name') // 'Sign in'), email => (stash('menu_email') // ''), home => '/', links => (stash('links') // []) %>
% if (my $nav = stash('nav')) {
%# the page's own menu at the left (the admin pages, the account page): the notes pane's pattern -- the checkbox before
%# .app__body is ticked by the bar's button on a phone and shows the menu as a drawer, the backdrop closes it
<input type="checkbox" id="pane-toggle" class="sidenav-toggle sr-only" aria-label="Show the menu">
<div class="app__body">
<nav class="sidenav sidenav--tree sidenav--page" id="pane" aria-label="<%= stash('nav_label') // 'Menu' %>"<%== stash('nav_anchors') ? ' data-anchors="1"' : '' %>>
%   for my $i (@$nav) {
  <a class="sidenav__item<%= $i->{sub} ? ' sidenav__item--sub' : '' %><%= $i->{active} ? ' is-active' : '' %>" href="<%= $i->{href} %>"<%== $i->{active} ? ' aria-current="page"' : '' %>><%= $i->{label} %><% if (defined $i->{badge}) { %> <span class="badge"><%= $i->{badge} %></span><% } %></a>
%   }
%   if (my $foot = stash('nav_foot')) {
  <div class="sidenav__foot">
%     for my $i (@$foot) {
    <a class="sidenav__item" href="<%= $i->{href} %>"><%= $i->{label} %></a>
%     }
  </div>
%   }
</nav>
<label for="pane-toggle" class="pane-backdrop" aria-hidden="true"></label>
<main class="app__main"><div class="pane-bar"><label for="pane-toggle" class="btn btn-ghost btn-sm">&#9776; <%= stash('nav_label') // 'Menu' %></label></div>
<%= content %></main></div>
% } else {
<div class="app__body"><main class="app__main"><%= content %></main></div>
% }
<%= theme_footer %>
<script>
/* the fleet grid repaints itself: the "updated N s ago" line every second from the age the server gave, the
   grid every 30 s from GET /admin/fleet?fragment=1 (the same markup, rendered afresh from the file) */
(function(){var loaded=Date.now();
function el(){return document.getElementById('fleet')}
function age(){var f=el();if(!f)return;var a=f.querySelector('.fleet__age'),g=f.getAttribute('data-age');if(!a||g==='')return;var s=Math.round(+g+(Date.now()-loaded)/1000);
  a.textContent='updated '+(s<90?s+' s':Math.round(s/60)+' min')+' ago';a.classList.toggle('is-stale',s>180)}
function refresh(){var f=el();if(!f)return;fetch(f.getAttribute('data-src'),{credentials:'same-origin',cache:'no-store'}).then(function(r){if(!r.ok)throw 0;return r.text()})
  .then(function(h){var t=document.createElement('div');t.innerHTML=h;var n=t.querySelector('#fleet');if(n){f.replaceWith(n);loaded=Date.now();age()}}).catch(function(){})}
if(el()){age();setInterval(age,1000);setInterval(refresh,30000)}})();
/* a filter box over a list of rows (the addresses, the block list): input[data-filter="#list"] hides the rows (.item[data-a]) whose
   address lacks what is typed, and shows the list's "nothing matches" line when none is left. The list is complete without it. */
(function(){var boxes=document.querySelectorAll('input[data-filter]');for(var k=0;k<boxes.length;k++){(function(i){var l=document.querySelector(i.getAttribute('data-filter'));if(!l)return;
var rows=l.querySelectorAll('.item[data-a]'),none=l.querySelector('.nomatch');

i.addEventListener('input',function(){var q=i.value.trim().toLowerCase(),n=0;for(var j=0;j<rows.length;j++){var hit=!q||rows[j].getAttribute('data-a').indexOf(q)>-1;rows[j].hidden=!hit;if(hit)n++}if(none)none.hidden=n>0})})(boxes[k])}})();
/* a list that answers as you type: form[data-live="#id"] -- a pause after typing in its search box, or a change of one of its
   selects, fetches the form's address with its fields and fragment=1 and swaps the block #id for the answer's; the address
   bar follows (a link or a refresh keeps the list). The form is a plain GET form without this: Enter or Show still works. */
(function(){var fs=document.querySelectorAll('form[data-live]');for(var k=0;k<fs.length;k++){(function(f){var id=f.getAttribute('data-live').replace(/^#/,''),timer=0,seq=0;
function go(){var p=new URLSearchParams(new FormData(f));var keep=[];p.forEach(function(v,n){if(v!=='')keep.push([n,v])});var q=new URLSearchParams(keep);var url=f.getAttribute('action')+(keep.length?'?'+q.toString():'');
var mine=++seq;q.set('fragment','1');fetch(f.getAttribute('action')+'?'+q.toString(),{credentials:'same-origin',cache:'no-store'}).then(function(r){if(!r.ok)throw 0;return r.text()}).then(function(h){if(mine!==seq)return;var t=document.createElement('div');t.innerHTML=h;var n=t.querySelector('#'+id),o=document.getElementById(id);if(n&&o){o.replaceWith(n);try{history.replaceState(null,'',url)}catch(e){}}}).catch(function(){})}
var box=f.querySelector('input[type=search]');if(box)box.addEventListener('input',function(){clearTimeout(timer);timer=setTimeout(go,300)});
var sel=f.querySelectorAll('select');for(var j=0;j<sel.length;j++)sel[j].addEventListener('change',function(){var pg=f.querySelector('input[name=page]');if(pg)pg.value='';go()});
})(fs[k])}})();
/* a block that repaints itself: [data-src][data-every] (the requests table, every 15 s) is fetched and replaced by the same markup */
(function(){var els=document.querySelectorAll('[data-src][data-every]');for(var k=0;k<els.length;k++){(function(id,src,every){if(!id)return;setInterval(function(){var f=document.getElementById(id);if(!f)return;
fetch(src,{credentials:'same-origin',cache:'no-store'}).then(function(r){if(!r.ok)throw 0;return r.text()}).then(function(h){var t=document.createElement('div');t.innerHTML=h;var n=t.querySelector('#'+id);if(n)f.replaceWith(n)}).catch(function(){})},every*1000)})(els[k].id,els[k].getAttribute('data-src'),+els[k].getAttribute('data-every')||15)}})();
/* suggestions under a box: input[data-suggest="/url"] asks it with ?q= from two characters (a short pause after typing) and lists at most
   ten answers under the box; a click or Enter fills the box with the answer's data-suggest-key field (email, address), arrows move,
   Escape closes. The box is a plain field without this: Open still searches. */
(function(){var boxes=document.querySelectorAll('input[data-suggest]');for(var k=0;k<boxes.length;k++){(function(i){
var url=i.getAttribute('data-suggest'),key=i.getAttribute('data-suggest-key')||'email',list=document.createElement('div');list.className='suggest__list';list.hidden=true;i.insertAdjacentElement('afterend',list);
var items=[],sel=-1,timer=0,last='';
function close(){list.hidden=true;list.innerHTML='';items=[];sel=-1}
function pick(n){if(n<0||n>=items.length)return;i.value=items[n][key]||'';close();i.focus()}
function words(it){var s=[];if(it.display_name)s.push(it.display_name);if(it.status&&it.status!=='active')s.push({disabled:'suspended'}[it.status]||it.status);if('blocked' in it)s.push(it.blocked?'blocked':'delivering');return s.join(' \u00b7 ')}
function paint(){list.innerHTML='';for(var j=0;j<items.length;j++){var d=document.createElement('div');d.className='suggest__item'+(j===sel?' is-active':'');var b=document.createElement('b');b.textContent=items[j][key]||'';d.appendChild(b);
var w=words(items[j]);if(w){var m=document.createElement('small');m.textContent=' '+w;d.appendChild(m)}(function(n){d.addEventListener('mousedown',function(e){e.preventDefault();pick(n)})})(j);list.appendChild(d)}list.hidden=!items.length}
function ask(){var q=i.value.trim();if(q.length<2){close();last='';return}if(q===last)return;last=q;
fetch(url+'?q='+encodeURIComponent(q),{credentials:'same-origin',cache:'no-store'}).then(function(r){return r.ok?r.json():[]}).then(function(a){if(i.value.trim()!==q)return;items=(a||[]).slice(0,10);sel=-1;paint()}).catch(function(){})}
i.setAttribute('autocomplete','off');
i.addEventListener('input',function(){clearTimeout(timer);timer=setTimeout(ask,150)});
i.addEventListener('keydown',function(e){if(list.hidden)return;if(e.key==='ArrowDown'){sel=Math.min(sel+1,items.length-1);paint();e.preventDefault()}else if(e.key==='ArrowUp'){sel=Math.max(sel-1,0);paint();e.preventDefault()}else if(e.key==='Enter'&&sel>=0){pick(sel);e.preventDefault()}else if(e.key==='Escape'){close()}});
i.addEventListener('blur',function(){setTimeout(close,120)});
})(boxes[k])}})();
/* the account page's menu names its blocks (#addresses ...): choosing one opens that block's <details> and marks the item; the
   address bar's #hash does the same on arrival, and the drawer closes */
(function(){var nav=document.querySelector('.sidenav--page[data-anchors]');if(!nav)return;
function show(){var h=location.hash;if(!h||h.length<2)return;var d=document.getElementById(h.slice(1));if(d&&d.tagName==='DETAILS')d.open=true;
var links=nav.querySelectorAll('a.sidenav__item');for(var j=0;j<links.length;j++){var on=links[j].getAttribute('href')===h;links[j].classList.toggle('is-active',on);if(on)links[j].setAttribute('aria-current','page');else links[j].removeAttribute('aria-current')}
var t=document.getElementById('pane-toggle');if(t)t.checked=false}
window.addEventListener('hashchange',show);show()})();
/* the second factor's page while a mailed code is out: #factor[data-waiting="1"] asks data-status every three seconds and, once the
   mail's Approve button was pressed, posts the hidden form (approved=1) -- the same button a person without the script presses */
(function(){var f=document.getElementById('factor');if(!f||f.getAttribute('data-waiting')!=='1')return;var url=f.getAttribute('data-status'),done=false;
function poll(){if(done)return;fetch(url,{credentials:'same-origin',cache:'no-store'}).then(function(r){return r.ok?r.json():{}}).then(function(a){
  if(a.status==='approved'){done=true;var fm=document.getElementById('approved-form');if(fm)fm.submit()}else if(a.status==='refused'||a.status==='expired'||a.status==='none'){done=true;location.reload()}}).catch(function(){})}
setInterval(poll,3000)})();
/* ---- app connect ---- a Copy button beside a read-only field (the connect link): button.copy[data-copy] puts the text on the clipboard
   and says Copied for a moment; without a clipboard the field is selected for a copy by hand. Hidden without a script (html:not(.js)). */
(function(){document.documentElement.className+=' js';document.addEventListener('click',function(e){var b=e.target.closest('button.copy');if(!b)return;e.preventDefault();
var s=b.getAttribute('data-copy')||'',i=b.previousElementSibling,done=function(){b.textContent='Copied';setTimeout(function(){b.textContent='Copy'},1500)},sel=function(){if(i&&i.select)i.select()};
if(navigator.clipboard)navigator.clipboard.writeText(s).then(done,sel);else{sel();try{document.execCommand('copy');done()}catch(x){}}})})();
/* ---- end app connect ---- */
</script>
</body></html>

@@ lock.html.ep
%# A notice mail's Lock link (Hearth::Identity::Lock): GET shows what the button does, POST locks; done => the account is locked
%# (from the link, or from the account page's own button). Stash: t (the token's row, or { email }), done, how (unlock words), error.
% layout 'hearth', title => ($done ? 'Locked' : 'Lock your account?'), app_name => 'Sign in';
<div class="narrow">
% if (!$t) {
<h1>This link has expired</h1>
<p class="lead">It was used already, is older than seven days, or never existed. Nothing was locked. If someone else may be in your account, sign in and lock it from Security on your account page, or ask an administrator.</p>
<p><a class="btn btn-ghost" href="/login">Sign in</a></p>
% } elsif ($done) {
<h1>Locked</h1>
<p class="lead"><%= $t->{email} %> is locked: everything that was signed in is signed out, nothing can sign in to it, and nothing is sent from it. Mail to it still arrives.</p>
<p><%= stash('how') %></p>
<p>Once it is unlocked, change the password at once.</p>
% } else {
<h1>Lock <%= $t->{email} %>?</h1>
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
<p class="lead">Locking signs out everything at once -- every browser, every app, every token -- and nothing can sign in or send mail from the account until it is unlocked. Mail to it still arrives. Do it when you did not do what the notice said.</p>
<form method="post" action="/lock/<%= param('token') %>" class="panel"><div class="panel__body">
  <p>Nothing happens until you press the button. The link works once.</p>
  <div class="form-actions"><button type="submit" class="btn btn-danger">Lock my account</button></div>
</div></form>
% }
</div>

@@ unlock.html.ep
%# The way back for a locked account: a code mailed to its confirmed recovery address (step code: the code box), or a request to
%# the administrators. Every answer is the same whatever the address is. Stash: email, step, notice, error.
% layout 'hearth', title => 'Unlock your account', app_name => 'Sign in';
<div class="narrow">
<h1>Unlock your account</h1>
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
% if ($notice) {
<p class="banner banner--ok notice"><%= $notice %></p>
% }
<p class="lead">A locked account signs nothing in and sends nothing until it is unlocked. With a confirmed recovery address you unlock it yourself with a code mailed there; otherwise ask the administrators. An administrator's own account is unlocked on an operator node (<code>sudo hearth account unlock</code>) or by another administrator.</p>
<form method="post" action="/unlock/code" class="panel"><div class="panel__body">
  <h2 class="panel__title">A code to your recovery address</h2>
  <div class="form-row"><label class="form-label" for="email">Your account's address</label>
  <input class="form-input" id="email" name="email" type="email" autocomplete="username" required value="<%= $email %>"<%= $step eq 'code' ? '' : ' autofocus' %>></div>
  <div class="form-actions"><button type="submit" class="btn<%= $step eq 'code' ? '' : ' btn-primary' %>"><%= $step eq 'code' ? 'Send another code' : 'Send me a code' %></button></div>
</div></form>
% if ($step eq 'code') {
<form method="post" action="/unlock" class="panel"><div class="panel__body">
  <input type="hidden" name="email" value="<%= $email %>">
  <div class="form-row"><label class="form-label" for="code">The code from the mail</label>
  <input class="form-input" id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" required autofocus></div>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Unlock</button></div>
</div></form>
% }
<form method="post" action="/unlock/request" class="panel"><div class="panel__body">
  <h2 class="panel__title">Ask the administrators</h2>
  <div class="form-row"><label class="form-label" for="req-email">Your account's address</label>
  <input class="form-input" id="req-email" name="email" type="email" autocomplete="username" required></div>
  <div class="form-row"><label class="form-label" for="note">A few words for them <small>(optional)</small></label>
  <input class="form-input" id="note" name="note" type="text" maxlength="500"></div>
  <div class="form-actions"><button type="submit" class="btn">Send the request</button><a class="btn btn-ghost" href="/login">Back to sign in</a></div>
</div></form>
</div>

@@ unlock_request.html.ep
%# The lock mail's request link: a box for a few words, then the request is with the administrators. Stash: t, done, error.
% layout 'hearth', title => 'Ask to be unlocked', app_name => 'Sign in';
<div class="narrow">
% if (!$t) {
<h1>This link has expired</h1>
<p class="lead">It was used already, is older than seven days, or never existed. <a href="/unlock">Ask from here instead</a>.</p>
% } elsif ($done) {
<h1>Asked</h1>
<p class="lead">The administrators have your request to unlock <%= $t->{email} %>. You hear from them by mail.</p>
% } else {
<h1>Ask to unlock <%= $t->{email} %></h1>
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
<form method="post" action="/unlock/request/<%= param('token') %>" class="panel"><div class="panel__body">
  <div class="form-row"><label class="form-label" for="note">A few words for the administrators <small>(optional)</small></label>
  <input class="form-input" id="note" name="note" type="text" maxlength="500"></div>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Send the request</button></div>
</div></form>
% }
</div>

@@ form.html.ep
% layout 'hearth', title => 'Sign in';
<div class="narrow">
<h1>Sign in to <%= app->base_domain %></h1>
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
% if (stash('notice')) {
<p class="banner banner--ok notice"><%= stash('notice') %></p>
% }
<form method="post" action="/login" class="panel"><div class="panel__body">
  <input type="hidden" name="next" value="<%= $next %>">
  <div class="form-row"><label class="form-label" for="email">Email</label>
  <input class="form-input" id="email" name="email" type="email" autocomplete="username" required autofocus value="<%= $email %>"></div>
  <div class="form-row"><label class="form-label" for="password">Password</label>
  <input class="form-input" id="password" name="password" type="password" autocomplete="current-password" required></div>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Sign in</button><a class="btn btn-ghost" href="/forgot">Forgot your password?</a></div>
</div></form>
</div>

@@ forgot.html.ep
% layout 'hearth', title => 'Forgot your password';
<div class="narrow">
<h1>Forgot your password?</h1>
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
% if ($notice) {
<p class="banner banner--ok notice"><%= $notice %></p>
<p><a class="btn btn-ghost" href="/login">Back to sign in</a></p>
% } else {
<p class="lead">Give the address of your account and a link to set a new password is mailed to it.</p>
<form method="post" action="/forgot" class="panel"><div class="panel__body">
  <div class="form-row"><label class="form-label" for="email">Email</label>
  <input class="form-input" id="email" name="email" type="email" autocomplete="username" required autofocus value="<%= $email %>"></div>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Send me a link</button><a class="btn btn-ghost" href="/login">Back to sign in</a></div>
</div></form>
% }
</div>

@@ reset.html.ep
% layout 'hearth', title => ($t->{kind} eq 'invite' ? 'Set your password' : 'New password');
<div class="narrow">
<h1><%= $t->{kind} eq 'invite' ? 'Welcome' . (defined $t->{display_name} && length $t->{display_name} ? ", $t->{display_name}" : '') : 'Set a new password' %></h1>
% my $sec = eval { $c->security } // {};
% my @also = (($sec->{reset_revokes_tokens} // 1) ? 'every personal API token' : (), ($sec->{reset_revokes_apps} // 1) ? 'every connected app (the phone apps too: they ask you to sign in again)' : (), ($sec->{reset_revokes_browsers} // 1) ? 'every trusted browser' : ());
<p class="lead"><%= $t->{kind} eq 'invite' ? "Set the password for $t->{email}." : "For $t->{email}. When it is set, everything signed in to the account is signed out: every session" . (@also ? ', ' . join(', ', @also[0 .. $#also - 1]) . (@also > 1 ? ' and ' : '') . $also[-1] : '') . '.' %></p>
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
<form method="post" action="/reset/<%= param('token') %>" class="panel"><div class="panel__body">
  <div class="form-row"><label class="form-label" for="password">Password <small>(<%= password_min %> characters or more)</small></label>
  <input class="form-input" id="password" name="password" type="password" autocomplete="new-password" required minlength="<%= password_min %>" autofocus></div>
  <div class="form-row"><label class="form-label" for="password2">Password, again</label>
  <input class="form-input" id="password2" name="password2" type="password" autocomplete="new-password" required minlength="<%= password_min %>"></div>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Set password</button></div>
</div></form>
</div>

@@ second_factor.html.ep
%# the second factor: at the sign-in (mode login: the attempt cookie names the challenge, nobody is signed in yet) and the admin
%# page's step-up (mode step-up: the session's). One code box for every kind -- the app's six digits, the mail's ten, a recovery
%# code -- a Send button when the mail factor is on, and while a code is out the page polls status_url and continues by itself
%# once the mail's Approve button was pressed (the hidden form posts approved=1; without the script the button does the same).
% layout 'hearth', title => ($mode eq 'login' ? 'Your second factor' : 'Confirm it is you'), app_name => 'Sign in', menu_email => ($mode eq 'login' ? '' : $s->{email});
% my $what = join(' or ', ($totp ? 'the six-digit code your authenticator app shows' : ()), ($mf ? 'the ten-digit code mailed to ' . $mf_masked : ()));
<div class="narrow" id="factor" data-status="<%= $status_url %>" data-waiting="<%= $code_out ? 1 : 0 %>">
<h1><%= $mode eq 'login' ? 'Your second factor' : 'Confirm it is you' %></h1>
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
% if (stash('notice')) {
<p class="banner banner--ok notice"><%= stash('notice') %></p>
% }
<p class="lead"><%= $mode eq 'login' ? "Signing in as $s->{email}. Enter $what" : "The admin page asks for your second factor once an hour. Enter $what" %><%= $totp ? ', or one of your recovery codes' : '' %>.</p>
% if ($approved) {
<form method="post" action="<%= $action %>" class="panel" id="approved-form"><div class="panel__body">
  <input type="hidden" name="next" value="<%= $next %>"><input type="hidden" name="approved" value="1">
  <p>Approved from the mail. <button type="submit" class="btn btn-primary">Continue</button></p>
</div></form>
% } else {
%   if ($mf && !$code_out) {
<form method="post" action="<%= $send_action %>" class="panel"><div class="panel__body">
  <input type="hidden" name="next" value="<%= $next %>">
  <p><%= $totp ? 'No phone at hand? ' : '' %>A ten-digit code and an approve link can be mailed to <%= $mf_masked %>.</p>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Send me a code</button><%== $mode eq 'login' ? '<a class="btn btn-ghost" href="/login">Cancel</a>' : '<a class="btn btn-ghost" href="/account#security">Cancel</a>' %></div>
</div></form>
%   }
%   if (!$mf || $totp || $code_out) {
<form method="post" action="<%= $action %>" class="panel"><div class="panel__body">
  <input type="hidden" name="next" value="<%= $next %>">
  <div class="form-row"><label class="form-label" for="code">Code</label>
  <input class="form-input" id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" required autofocus></div>
%   if ($mode eq 'login') {
  <div class="form-row"><label class="check"><input type="checkbox" name="trust" value="1"> <span>Trust this browser for 30 days: it will not ask for the second factor at sign-in again (the admin page still does)</span></label></div>
%   }
  <div class="form-actions"><button type="submit" class="btn btn-primary">Continue</button><%== $mode eq 'login' ? '<button type="submit" class="btn btn-ghost" name="cancel" value="1" formnovalidate>Cancel</button>' : '<a class="btn btn-ghost" href="/account#security">Your account</a>' %></div>
</div></form>
%   }
%   if ($mf && $code_out) {
<form method="post" action="<%= $send_action %>" class="panel"><div class="panel__body">
  <input type="hidden" name="next" value="<%= $next %>">
  <p>A code was mailed to <%= $mf_masked %> <%= ago_text($code_out->{sent_epoch}) %>; it works for ten minutes. Type it above, or press <b>Approve</b> in the mail: this page continues by itself.</p>
  <div class="form-actions"><button type="submit" class="btn btn-ghost">Send again</button></div>
</div></form>
%   }
%     if ($code_out) {
<form method="post" action="<%= $action %>" id="approved-form" hidden><input type="hidden" name="next" value="<%= $next %>"><input type="hidden" name="approved" value="1"><button type="submit" class="btn btn-ghost">I approved it in the mail -- continue</button></form>
%     }
% }
</div>

@@ oauth_consent.html.ep
%# The consent page of the OAuth 2.1 flow (Hearth::Login::OAuth; docs/login.md "Apps and AI clients"): "<App> asks to ... as
%# <you>", one line per scope, Allow / Deny posting the same request back with the decision. Stash: s, client, scope, lines,
%# hidden (the request's parameters), client_link (its https address, when it gave one), error.
% layout 'hearth', title => 'Allow ' . $client->{name} . '?', app_name => 'Sign in', menu_email => $s->{email};
<div class="narrow">
<h1>Allow <%= $client->{name} %>?</h1>
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
<p class="lead"><strong><%= $client->{name} %></strong> asks to act as <strong><%= $s->{email} %></strong> on <%= app->base_domain %>. It would:</p>
<form method="post" action="/oauth/authorize" class="panel"><div class="panel__body">
% for my $k (sort keys %$hidden) {
  <input type="hidden" name="<%= $k %>" value="<%= $hidden->{$k} %>">
% }
<ul class="consent">
% for my $l (@$lines) {
  <li><%= $l %></li>
% }
</ul>
<p class="form-hint">Only what you can do yourself: an app never gets more than your account has, never your password, and never the administrator's abilities. You can disconnect it any time under <a href="/account#apps">Connected apps</a> on your account page.<% if ($client_link) { %> The app says it lives at <a href="<%= $client_link %>" rel="noopener nofollow"><%= $client_link %></a>.<% } %> Its id is <code><%= $client->{client_id} %></code>.</p>
  <div class="form-actions"><button type="submit" class="btn btn-primary" name="decision" value="allow">Allow</button><button type="submit" class="btn btn-ghost" name="decision" value="deny">Deny</button></div>
</div></form>
</div>

@@ approve.html.ep
%# the approve page the code mail links to (docs/login.md "The second factor"): what asks, from where, when -- Approve or This
%# wasn't me, both a POST. GET changes nothing; the clicker is not signed in by any of it.
% layout 'hearth', title => 'Approve this sign-in?', app_name => 'Sign in';
% my $asks = $ch->{kind} eq 'step-up' ? 'The admin page (or an admin command)' : 'A sign-in';
<div class="narrow">
% if ($done) {
<h1><%= $done eq 'approve' ? 'Approved' : 'Ended' %></h1>
%   if ($done eq 'approve') {
<p class="lead"><%= $asks %> for <%= $email %> may go on: the page that asked continues by itself. This device is not signed in by this -- nothing else to do here.</p>
%   } else {
<p class="lead">The attempt is ended and nothing was signed in. Someone who is not you knows the password of <%= $email %>: sign in and change it at the account page, then look at Security there.</p>
%   }
% } else {
<h1>Approve this <%= $ch->{kind} eq 'step-up' ? 'step-up' : 'sign-in' %>?</h1>
<p class="lead"><%= $asks %> for <strong><%= $email %></strong> is waiting for its second factor: from <%= $ch->{client} // 'an unknown address' %> (<%= $browser %>), <%= $ago %>.</p>
<form method="post" action="/approve/<%= param('token') %>" class="panel"><div class="panel__body">
  <p>If that is you, press Approve: the page that asked goes on by itself. If it is not, press "This wasn't me": the attempt ends, and you should change your password.</p>
  <div class="form-actions"><button type="submit" class="btn btn-primary" name="decision" value="approve">Approve</button><button type="submit" class="btn btn-danger" name="decision" value="refuse">This wasn't me</button></div>
</div></form>
% }
</div>

@@ approve_gone.html.ep
% layout 'hearth', title => 'This link has expired', app_name => 'Sign in';
<div class="narrow">
<h1>This link has expired</h1>
<p class="lead">It approved nothing: the attempt it belonged to is over -- finished, ended, or older than ten minutes. If you are still signing in, ask for a new code from the page that waits.</p>
<p><a class="btn btn-ghost" href="/login">Sign in</a></p>
</div>

@@ confirm.html.ep
%# the recovery address's confirmation page (from its mail): one button, then the address counts as confirmed
% layout 'hearth', title => 'Confirm your recovery address', app_name => 'Sign in';
<div class="narrow">
% if ($done) {
<h1>Confirmed</h1>
<p class="lead"><%= $address %> is the confirmed recovery address of <%= $t->{email} %>: a forgotten-password link goes there, and it may become the account's second factor (Security on the account page).</p>
<p><a class="btn btn-ghost" href="/account#security">Your account</a></p>
% } else {
<h1>Confirm your recovery address</h1>
<p class="lead"><%= $t->{email} %> named <strong><%= $address %></strong> as its recovery address. Confirm that this mailbox is yours.</p>
<form method="post" action="/confirm/<%= param('token') %>" class="panel"><div class="panel__body">
  <p>A forgotten-password link for <%= $t->{email} %> goes to this address, and a one-time sign-in code may, once the code by mail is turned on. Nothing happens if you do not press the button.</p>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Confirm</button></div>
</div></form>
% }
</div>

@@ expired.html.ep
% layout 'hearth', title => 'Link expired';
<div class="narrow">
<h1>This link has expired</h1>
<p class="lead">It was used already, is too old, or never existed. <a href="/forgot">Ask for a new one</a>, or ask an administrator.</p>
<p><a class="btn btn-ghost" href="/login">Back to sign in</a></p>
</div>

@@ block.html.ep
%# "Manage blocked addresses" -- the page a click-to-block link opens, like old prod's. Opening it changes nothing: only
%# "Add to block list" and a row's Unblock do, both POSTs from this page by the signed-in owner. Stash from _block_page:
%# mode owner|guest, offer (the visitor's addresses on the link, not blocked yet), main (their own address, when the
%# message came to it), all_blocked, blocked (the block list), notice, error.
% layout 'hearth', title => 'Manage blocked addresses', app_name => 'Account', menu_email => $s->{email};
% my $token = param('token');
% my $fmt = sub { my $x = "$_[0]"; 1 while $x =~ s/^(\d+)(\d{3})/$1,$2/; $x };
<div class="wide">
<h1>Manage blocked addresses <small>(<%= $s->{email} %>)</small></h1>
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
% if ($notice) {
<p class="banner banner--ok notice"><%= $notice %></p>
% }
% if ($mode eq 'guest') {
<section class="panel"><div class="panel__body">
<p>This link is for another account: the message was not sent to any address of <strong><%= $s->{email} %></strong>. Sign out, then sign in as the account the message was delivered to. Nothing here changes meanwhile.</p>
</div></section>
% } else {
%   if (@$offer) {
<form method="post" action="/block/<%= $token %>" class="panel" id="offer"><div class="panel__body">
<p>This message was sent to the address<%= @$offer == 1 ? '' : 'es' %> below. Untick any you do NOT want to block. A blocked address refuses mail from then on; every other address of yours keeps working.</p>
<div class="rows">
%     for my $e (@$offer) {
  <div class="item"><label class="check"><input type="checkbox" name="address" value="<%= $e->{address} %>" checked> <span>Block mail to <strong><%= $e->{address} %></strong><%= $e->{kind} eq 'domain' ? ' (an address at your own domain)' : $e->{kind} eq 'catchall' ? ' (it reaches you through your catch-all)' : '' %></span></label></div>
%     }
</div>
<div class="form-actions"><button type="submit" class="btn btn-primary">Add to block list</button></div>
</div></form>
%   } elsif ($all_blocked) {
<p class="banner banner--ok" id="all-blocked"><span>Everything this message was sent to is already on your block list.</span></p>
%   }
%   for my $e (@$main) {
<p class="banner banner--info main"><span>This message was sent to <strong><%= $e->{address} %></strong>, your account's main address. It cannot be blocked: that would stop all of your mail.</span></p>
%   }
<section class="panel" id="blocklist"><div class="panel__head"><h2 class="panel__title">Your block list <small>(<%= $fmt->(scalar @$blocked) %>)</small></h2></div><div class="panel__body">
%= include 'blocklist', blocked => $blocked, unblock_action => "/block/$token/unblock", list_id => 'blocked-rows', link_token => $token
</div></section>
% }
<p class="page-actions"><a class="btn" href="/account">Manage account</a></p>
</div>

@@ blocklist.html.ep
%# The signed-in account's block list, shared by the account page and the link page: a filter box (hides rows as you
%# type; the list is complete without the script), one form around the rows, an Unblock button per row (name=address,
%# so 1,600 rows are 1,600 buttons, not 1,600 forms). Stash: blocked (blocked_rows), unblock_action, list_id,
%# link_token (the link page's own token, or undef: "blocked <when> from this message's link").
% if (@$blocked) {
<div class="toolbar"><label class="sr-only" for="<%= $list_id %>-filter">Filter the list</label><input type="search" id="<%= $list_id %>-filter" class="form-input" data-filter="#<%= $list_id %>" placeholder="Filter (part of an address)" autocomplete="off" spellcheck="false"></div>
<form method="post" action="<%= $unblock_action %>" class="rows" id="<%= $list_id %>">
% for my $b (@$blocked) {
%   my $said = Hearth::Login::App::Controller::Main::blocked_text($b, $link_token);
%   my $seen = $b->{last_seen} ? ' · last mail ' . substr("$b->{last_seen}", 0, 10) : '';
  <div class="item paused" data-a="<%= $b->{address} %>"><div class="who"><span class="addr"><%= $b->{address} %></span><small><%= $said || 'blocked: mail to it is refused' %><%= $seen %></small></div><div class="acts"><button type="submit" name="address" value="<%= $b->{address} %>" class="btn btn-sm">Unblock</button></div></div>
% }
  <p class="nomatch text-muted" hidden>No blocked address matches the filter.</p>
</form>
% } else {
<p class="text-muted">Nothing is blocked.</p>
% }

@@ block_invalid.html.ep
% layout 'hearth', title => 'Link not valid', app_name => 'Account', menu_email => (current ? current->{email} : '');
<div class="narrow">
<h1>This link is not valid any more</h1>
<p class="lead">It is too old, or never existed. An address can still be blocked on <a href="/account">your account page</a>.</p>
</div>

@@ connect.html.ep
%# ---- app connect ---- The page the connect link lands on (docs/login.md "The phone app: the connect link and the QR"): for anyone,
%# no session, the same for every address. Stash from app_connect(): connect (Hearth::Login::Connect's links for the address, or for
%# the realm alone), bad (what was given had not the shape of an address).
% layout 'hearth', title => 'Hearth for Android';
% my $bd = app->base_domain;
<div class="narrow connect">
<h1>Hearth for Android</h1>
% if ($bad) {
<p class="banner banner--error error">That is not an email address. Open the link from your welcome mail or from your account page.</p>
% }
% if (defined $connect->{email}) {
<p class="lead">This is the sign-in link for <strong><%= $connect->{email} %></strong> on <strong><%= $bd %></strong>.</p>
% } else {
<p class="lead">This is the sign-in link for the Hearth realm at <strong><%= $bd %></strong>.</p>
% }
<section class="panel"><div class="panel__body">
<p>With the app installed on this phone, open it from here: it learns the realm and the address, then sends you to this realm's own sign-in page.</p>
<div class="connect__actions"><a class="btn btn-primary" href="<%= $connect->{scheme_url} %>">Open in the Hearth app</a><a class="btn btn-ghost" href="<%= $connect->{intent_url} %>">From Chrome on Android</a></div>
% if (length $connect->{android_url} || length $connect->{github_url}) {
<p>No app yet? <% if (length $connect->{android_url}) { %><a href="<%= $connect->{android_url} %>">Get it on Google Play</a><%= length $connect->{github_url} ? ' · ' : '' %><% } %><% if (length $connect->{github_url}) { %><a href="<%= $connect->{github_url} %>">Source on GitHub</a><% } %></p>
% }
% if (defined $connect->{qr_src}) {
<h3>From a desktop</h3>
<p>Scan this with the app (its scanner on the first screen) or with the phone's camera: it is this very link.</p>
<img class="qr qr--page" src="<%= $connect->{qr_src} %>" alt="QR code of this link" width="320" height="320">
% }
<p class="form-hint">A Hearth realm's app signs in through this realm's own login; nothing of yours is in this link but the address. Your password is typed on the sign-in page, never in the app.</p>
</div></section>
</div>
%# ---- end app connect ----

@@ account.html.ep
%# The account page in blocks (<details>): Your addresses, Blocked addresses, Your domains, Block an address, The footer
%# link in your mail -- each open when it has a few rows, closed with "Show all N" past that; the two lists carry a
%# filter box. Password and Sessions are plain panels. Stash from account(): delivering, blocked, domains, own_domain,
%# blocklink, sessions, tokens (the API's personal tokens), space (Your space: the mailbox and the drive, used and limit; space_rows).
% layout 'hearth', title => 'Your account', app_name => 'Account', menu_email => $s->{email}, links => (Hearth::Login::App::Controller::Main::is_admin($s) ? [ { href => '/admin', label => 'Admin' } ] : []);
% my $few = 8;
% my $fmt = sub { my $x = "$_[0]"; 1 while $x =~ s/^(\d+)(\d{3})/$1,$2/; $x };
% my $more = begin
%   my ($n) = @_;
<span class="more"><span class="when-closed"><%= $n > $few ? "Show all " . $fmt->($n) : 'Show' %></span><span class="when-open">Hide</span></span>
% end
<div class="wide">
<h1>Your account</h1>
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
% if ($notice) {
<p class="banner banner--ok notice"><%= $notice %></p>
% }
% if (my $ap = stash('app_pw')) {
%   if ($ap->{policy}{state} eq 'grace' || ($ap->{policy}{state} eq 'on' && !@{ $ap->{rows} })) {
<p class="banner banner--<%= $ap->{policy}{state} eq 'on' ? 'error' : 'warn' %>" id="app-passwords-banner"><%= $ap->{words} %> <a href="#app-passwords">App passwords</a></p>
%   }
% }
<p class="lead"><strong><%= $s->{display_name} // $s->{email} %></strong> &lt;<%= $s->{email} %>&gt;<br>
<small>roles: <%= $s->{roles} || 'none' %> · this session until <%= substr("$s->{expires_at}", 0, 16) %></small></p>

% if (@{ stash('space') // [] }) {
<section class="panel block" id="space"><div class="panel__head"><h2 class="panel__title">Your space</h2></div><div class="panel__body">
<p>What your mailbox and your drive hold, and how much each may hold. An administrator can raise a limit.</p>
<div class="space">
% for my $r (@{ stash('space') }) {
<div class="space__row<%= $r->{over} ? ' space__row--over' : '' %>" data-feature="<%= $r->{feature} %>">
<div class="space__line"><strong><%= $r->{name} %></strong> <span class="space__words"><%= $r->{line} %></span></div>
%   unless ($r->{unlimited} || !$r->{counted}) {
<div class="progress" role="progressbar" aria-label="<%= $r->{name} %> used" aria-valuemin="0" aria-valuemax="100" aria-valuenow="<%= $r->{over} ? 100 : $r->{percent} // 0 %>"><div class="progress__bar" style="width:<%= $r->{width} %>%"></div></div>
%   }
<small class="space__note"><%= $r->{note} %></small>
%   if ($r->{over_words}) {
<p class="space__over"><%= $r->{over_words} %></p>
%   }
</div>
% }
</div>
</div></section>
% }

% if (my $sum = stash('standing_sum')) {
%= include 'account_standing', sum => $sum
%= include 'account_invites', sum => $sum, invite_rows => stash('invite_rows') // []
% }

<details class="panel block" id="addresses"<%== @$delivering > $few ? '' : ' open' %>>
<summary><h2 class="panel__title">Your addresses <small>(<%= $fmt->(scalar @$delivering) %>)</small></h2><%= $more->(scalar @$delivering) %></summary>
<div class="panel__body">
% if ($own_domain) {
<p>Every address at <strong>@<%= $own_domain %></strong> is yours and lands in your mailbox -- there is nothing to set up. Give each party an address of its own, say <code>shop@<%= $own_domain %></code> to the shop, and when one starts bringing mail you do not want, block it here (or with the link in the mail): mail to it is refused from then on, every other address keeps working. You can also write <em>from</em> such an address (in webmail, an identity under Settings; in any other client, the From address), so the other side only ever sees it.</p>
% } else {
<p>Your address is not under one of this realm's mail domains, so no domain of your own is served here.</p>
% }
% if (@$delivering) {
<p><small>The addresses mail has come to, newest first. Blocking one moves it to the blocked list below.</small></p>
<div class="toolbar"><label class="sr-only" for="addr-rows-filter">Filter the list</label><input type="search" id="addr-rows-filter" class="form-input" data-filter="#addr-rows" placeholder="Filter (part of an address)" autocomplete="off" spellcheck="false"></div>
<form method="post" action="/account/block" class="rows" id="addr-rows">
% for my $m (@$delivering) {
%   my $what = $m->{kind} eq 'domain' ? 'at your own domain' : $m->{kind} eq 'catchall' ? 'reached you through your catch-all' : $m->{kind} eq 'forward' ? "an alias forwarding to $m->{forward_to}, set up by an administrator" : 'an alias, set up by an administrator';
%   my $seen = $m->{last_seen} ? ' · last mail ' . substr("$m->{last_seen}", 0, 10) . ($m->{messages} && $m->{messages} > 1 ? " ($m->{messages} messages)" : '') : '';
  <div class="item on" data-a="<%= $m->{address} %>"><div class="who"><span class="addr"><%= $m->{address} %></span><small><%= $what %><%= $seen %></small></div><div class="acts"><button type="submit" name="address" value="<%= $m->{address} %>" class="btn btn-sm btn-danger">Block</button></div></div>
% }
  <p class="nomatch text-muted" hidden>No address matches the filter.</p>
</form>
% } else {
<p><small>None seen yet<%= $own_domain ? ': the addresses at @' . $own_domain . ' that mail comes to will be listed here' : '' %>.</small></p>
% }
</div></details>

<details class="panel block" id="blocked"<%== @$blocked > $few ? '' : ' open' %>>
<summary><h2 class="panel__title">Blocked addresses <small>(<%= $fmt->(scalar @$blocked) %>)</small></h2><%= $more->(scalar @$blocked) %></summary>
<div class="panel__body">
<p>Mail to a blocked address is refused at the door: the sender sees it, nothing reaches you. Unblocking one lets it through again.</p>
%= include 'blocklist', blocked => $blocked, unblock_action => '/account/unblock', list_id => 'blocked-rows', link_token => undef
</div></details>

<details class="panel block" id="domains"<%== @$domains > $few ? '' : ' open' %>>
<summary><h2 class="panel__title">Your domains <small>(<%= $fmt->(scalar @$domains) %>)</small></h2><%= $more->(scalar @$domains) %></summary>
<div class="panel__body">
<p>The domains whose mail reaches you as a whole: every address at them is yours, blocked ones apart.</p>
% if (@$domains) {
<div class="rows">
% for my $d (@$domains) {
  <div class="item <%= $d->{paused} ? 'paused' : 'on' %>"><div class="who"><span class="addr">@<%= $d->{domain} %></span><small><%= $d->{what} %></small></div></div>
% }
</div>
% } else {
<p class="text-muted">None: your address is not under one of this realm's mail domains, and no catch-all points at you.</p>
% }
</div></details>

<details class="panel block" id="block-one" open>
<summary><h2 class="panel__title">Block/Unblock an address</h2><%= $more->(0) %></summary>
<div class="panel__body">
<p>Type an address of yours -- after two characters your addresses are suggested, the blocked ones marked -- then Block (mail to it is refused from now on) or Unblock (it reaches you again).</p>
<form method="post" action="/account/block" id="block-form">
  <div class="form-row"><label class="form-label" for="address">An address of yours</label>
  <div class="suggest"><input class="form-input" id="address" name="address" type="text" placeholder="<%= $own_domain ? "shop\@$own_domain" : 'name@domain' %>" required autocomplete="off" spellcheck="false" data-suggest="/account/suggest" data-suggest-key="address"></div></div>
  <div class="form-actions"><button type="submit" class="btn btn-danger">Block</button><button type="submit" class="btn" formaction="/account/unblock">Unblock</button></div>
</form>
</div></details>

% if ($blocklink) {
<details class="panel block" id="footer-link" open>
<summary><h2 class="panel__title">The footer link in your mail</h2><%= $more->(0) %></summary>
<div class="panel__body">
% if ($blocklink->{on}) {
<p>A message to one of your masked addresses gets a short footer: a link that blocks that address in one step, from any mail client, and the line <em>Reply from the alias</em>, which says a reply goes out from the address the message came to. Your addresses above are drawn from these links.</p>
<form method="post" action="/account/blocklink"><input type="hidden" name="on" value="0"><button type="submit" class="btn">Stop adding the footer to my mail</button></form>
% } else {
<p>Your incoming mail carries no footer -- no block link, no reply line -- and new masked addresses are not listed above. Addresses can still be blocked here.</p>
<form method="post" action="/account/blocklink"><input type="hidden" name="on" value="1"><button type="submit" class="btn">Add the footer to my mail again</button></form>
% }
</div></details>
% }

<section class="panel" id="password"><div class="panel__head"><h2 class="panel__title">Password</h2></div><div class="panel__body">
<form method="post" action="/account/password">
  <div class="form-row"><label class="form-label" for="current">Current password</label>
  <input class="form-input" id="current" name="current" type="password" autocomplete="current-password" required></div>
  <div class="form-row"><label class="form-label" for="password">New password <small>(<%= password_min %> characters or more)</small></label>
  <input class="form-input" id="password" name="password" type="password" autocomplete="new-password" required minlength="<%= password_min %>"></div>
  <div class="form-row"><label class="form-label" for="password2">New password, again</label>
  <input class="form-input" id="password2" name="password2" type="password" autocomplete="new-password" required minlength="<%= password_min %>"></div>
  <div class="form-row"><label><input type="checkbox" name="revoke_all" value="1"<%= (eval { $c->security->{revoke_all_default} }) ? ' checked' : '' %>> Also disconnect apps, revoke personal API tokens and forget trusted browsers <small>(every other session is signed out either way; tick this if someone else may have had your password)</small></label></div>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Change password</button></div>
</form>
</div></section>

<section class="panel" id="security"><div class="panel__head"><h2 class="panel__title">Security</h2></div><div class="panel__body">
% my $code_hint = 'a current code: the app\'s six digits' . ($mf ? ', the ten from a mailed code' : '') . ($sf && $sf->{confirmed} ? ', or a recovery code' : '');
% if ($grace && !$any_factor && !$grace->{open}) {
<p class="banner banner--<%= $grace->{over} ? 'error' : 'warn' %>" id="grace"><%= $grace->{over} ? ($limited ? 'Your sign-in is limited to setting up a second factor: it has been required of this account since ' . when_text($grace->{since_epoch}) . ' and the grace ended ' . when_text($grace->{ends_epoch}) . '. Set one up below and you are through.' : 'A second factor has been required of this account since ' . when_text($grace->{since_epoch}) . ' and the grace ended ' . when_text($grace->{ends_epoch}) . ': your next sign-in may do nothing but set one up. Do it below.') : 'Your account must have a second factor within ' . Hearth::Identity::Admin::days_word($grace->{days_left}) . ' (by ' . when_text($grace->{ends_epoch}) . '): set one up below. After that a sign-in without one may only do that.' %></p>
% }
% if ($any_factor) {
<p>Second factor: <%= join(' and ', ($sf && $sf->{confirmed} ? 'an authenticator app' : ()), ($mf ? "a code by mail to $mf->{address}" : ())) %>. A browser you have not trusted asks for it when you sign in<%= $admin_factor ? '; the admin page and the API\'s admin abilities ask for it once an hour, every browser' : '' %>.<%= $required ? ' A second factor is required of this account' . (($grace && !$grace->{open}) ? ' since ' . when_text($grace->{since_epoch}) : '') . '.' : '' %></p>
% } elsif (!defined $pending_key) {
<p>Second factor: none.<%= $required ? (($grace && !$grace->{open}) ? ' A second factor is ' . Hearth::Identity::Admin::grace_words($grace) . ': set one up below.' : ' An operator requires one of this account: set one up below.') : $admin_factor ? ' As an administrator you need one: the admin page and the API\'s admin abilities ask for a six-digit code from an authenticator app, or a code mailed to your recovery address, once an hour, on top of your password.' : ' An authenticator app on your phone, or a code mailed to your recovery address, adds a second step to your password when you sign in from a browser you have not trusted.' %></p>
% }
% if ($code_out) {
<p class="banner banner--ok">A code was mailed to <%= $rec_masked %> <%= ago_text($code_out->{sent_epoch}) %>; it works for ten minutes here and on the admin page.</p>
% }
<h3>Authenticator app</h3>
% if ($sf && $sf->{confirmed}) {
<p>Enrolled since <%= when_text($sf->{enrolled_at}) %><%= $sf->{last_used_at} ? ', last used ' . when_text($sf->{last_used_at}) : '' %>. <%= $recovery_left %> recovery code<%= $recovery_left == 1 ? '' : 's' %> left<%= $recovery_left ? ' -- each works once in place of the app' : '' %>.</p>
%   if ($recovery_codes) {
<h3>Your recovery codes</h3>
<p>Each works once in place of the app. Keep them where you keep passwords: they are not shown again.</p>
<pre class="codes"><%= join "\n", @$recovery_codes %></pre>
%   }
<form method="post" action="/account/second-factor/recovery-codes">
  <div class="form-row"><label class="form-label" for="rc-code">New recovery codes <small>(<%= $code_hint %>)</small></label>
  <input class="form-input" id="rc-code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" required></div>
  <div class="form-actions"><button type="submit" class="btn">Make ten new recovery codes</button></div>
</form>
<form method="post" action="/account/second-factor/off">
  <div class="form-row"><label class="form-label" for="off-code">Turn it off <small>(<%= $code_hint %>)</small></label>
  <input class="form-input" id="off-code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" required></div>
  <div class="form-actions"><button type="submit" class="btn btn-danger">Turn the authenticator app off</button></div>
</form>
% } elsif (defined $pending_key) {
<p>Scan this with your authenticator app (Google Authenticator, Aegis, 1Password, Apple Passwords and the like), or type the key into it, then enter the six-digit code the app shows to finish. Nothing counts until you do.</p>
%   if ($qr) {
<p><img class="qr" src="<%= $qr %>" alt="QR code for the authenticator app" width="200" height="200"></p>
%   }
<p>Key: <code class="key"><%= join ' ', $pending_key =~ /.{1,4}/g %></code> (time-based, SHA1, six digits, 30 seconds)<br><a href="<%= $otpauth %>">Open in an authenticator app on this device</a></p>
%   if ($recovery_codes) {
<h3>Your recovery codes</h3>
<p>Each works once in place of the app, for the day the phone is lost. Keep them where you keep passwords: they are not shown again.</p>
<pre class="codes"><%= join "\n", @$recovery_codes %></pre>
%   }
<form method="post" action="/account/second-factor/confirm">
  <div class="form-row"><label class="form-label" for="confirm-code">The code the app shows now</label>
  <input class="form-input" id="confirm-code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" required></div>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Confirm</button></div>
</form>
<form method="post" action="/account/second-factor/totp"><div class="form-actions"><button type="submit" class="btn btn-ghost">Start over with a new key</button></div></form>
% } else {
<p>None. Google Authenticator, Aegis, 1Password, Apple Passwords and the like: six digits every thirty seconds, nothing travels but the code.</p>
<form method="post" action="/account/second-factor/totp"><div class="form-actions"><button type="submit" class="btn btn-primary">Set up an authenticator app</button></div></form>
% }
<h3>Code by mail</h3>
% if ($mf) {
<p>On since <%= when_text($mf->{enrolled_at}) %>: a ten-digit code and an approve link are mailed to <%= $mf->{address} %> (your recovery address) when asked<%= $mf->{last_used_at} ? '; last used ' . when_text($mf->{last_used_at}) : '' %>. Three mails an hour.</p>
<form method="post" action="/account/second-factor/send"><div class="form-actions"><button type="submit" class="btn">Send me a code</button><span class="form-hint">for turning a factor off, new recovery codes, or a change of the recovery address</span></div></form>
<form method="post" action="/account/second-factor/mail/off">
  <div class="form-row"><label class="form-label" for="mail-off-code">Turn it off <small>(<%= $code_hint %>)</small></label>
  <input class="form-input" id="mail-off-code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" required></div>
  <div class="form-actions"><button type="submit" class="btn btn-danger">Turn the code by mail off</button></div>
</form>
% } elsif (!$rec) {
<p>Off. Set a recovery address below and confirm it; then a code mailed there can be your second factor, alone or beside the app.</p>
% } elsif ($rec_in_suite) {
<p>Off. Your recovery address <%= $rec->{address} %> is inside this realm: a mailbox your password opens cannot be the second factor. Set one elsewhere below to use a code by mail.</p>
% } elsif (!$rec->{confirmed}) {
<p>Off. Confirm your recovery address <%= $rec->{address} %> first (below); then a code mailed there can be your second factor.</p>
% } else {
<p>Off. A ten-digit code and an approve link mailed to <%= $rec->{address} %> (your confirmed recovery address) can be your second factor, alone or beside the app.</p>
<form method="post" action="/account/second-factor/mail/on"><div class="form-actions"><button type="submit" class="btn btn-primary">Turn the code by mail on</button></div></form>
% }
<h3>Trusted browsers <small>(<%= scalar @$browsers %>)</small></h3>
% if (@$browsers) {
<p>These sign in with the password alone until the day named; the admin page asks for the factor all the same. Forget one you do not recognise.</p>
<div class="rows">
%   for my $b (@$browsers) {
<div class="item"><div class="who"><%= $b->{name} // 'a browser' %><%= $b->{mine} ? ' (this one)' : '' %><small>from <%= $b->{client} // '?' %> · trusted <%= when_text($b->{created_at}) %> · last seen <%= when_text($b->{last_seen_at}) %> · until <%= when_text($b->{expires_at}) %></small></div>
<div class="acts"><form method="post" action="/account/browsers/forget"><input type="hidden" name="id" value="<%= $b->{id} %>"><button type="submit" class="btn btn-sm">Forget</button></form></div></div>
%   }
</div>
<form method="post" action="/account/browsers/forget"><input type="hidden" name="all" value="1"><div class="form-actions"><button type="submit" class="btn btn-danger">Forget all</button></div></form>
% } else {
<p>None. "Trust this browser for 30 days" at a sign-in puts one here.</p>
% }
% if (@$step_ups) {
<h3>Last step-ups</h3>
<ul class="sessions">
%   for my $u (@$step_ups) {
<li><%= when_text($u->{at}) %> · <%= ($u->{detail}{via} // '') eq 'api' ? 'through the API' : 'on the admin page' %><%= ($u->{detail}{method} // '') eq 'recovery' ? ' with a recovery code' : ($u->{detail}{method} // '') eq 'mail' ? ' with a mailed code' : '' %><%= length($u->{client} // '') ? " · from $u->{client}" : '' %></li>
%   }
</ul>
% }
<h3 id="lock">Lock your account</h3>
<p>If someone else may be in: locking signs everything out at once -- every session, this one too, every token, every app, every trusted browser -- and nothing can sign in or send mail until it is unlocked; mail to you still arrives. Security notices mailed to you carry the same button. To unlock it afterwards: <a href="/unlock">/unlock</a> (a code to your confirmed recovery address, or a request to the administrators)<%= Hearth::Login::App::Controller::Main::is_admin($s) ? '; as an administrator: sudo hearth account unlock on an operator node, or another administrator' : '' %>.</p>
<form method="post" action="/account/lock">
  <div class="form-row"><label class="form-label" for="lock-why">Why <small>(optional, a few words)</small></label><input class="form-input" id="lock-why" name="why" type="text" maxlength="200"></div>
  <div class="form-row"><label class="form-label" for="lock-confirm">Type LOCK to confirm</label><input class="form-input" id="lock-confirm" name="confirm" type="text" autocomplete="off" spellcheck="false" required style="max-width:9rem"></div>
  <div class="form-actions"><button type="submit" class="btn btn-danger">Lock my account</button></div>
</form>
</div></section>

<section class="panel" id="recovery"><div class="panel__head"><h2 class="panel__title">Recovery address</h2></div><div class="panel__body">
<p>Where a "forgot your password" link is mailed. Without one it goes to your mailbox here -- the one you may be locked out of when you need the link. Another address of yours; leave the box empty to clear it. Once confirmed by the link mailed to it, it can also be your second factor (Security above).</p>
% if ($rec) {
<p><%= $rec->{address} %>: <%= $rec->{confirmed} ? 'confirmed ' . when_text($rec->{confirmed_at}) : 'not confirmed yet' %>.</p>
%   if (!$rec->{confirmed}) {
<form method="post" action="/account/recovery/confirm"><div class="form-actions"><button type="submit" class="btn">Send the confirmation mail again</button></div></form>
%   }
% }
<form method="post" action="/account/recovery">
  <div class="form-row"><label class="form-label" for="recovery_email">Recovery address</label>
  <input class="form-input" id="recovery_email" name="recovery_email" type="email" value="<%= $s->{recovery_email} // '' %>" autocomplete="email" spellcheck="false"></div>
% if ($any_factor) {
  <div class="form-row"><label class="form-label" for="recovery-code">Your second factor <small>(a change needs <%= $code_hint %>)</small></label>
  <input class="form-input" id="recovery-code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false"></div>
% } else {
  <div class="form-row"><label class="form-label" for="recovery-current">Your current password <small>(a new address needs it: a forgot-password link goes there)</small></label>
  <input class="form-input" id="recovery-current" name="current" type="password" autocomplete="current-password"></div>
% }
  <div class="form-actions"><button type="submit" class="btn">Save</button></div>
</form>
</div></section>

<section class="panel" id="sessions"><div class="panel__head"><h2 class="panel__title">Sessions <small>(<%= scalar @$sessions %>)</small></h2></div><div class="panel__body">
<ul class="sessions">
% for my $x (@$sessions) {
<li><%= $x->{session_id} eq $s->{session_id} ? 'this one' : 'another' %><%= ($x->{via} // '') eq 'api' ? ' (through the API)' : '' %> · from <%= $x->{client} // '?' %><%= defined $x->{user_agent} && length $x->{user_agent} ? ' · ' . substr($x->{user_agent}, 0, 60) : '' %> · last seen <%= substr("$x->{last_seen_at}", 0, 16) %> · until <%= substr("$x->{expires_at}", 0, 16) %></li>
% }
</ul>
% if (@$sessions > 1) {
<div class="form-actions"><form method="post" action="/account/sessions/clear"><button type="submit" class="btn">Sign out everywhere else</button></form></div>
% }
</div></section>

<section class="panel" id="tokens"><div class="panel__head"><h2 class="panel__title">Tokens <small>(<%= scalar @$tokens %>)</small></h2></div><div class="panel__body">
<p>Personal tokens made through the API at <code>api.<%= app->base_domain %></code> (<a href="/account/api">what it offers you</a>): a script or an app holding one acts as you, within its scope, until it expires or you revoke it here. Revoke any you do not recognise -- whatever holds it is out at once. No personal token runs the admin abilities: those take a one-hour admin token, minted with a code from your authenticator app (Security, above).</p>
% if (@$revoked_admin) {
<p class="banner banner--info">On <%= when_text($revoked_admin->[0]{at}) %> <%= @$revoked_admin == 1 ? 'your personal token ' . (defined $revoked_admin->[0]{detail}{name} ? "\"$revoked_admin->[0]{detail}{name}\" " : '') . 'of scope admin was' : scalar(@$revoked_admin) . ' personal tokens of scope admin were' %> revoked by the upgrade: admin abilities run on the one-hour admin token now.</p>
% }
% if (@$tokens) {
<div class="rows">
% for my $k (@$tokens) {
%   my $may = $k->{scope} eq 'read' ? 'may read' : $k->{scope} eq 'admin' ? 'may administer' : 'may read and write';
  <div class="item on"><div class="who"><span class="addr"><%= $k->{name} %></span><small><%= $may %> · made <%= substr("$k->{created_at}", 0, 10) %> · last used <%= $k->{last_used_at} ? substr("$k->{last_used_at}", 0, 16) : 'never' %> · until <%= substr("$k->{expires_at}", 0, 10) %></small></div>
  <div class="acts"><form method="post" action="/account/tokens/revoke"><input type="hidden" name="id" value="<%= $k->{id} %>"><button type="submit" class="btn btn-sm btn-danger">Revoke</button></form></div></div>
% }
</div>
% } else {
<p class="text-muted">None. A token is made through the API itself, signed in with your password.</p>
% }
</div></section>

% if (my $ap = stash('app_pw')) {
%   my %svc = (mail => 'mail', calendar => 'calendars', contacts => 'contacts', files => 'files');
<section class="panel" id="app-passwords"><div class="panel__head"><h2 class="panel__title">App passwords <small>(<%= scalar @{ $ap->{rows} } %>)</small></h2></div><div class="panel__body">
<p>Mail programs (Thunderbird, Apple Mail, a phone's mail app), calendar and contact apps (CalDAV and CardDAV) and file managers (WebDAV, davfs2) sign in with a password alone -- no second factor reaches them. Give each one an app password of its own: made here, shown once, good only for the services you tick, never for this page or any sign-in, and revoked on its own when the laptop or phone is gone. The user name stays your address, <code><%= $s->{email} %></code>.</p>
<p class="<%= $ap->{policy}{state} eq 'off' ? '' : 'banner banner--' . ($ap->{policy}{state} eq 'on' ? 'info' : 'warn') %>"><%= $ap->{words} %></p>
%   if (my $n = stash('new_app_password')) {
<h3>Your new app password: <%= $n->{row}{name} %></h3>
<p>Type or paste it into the program as its password, dashes included. It is not shown again.</p>
<div class="copyrow"><input class="form-input" type="text" readonly value="<%= $n->{password} %>" aria-label="The new app password" onfocus="this.select()" autocomplete="off" spellcheck="false" style="font-family:var(--font-mono,monospace)"><button type="button" class="btn btn-sm copy" data-copy="<%= $n->{password} %>">Copy</button></div>
%   }
%   if (@{ $ap->{rows} }) {
<div class="rows">
%     for my $k (@{ $ap->{rows} }) {
  <div class="item on"><div class="who"><span class="addr"><%= $k->{name} %></span><small><%= join(', ', map { $svc{$_} // $_ } @{ $k->{scopes} }) %><%= defined $k->{device_name} ? " · device $k->{device_name}" : '' %> · made <%= substr("$k->{created_at}", 0, 10) %> · last seen <%= $k->{last_used_at} ? substr("$k->{last_used_at}", 0, 16) . (defined $k->{last_used_addr} ? " from $k->{last_used_addr}" : '') . (defined $k->{last_used_service} ? " ($k->{last_used_service})" : '') : 'never' %></small></div>
  <div class="acts"><form method="post" action="/account/app-passwords/revoke"><input type="hidden" name="id" value="<%= $k->{id} %>"><button type="submit" class="btn btn-sm btn-danger">Revoke</button></form></div></div>
%     }
</div>
%   } else {
<p class="text-muted">None yet.</p>
%   }
<h3>Make one</h3>
<form method="post" action="/account/app-passwords/create">
  <div class="form-row"><label class="form-label" for="ap-name">What it is for</label>
  <input class="form-input" id="ap-name" name="name" type="text" maxlength="100" placeholder="Thunderbird on the laptop" required autocomplete="off"></div>
  <div class="form-row"><span class="form-label">It may open</span>
%   for my $k (qw(mail calendar contacts files)) {
  <label style="margin-right:var(--space-3)"><input type="checkbox" name="scopes" value="<%= $k %>" checked> <%= { mail => 'mail (IMAP, sending)', calendar => 'calendars', contacts => 'contacts', files => 'files (WebDAV)' }->{$k} %></label>
%   }
  </div>
%   if (@{ $ap->{devices} }) {
  <div class="form-row"><label class="form-label" for="ap-device">For the device <small>(optional: removing the device revokes it)</small></label>
  <select class="form-input" id="ap-device" name="device" style="max-width:24rem"><option value="">none</option>
%     for my $d (@{ $ap->{devices} }) {
    <option value="<%= $d->{uuid} %>"><%= $d->{name} %> (<%= $d->{kind} %>)</option>
%     }
  </select></div>
%   }
%   if ($ap->{factor}) {
  <div class="form-row"><label class="form-label" for="ap-code">A fresh code <small>(your authenticator app, a mailed code, or a recovery code)</small></label>
  <input class="form-input" id="ap-code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" required style="max-width:9rem"></div>
%   } else {
  <div class="form-row"><label class="form-label" for="ap-current">Your current password <small>(an app password opens your mail and files on its own: proving the password is what stands in for a second factor)</small></label>
  <input class="form-input" id="ap-current" name="current" type="password" autocomplete="current-password" required style="max-width:24rem"></div>
%   }
  <div class="form-actions"><button type="submit" class="btn btn-primary">Make an app password</button></div>
</form>
%   if (($ap->{policy}{why} // '') ne 'realm') {
<h3>Require them</h3>
%     if ($ap->{opted_in}) {
<p>You asked that your main password be refused by these programs: only app passwords work there.</p>
%     } else {
<p>Refuse your main password in these programs from now on, so that only app passwords work there<%= ($ap->{policy}{why} // '') eq 'second_factor' ? ' -- at once, without waiting for the end of the grace' : '' %>. Make the app passwords first: a program still on the main password is refused at once.</p>
%     }
<form method="post" action="/account/app-passwords/require"><input type="hidden" name="on" value="<%= $ap->{opted_in} ? 0 : 1 %>">
%     if ($ap->{factor}) {
  <div class="form-row"><label class="form-label" for="ap-req-code">A fresh code</label><input class="form-input" id="ap-req-code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" required style="max-width:9rem"></div>
%     } else {
  <div class="form-row"><label class="form-label" for="ap-req-current">Your current password</label><input class="form-input" id="ap-req-current" name="current" type="password" autocomplete="current-password" required style="max-width:24rem"></div>
%     }
  <div class="form-actions"><button type="submit" class="btn<%= $ap->{opted_in} ? '' : ' btn-danger' %>"><%= $ap->{opted_in} ? 'Withdraw my choice' : 'Refuse my main password there' %></button></div>
</form>
%   }
</div></section>
% }

<section class="panel" id="apps"><div class="panel__head"><h2 class="panel__title">Connected apps <small>(<%= scalar @{ $apps // [] } %>)</small></h2></div><div class="panel__body">
<p>Apps and AI clients you allowed into your account on a consent page of this site (OAuth): each acts as you, within what you allowed, until you disconnect it here -- its tokens stop working at once, and it asks again the next time it wants in. An app never has your password and never the administrator's abilities. Your own Claude connects to <code>https://api.<%= app->base_domain %>/mcp</code> this way (<a href="/account/api">the API page</a> says how).</p>
% if (@{ $apps // [] }) {
<div class="rows">
% for my $k (@$apps) {
%   my %sc = map { $_ => 1 } split /\s+/, ($k->{scope} // '');
%   my $may = join ', ', ($sc{write} ? 'may read and change your things' : $sc{read} ? 'may read your things' : 'may do nothing'), ($sc{offline_access} ? 'stays connected' : 'until you close it');
  <div class="item on"><div class="who"><span class="addr"><%= $k->{name} %></span><small><%= $may %> · since <%= substr("$k->{granted_at}", 0, 10) %> · last used <%= $k->{last_used_at} ? substr("$k->{last_used_at}", 0, 16) : 'never' %> · <%= ($k->{tokens} // 0) + 0 %> live token<%= ($k->{tokens} // 0) == 1 ? '' : 's' %> · <code><%= $k->{client_id} %></code></small></div>
  <div class="acts"><form method="post" action="/account/apps/revoke"><input type="hidden" name="client_id" value="<%= $k->{client_id} %>"><button type="submit" class="btn btn-sm btn-danger">Disconnect</button></form></div></div>
% }
</div>
% } else {
<p class="text-muted">None. An app appears here once you allow it on its consent page.</p>
% }
</div></section>

%# ---- app connect ---- "Get the app" (docs/login.md "The phone app: the connect link and the QR"); connect from account(), undef when off
% if ($connect) {
<section class="panel" id="app"><div class="panel__head"><h2 class="panel__title">Get the app</h2></div><div class="panel__body">
<p>Hearth for Android does your mail, your files and your notes on a phone. It signs in through this realm's own sign-in page -- your password is typed there, never in the app -- so all it needs first is where you are and who. This link tells it:</p>
<div class="copyrow"><input class="form-input" type="url" readonly value="<%= $connect->{connect_url} %>" aria-label="Your connect link" onfocus="this.select()"><button type="button" class="btn btn-sm copy" data-copy="<%= $connect->{connect_url} %>">Copy</button></div>
<p>Open it on the phone once the app is installed, or scan it with the app:</p>
%   if ($connect->{qr_ok}) {
<p><img class="qr qr--connect" src="<%= $connect->{qr_src} %>" alt="QR code of your connect link" width="240" height="240"></p>
%   } else {
<p class="text-muted">(The QR cannot be drawn on this node: libimager-qrcode-perl is not installed.)</p>
%   }
%   if (length $connect->{android_url} || length $connect->{github_url}) {
<p><% if (length $connect->{android_url}) { %><a href="<%= $connect->{android_url} %>">Get it on Google Play</a><%= length $connect->{github_url} ? ' · ' : '' %><% } %><% if (length $connect->{github_url}) { %><a href="<%= $connect->{github_url} %>">Source on GitHub</a><% } %></p>
%   }
</div></section>
% }
%# ---- end app connect ----
</div>

@@ account_api.html.ep
%# The API section of the account page (docs/login.md "The API"): what the API is, how to get hearth-cli and a token and the
%# Claude Code skill, then the abilities this account may use from Hearth::API::Abilities, grouped as llms.txt groups them,
%# each a row that opens on its page (Hearth::API::Reference's Markdown, rendered). The admin group is marked as needing the
%# one-hour admin token. Stash from account_api(): groups, ref, install, login_line, skill, own_ca, api_on, own_domain.
% layout 'hearth', title => 'The API', app_name => 'Account', menu_email => $s->{email}, links => (Hearth::Login::App::Controller::Main::is_admin($s) ? [ { href => '/admin', label => 'Admin' } ] : []);
% my $b = $ref->base;
<div class="wide api">
<h1>The API <small><%= $ref->host %></small></h1>
% unless ($api_on) {
<p class="banner banner--error error">This realm does not run the API yet: nothing answers at <%= $ref->host %>. Below is what it offers once an administrator enables the api feature.</p>
% }
<p class="lead">Everything you do on these pages, a script, a phone or an AI client can do for you over HTTPS at <code><%= $b %>/api/v1</code>: sign in with your address and password, hold a token, and call the abilities below -- every answer is JSON, every error a sentence. This page lists the abilities your account may use, each with its parameters and ready-to-run examples (cURL, hearth-cli, Perl, MCP); the same reference answers at <code><%= $b %>/llms.txt</code> to a call that carries your token.</p>
% if ($api_on) {
<p>In a browser: <a href="<%= $b %>/">the API reference, as you</a> -- the same abilities as pages in this look, with a search box and every example -- and <a href="<%= $b %>/apps-and-ai-clients">Apps and AI clients</a>, how an app or a Claude connects to your account without your password.</p>
% }

<section class="panel" id="api-start"><div class="panel__head"><h2 class="panel__title">Getting started</h2></div><div class="panel__body">
<h3>hearth-cli, the command line</h3>
<p>One command per ability -- <code>hearth-cli account show</code>, <code>hearth-cli blocks add shop@<%= $own_domain // 'you.example.com' %></code> -- from the realm's own apt repository, the one Hearth itself comes from. It asks for your password, keeps the token in a file only you can read, and refreshes it.</p>
<pre><code><%= join "\n", @$install, $login_line %></code></pre>
% if ($own_ca) {
<p>This realm signs its certificates with its own authority: <code>--ca</code> names its certificate, which an administrator prints with <code>sudo hearth cert ca</code> on a node of the realm.</p>
% }
<h3>From a shell</h3>
<p>Sign in -- curl asks for the password; nothing goes on the command line -- then send the token as a header on every call, from a curl config file only you can read. <code><%= $b %>/getting-started.md</code> (with the token) walks through the rest: the refresh, the statuses, a personal token for a script.</p>
<pre><code>umask 077; curl -sS -u <%= $s->{email} %> -X POST '<%= $b %>/api/v1/auth/login' > session.json
printf 'header = "Authorization: Bearer %s"\n' "$(python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])' < session.json)" > ~/.config/hearth-api/curlrc
curl -s -K ~/.config/hearth-api/curlrc '<%= $b %>/api/v1/account'</code></pre>
<h3>In Claude</h3>
<p>Claude Code, Claude Desktop and claude.ai connect to your account over MCP at <code><%= $b %>/mcp</code>: add it as a connector (or with the line below), sign in here when the browser opens, allow it on the consent page, and every ability below is a tool it can use as you -- within what you allowed. The app shows under <a href="/account#apps">Connected apps</a>, where one button disconnects it.</p>
<pre><code>claude mcp add --transport http hearth <%= $b %>/mcp</code></pre>
<h3>In Claude Code, as a skill</h3>
<p>A skill that looks every call up in this reference before writing it. It is behind your token like every page: fetch it with the curl config file above into your skills directory.</p>
<pre><code><%= join "\n", @$skill %></code></pre>
</div></section>

% for my $g (@$groups) {
<section class="panel api-group<%= $g->{admin} ? ' api-group--admin' : '' %>" id="api-<%= $g->{name} %>"><div class="panel__head"><h2 class="panel__title"><%= $g->{name} %> <small>(<%= scalar @{ $g->{abilities} } %>)</small></h2><% if ($g->{admin}) { %><span class="pill pill--warn">needs the one-hour admin token</span><% } %></div><div class="panel__body">
% if ($g->{admin}) {
<p>The administrator's abilities. They run on the one-hour admin token -- <code>POST <%= $b %>/api/v1/auth/admin-token</code> with your sign-in token and the code from your authenticator app -- never on a sign-in or a personal token; the examples write it as <code>$ADMIN_TOKEN</code>. hearth-cli asks for the code by itself.</p>
% }
% for my $a (@{ $g->{abilities} }) {
<details class="api-ability" id="api-<%= $a->{id} %>"><summary><b><%= $a->{title} %></b> <code><%= $a->{method} %> <%= $a->{path_shown} %></code><small><%= $a->{summary} %></small></summary>
<div class="api-page"><%== $a->{html} %></div>
</details>
% }
</div></section>
% }
</div>

@@ account_identities.html.ep
%# Your identities (docs/webmail.md "Your identities, over the API and on the account page"): the webmail's From lines, the default
%# first, a search box, fifty to a page, an Add form. Stash: list ({ items, total, offset, limit, next, default }), q, offset, error,
%# notice, add_email, from_words.
% layout 'hearth', title => 'Your identities', app_name => 'Account', menu_email => $s->{email}, links => (Hearth::Login::App::Controller::Main::is_admin($s) ? [ { href => '/admin', label => 'Admin' } ] : []);
% my $esc = sub { Mojo::Util::url_escape($_[0] // '') };
<div class="wide identities">
<h1>Your identities<% if ($list) { %> <small>(<%= $list->{total} %><%= length $q ? ' matching' : '' %>)</small><% } %></h1>
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
% if ($notice) {
<p class="banner banner--ok notice"><%= $notice %></p>
% }
<p class="lead">An identity is a From line you write from -- the address, the name beside it, a reply-to, a Bcc and a signature. The webmail offers them when you write, and the phone app reads the same list. You may write from <%= $from_words %>; an identity for each of those is made for you, and one you remove stays removed.</p>

<section class="panel" id="identity-add"><div class="panel__head"><h2 class="panel__title">Add an identity</h2></div><div class="panel__body">
<form method="post" action="/account/identities/add" class="identity-add">
  <div class="form-row"><label class="form-label" for="add-email">Address <small>(any address at <%= $own_domain ? "\@$own_domain" : 'your own domain' %>, or one of yours)</small></label>
  <input class="form-input" id="add-email" name="email" type="email" required maxlength="128" value="<%= $add_email %>" placeholder="<%= $own_domain ? "shop\@$own_domain" : 'you@example.com' %>" autocomplete="off" spellcheck="false"></div>
  <div class="form-row"><label class="form-label" for="add-name">Name <small>(your display name when left empty)</small></label>
  <input class="form-input" id="add-name" name="name" maxlength="128" value=""></div>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Add</button></div>
</form>
</div></section>

% if ($list) {
<section class="panel" id="identity-list"><div class="panel__head"><h2 class="panel__title">The list</h2></div><div class="panel__body">
<form method="get" action="/account/identities" class="toolbar" role="search"><label class="sr-only" for="identities-q">Search your identities</label>
<input type="search" id="identities-q" name="q" class="form-input" value="<%= $q %>" placeholder="Search (part of an address or a name)" autocomplete="off" spellcheck="false">
<button type="submit" class="btn btn-ghost">Search</button><% if (length $q) { %> <a class="btn btn-ghost" href="/account/identities">All</a><% } %></form>
%   if (!@{ $list->{items} }) {
<p class="text-muted"><%= length $q ? 'No identity matches.' : 'No identities yet.' %></p>
%   }
<div class="rows">
%   for my $i (@{ $list->{items} }) {
  <div class="item" data-id="<%= $i->{id} %>"><div class="who"><a class="addr" href="/account/identities/<%= $i->{id} %>"><%= $i->{email} %></a><small><%= length $i->{name} ? $i->{name} : '(no name)' %><%= length $i->{signature} ? ' · a signature' : '' %><%= length $i->{reply_to} ? " · replies to $i->{reply_to}" : '' %><%= $i->{made_by} eq 'hearth' ? ' · made for you' : '' %></small></div>
  <div class="acts"><% if ($i->{default}) { %><span class="pill">default</span><% } %><a class="btn btn-sm btn-ghost" href="/account/identities/<%= $i->{id} %>">Edit</a></div></div>
%   }
</div>
%   if ($list->{offset} > 0 || defined $list->{next}) {
<p class="pager"><% if ($list->{offset} > 0) { %><a class="btn btn-sm btn-ghost" href="/account/identities?q=<%= $esc->($q) %>&amp;offset=<%= $list->{offset} > 50 ? $list->{offset} - 50 : 0 %>">Previous</a><% } %>
<small><%= $list->{offset} + 1 %>-<%= $list->{offset} + @{ $list->{items} } %> of <%= $list->{total} %></small>
<% if (defined $list->{next}) { %><a class="btn btn-sm btn-ghost" href="/account/identities?q=<%= $esc->($q) %>&amp;offset=<%= $list->{next} %>">Next</a><% } %></p>
%   }
</div></section>
% }
</div>

@@ account_identity.html.ep
%# One identity, its edit form (docs/webmail.md "Your identities, over the API and on the account page"). Stash: row, error, notice.
% layout 'hearth', title => "Identity: $row->{email}", app_name => 'Account', menu_email => $s->{email}, links => (Hearth::Login::App::Controller::Main::is_admin($s) ? [ { href => '/admin', label => 'Admin' } ] : []);
<div class="wide identity">
<p><a href="/account/identities">&larr; Your identities</a></p>
<h1><%= $row->{email} %><% if ($row->{default}) { %> <small>(the default)</small><% } %></h1>
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
% if ($notice) {
<p class="banner banner--ok notice"><%= $notice %></p>
% }
<section class="panel"><div class="panel__body">
<form method="post" action="/account/identities/<%= $row->{id} %>">
  <div class="form-row"><label class="form-label" for="i-email">Address</label>
  <input class="form-input" id="i-email" name="email" type="email" required maxlength="128" value="<%= $row->{email} %>" spellcheck="false"></div>
  <div class="form-row"><label class="form-label" for="i-name">Name <small>(beside the address on the From line)</small></label>
  <input class="form-input" id="i-name" name="name" maxlength="128" value="<%= $row->{name} %>"></div>
  <div class="form-row"><label class="form-label" for="i-org">Organization</label>
  <input class="form-input" id="i-org" name="organization" maxlength="128" value="<%= $row->{organization} %>"></div>
  <div class="form-row"><label class="form-label" for="i-reply">Reply-to <small>(where replies go; empty: this address)</small></label>
  <input class="form-input" id="i-reply" name="reply_to" maxlength="128" value="<%= $row->{reply_to} %>" spellcheck="false"></div>
  <div class="form-row"><label class="form-label" for="i-bcc">Bcc <small>(a copy of every message from this identity)</small></label>
  <input class="form-input" id="i-bcc" name="bcc" maxlength="128" value="<%= $row->{bcc} %>" spellcheck="false"></div>
  <div class="form-row"><label class="form-label" for="i-sig">Signature</label>
  <textarea class="form-input" id="i-sig" name="signature" rows="5" maxlength="20000"><%= $row->{signature} %></textarea></div>
  <div class="form-row"><label class="check"><input type="checkbox" name="html_signature" value="1"<%== $row->{html_signature} ? ' checked' : '' %>> The signature is HTML</label>
% unless ($row->{default}) {
  <label class="check"><input type="checkbox" name="default" value="1"> Make it the default</label>
% }
  </div>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Save</button></div>
</form>
% unless ($row->{default}) {
<form method="post" action="/account/identities/<%= $row->{id} %>/remove" onsubmit="return confirm('Remove <%= $row->{email} %> from your identities? You may still write from it.')">
  <p class="form-hint">Removing it takes the From line, its name and signature away; the address stays yours, and it is not made again for you.</p>
  <button type="submit" class="btn btn-danger">Remove this identity</button>
</form>
% }
<p class="form-hint"><%= $row->{made_by} eq 'hearth' ? 'Made for you from the addresses you may write from.' : 'Made by you.' %><%= $row->{changed} ? ' Last changed ' . substr($row->{changed}, 0, 16) =~ tr/T/ /r . ' UTC.' : '' %></p>
</div></section>
</div>

@@ account_ai.html.ep
%# AI approvals (docs/ai.md "Your AI approvals"): every use of the realm's AI that needs the person's agreement, what it sends,
%# its notice, agreed or not, Agree (with the notice's sha) and Withdraw. Stash: items (Hearth::AI::Consents::list), ai, error, notice.
% layout 'hearth', title => 'AI approvals', app_name => 'Account', menu_email => $s->{email}, links => (Hearth::Login::App::Controller::Main::is_admin($s) ? [ { href => '/admin', label => 'Admin' } ] : []);
<div class="wide ai-approvals">
<h1>AI approvals</h1>
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
% if ($notice) {
<p class="banner banner--ok notice"><%= $notice %></p>
% }
<p class="lead">Some things here can ask an AI, Anthropic's, through this realm's own AI service. Nothing of yours is sent for any of them until you agree to its notice -- the words that say what is sent and to whom. Each is on its own; withdrawing stops all further sending for it (what was sent is not recalled). The phone app shows the same switches.</p>
% unless ($ai) {
<p class="banner banner--error error">This realm has no AI service: none of these can be turned on here.</p>
% }
% for my $i (@$items) {
<section class="panel" id="ai-<%= $i->{use} %>"><div class="panel__head"><h2 class="panel__title"><%= $i->{name} %> <small><%= $i->{agreed} ? 'on' : 'off' %></small></h2></div><div class="panel__body">
<p><%= $i->{what} %></p>
%   if ($i->{stale}) {
<p class="form-hint">The notice has changed since you agreed: read it again to turn this back on.</p>
%   }
<details><summary>Read the notice</summary><pre class="notice-text" style="white-space:pre-wrap"><%= $i->{notice} %></pre></details>
%   if ($i->{agreed}) {
<form method="post" action="/account/ai/withdraw"><input type="hidden" name="use" value="<%= $i->{use} %>">
<p class="form-hint">You agreed<%= $i->{agreed_at} ? ' on ' . substr($i->{agreed_at}, 0, 10) : '' %>.</p><button type="submit" class="btn btn-ghost">Withdraw</button></form>
%   } elsif ($i->{available}) {
<form method="post" action="/account/ai/agree"><input type="hidden" name="use" value="<%= $i->{use} %>"><input type="hidden" name="sha" value="<%= $i->{sha} %>">
<button type="submit" class="btn btn-primary">I have read the notice: agree</button></form>
%   } else {
<p class="form-hint">Not available in this realm.</p>
%   }
</div></section>
% }
</div>

@@ admin_banners.html.ep
%# the notice and error every admin page shows under its heading (admin_render puts them in the stash)
% if (stash('error')) {
<p class="banner banner--error error"><%= stash('error') %></p>
% }
% if (stash('notice')) {
<p class="banner banner--ok notice"><%= stash('notice') %></p>
% }

@@ admin_home.html.ep
%# Home: a box to find an account, then three cards -- the fleet's problems, the accounts by status, the requests in flight
% layout 'hearth', title => 'Admin', app_name => 'Admin', menu_email => $s->{email};
% my $over_n = scalar keys %{{ map { $_->{email} => 1 } @$over }};
<div class="wide">
<h1>Admin</h1>
%= include 'admin_banners'
<section class="panel" id="find"><div class="panel__body">
<form method="get" action="/admin/accounts/show" class="search-row" role="search">
  <div class="suggest"><label class="sr-only" for="q">Find an account</label><input class="form-input" id="q" name="email" type="search" placeholder="Find an account: two characters of an address or a name" autocomplete="off" spellcheck="false" data-suggest="/admin/accounts/suggest" data-suggest-key="email"></div>
  <button type="submit" class="btn btn-primary">Open</button>
</form>
</div></section>
<div class="cards cards--home">
<section class="panel" id="fleet-summary"><div class="panel__body">
<div class="card__name"><a href="/admin/fleet">Fleet</a></div>
% if (!$ov) {
<p class="card__line">No fleet overview yet: no master of this realm has refreshed it. <a href="/admin/fleet">The fleet page</a> says what makes a master.</p>
% } else {
%   my $sm = $ov->{summary};
<p class="card__line"><%= $sm->{nodes} %> node<%= $sm->{nodes} == 1 ? '' : 's' %>, <%= $sm->{reachable} %> reachable, <%= $sm->{problems} %> feature<%= $sm->{problems} == 1 ? '' : 's' %> with problems · <%= Hearth::Fleet::Overview::ago(Hearth::Fleet::Overview::age($ov, $now)) %></p>
%   if (@$problems) {
<ul class="fleet__problems" id="problems">
%     for my $l (@$problems) {
%       my ($who, $rest) = split /: /, $l, 2;
<li><b><%= $who %></b>: <%= $rest %></li>
%     }
</ul>
%   } else {
<p class="card__line card__line--ok">Everything is well.</p>
%   }
% }
</div></section>
<section class="panel" id="accounts-summary"><div class="panel__body">
<div class="card__name"><a href="/admin/accounts">Accounts</a></div>
<p class="card__line"><strong><%= $counts->{active} %></strong> active · <a href="/admin/accounts?status=disabled"><%= $counts->{disabled} %> suspended</a> · <a href="/admin/accounts?status=archived"><%= $counts->{archived} %> archived</a><%= $counts->{deleted} ? " · $counts->{deleted} deleted" : '' %></p>
% if ($over_n) {
<p class="card__line card__line--bad"><a href="/admin/accounts?status=over"><%= $over_n %> over a limit</a></p>
% }
<p class="card__line"><a href="/admin/invite">Invite someone</a></p>
</div></section>
<section class="panel" id="requests-summary"><div class="panel__body">
<div class="card__name"><a href="/admin/requests">Requests</a></div>
% if (!$requests_ok) {
<p class="card__line"><%= Hearth::Login::App::Controller::Main::NO_QUEUE %></p>
% } else {
<p class="card__line"><strong><%= $in_flight %></strong> in flight (queued or running)</p>
%   for my $r (@$recent) {
<p class="card__line"><span class="state--<%= $r->{state} %>"><%= $r->{state} %></span> <%= $r->{words} %> · <%= when_text($r->{asked_at}) %></p>
%   }
% }
</div></section>
</div>
</div>

@@ admin_accounts.html.ep
%# Accounts: the search box with suggestions, the shortcuts (suspended, archived, over a limit) with their counts, and a
%# list only when one was asked for (?q=, ?status=): never every account
% layout 'hearth', title => 'Accounts', app_name => 'Admin', menu_email => $s->{email};
<div class="wide">
<h1>Accounts</h1>
%= include 'admin_banners'
<section class="panel" id="search"><div class="panel__body">
<form method="get" action="/admin/accounts/show" class="search-row" role="search">
  <div class="suggest"><label class="sr-only" for="q">Find an account</label><input class="form-input" id="q" name="email" type="search" value="<%= $q %>" placeholder="Two characters of an address or a name" autocomplete="off" spellcheck="false" data-suggest="/admin/accounts/suggest" data-suggest-key="email" autofocus></div>
  <button type="submit" class="btn btn-primary">Open</button>
</form>
<p class="form-hint">Suggestions appear after two characters; pick one, or press Open: an exact address opens its page, anything else lists the matches.</p>
<div class="shortcuts" id="shortcuts">
  <a class="btn btn-sm<%= $filter eq 'disabled' ? ' btn-primary' : '' %>" href="/admin/accounts?status=disabled">Suspended <span class="badge"><%= $counts->{disabled} %></span></a>
  <a class="btn btn-sm<%= $filter eq 'archived' ? ' btn-primary' : '' %>" href="/admin/accounts?status=archived">Archived <span class="badge"><%= $counts->{archived} %></span></a>
  <a class="btn btn-sm<%= $filter eq 'over' ? ' btn-primary' : '' %>" href="/admin/accounts?status=over">Over a limit <span class="badge"><%= $over_count %></span></a>
  <span class="text-muted"><%= $counts->{active} %> active account<%= $counts->{active} == 1 ? '' : 's' %> in all</span>
</div>
</div></section>
% my $ur = stash('unlock_requests') // [];
% if (@$ur) {
<section class="panel" id="unlock-requests"><div class="panel__head"><h2 class="panel__title">Unlock requests <small>(<%= scalar @$ur %>)</small></h2></div><div class="panel__body">
<p class="text-muted">Locked accounts asking to be let back in. Approve unlocks the account (it can sign in again and is told by mail); Turn down leaves it locked and tells it so. A locked administrator's account is unlocked on an operator node: <code>sudo hearth account unlock &lt;address&gt;</code>, or here by another administrator.</p>
<div class="rows">
%   for my $r (@$ur) {
  <div class="item"><div class="who"><a class="addr" href="<%= Hearth::Login::App::Controller::Main::account_url($r) %>"><%= $r->{email} %></a><small><%= join(' · ', grep { defined && length } ('asked ' . when_text($r->{at}), ($r->{via} eq 'link' ? 'from the lock mail\'s link' : 'by the address'), (length($r->{client} // '') ? "from $r->{client}" : undef), ($r->{locked_at} ? 'locked ' . when_text($r->{locked_at}) : 'not locked any more'), ($r->{admin} ? 'an administrator' : undef), (length($r->{locked_why} // '') ? "why: $r->{locked_why}" : undef))) %></small><% if (length($r->{note} // '')) { %><small>"<%= $r->{note} %>"</small><% } %></div>
  <div class="acts"><form method="post" action="/admin/unlock-requests"><input type="hidden" name="id" value="<%= $r->{id} %>"><input type="hidden" name="answer" value="approve"><button type="submit" class="btn btn-sm btn-primary">Approve</button></form>
  <form method="post" action="/admin/unlock-requests"><input type="hidden" name="id" value="<%= $r->{id} %>"><input type="hidden" name="answer" value="deny"><button type="submit" class="btn btn-sm" onclick="return confirm('Turn down the request of <%= $r->{email} %>? The account stays locked.')">Turn down</button></form></div></div>
%   }
</div>
</div></section>
% }
% if ($rows) {
<section class="panel" id="results"><div class="panel__head"><h2 class="panel__title">Accounts <%= $listing %> <small>(<%= scalar @$rows %>)</small></h2></div><div class="panel__body">
%   if (@$rows) {
<div class="rows">
%     for my $a (@$rows) {
%       my $url = Hearth::Login::App::Controller::Main::account_url($a);
  <div class="item <%= $a->{status} %>"><div class="who"><a class="addr" href="<%= $url %>"><%= $a->{email} %></a><small><%= join(' · ', grep { defined && length } ($a->{display_name}, status_word($a->{status}), $a->{roles}, ($a->{created_at} ? 'since ' . substr($a->{created_at}, 0, 10) : undef), @{ $a->{over} // [] }, $c->sf_mark($a))) %></small></div><div class="acts"><a class="btn btn-sm" href="<%= $url %>">Open</a></div></div>
%     }
</div>
%   } else {
<p class="text-muted">None.</p>
%   }
</div></section>
% }
</div>

@@ admin_account.html.ep
%# One account: who it is (status in words with its stamp, roles, since, last sign-in, sessions), its limits, the actions as
%# panels -- Suspend/Unsuspend, Set a password, Reset link, Admin role, Archive/Restore, Delete with the address typed -- and
%# its recent activity. Stash from admin_account_page: a (the row), roles, sessions (count), last_login, recent, limits,
%# has_password, me (the visitor's own account), store_features.
% layout 'hearth', title => $a->{email}, app_name => 'Admin', menu_email => $s->{email};
% my $st = $a->{status};
% my $stamp = $st eq 'disabled' ? $a->{disabled_at} : $st eq 'archived' ? $a->{archived_at} : $st eq 'deleted' ? $a->{deleted_at} : undef;
% my $has_admin = grep { $_ eq 'admin' } @$roles;
% my @lf = grep { $limits->{$_} } Hearth::Quotas::features();
% my %what = (mail => 'mailbox', drive => 'drive folder', calendar => 'calendars and contacts', webmail => 'webmail identities');
<div class="wide">
<p class="crumbs"><a href="/admin/accounts">&lsaquo; Accounts</a></p>
<h1><%= $a->{email} %><% if (defined $a->{display_name} && length $a->{display_name}) { %> <small><%= $a->{display_name} %></small><% } %></h1>
%= include 'admin_banners'
<section class="panel" id="who"><div class="panel__head"><h2 class="panel__title">Who</h2></div><div class="panel__body">
<dl class="kv">
  <dt>Address</dt><dd><%= $a->{email} %></dd>
  <dt>Name</dt><dd><%= defined $a->{display_name} && length $a->{display_name} ? $a->{display_name} : '–' %></dd>
% if ($a->{locked_at}) {
  <dt>Locked</dt><dd id="locked">since <%= when_text($a->{locked_at}) %><%= length($a->{locked_why} // '') ? " ($a->{locked_why})" : '' %> -- nothing signs in, nothing is sent; mail still arrives</dd>
% }
  <dt>Status</dt><dd><span class="status status--<%= $st %>" id="status"><%= ucfirst status_word($st) %></span><%= $stamp ? ' since ' . when_text($stamp) : '' %><%= $st eq 'disabled' ? ' -- signed out everywhere; sign-in and mail refused' : $st eq 'archived' ? ' -- locked out like a suspended account, everything kept, out of the lists' : '' %></dd>
  <dt>Roles</dt><dd><%= @$roles ? join(', ', @$roles) : 'none' %></dd>
  <dt>Since</dt><dd><%= when_text($a->{created_at}) || '?' %></dd>
  <dt>Last sign-in</dt><dd><%= $last_login ? when_text($last_login->{at}) : 'none among the last 200 events of this account' %></dd>
  <dt>Sessions</dt><dd><%= $sessions %> open</dd>
  <dt>Password</dt><dd><%= $has_password ? 'set' : 'none yet: an invitation link sets the first one' %></dd>
  <dt>Second factor</dt><dd><%= join('; ', ($sf && $sf->{confirmed} ? 'authenticator app since ' . when_text($sf->{enrolled_at}) . ($sf->{last_used_at} ? ', last used ' . when_text($sf->{last_used_at}) : '') : $sf ? 'an authenticator app enrolment was started, not confirmed' : ()), ($mf ? 'a code by mail to ' . $mf->{address} . ' since ' . when_text($mf->{enrolled_at}) : ())) || 'none' . ($has_admin ? ' -- the admin page and the API\'s admin abilities will ask for one' : '') %><%= $browsers ? "; $browsers trusted browser" . ($browsers == 1 ? '' : 's') : '' %><%= $required ? '; ' . (($grace && !$grace->{open}) ? Hearth::Identity::Admin::grace_words($grace) : 'required of this account by an operator') : '' %><% if (($sf || $mf) && !$me) { %> (<code>sudo hearth account 2fa reset <%= $a->{email} %></code> on the administrator box removes everything)<% } %></dd>
</dl>
</div></section>

%= include 'admin_standing' if stash('standing_view');
%= include 'admin_invites' if stash('standing_view');
%= include 'admin_sends' if stash('standing_view') && stash('standing_view')->{sends};

% if (@lf && $st ne 'archived') {
<section class="panel" id="limits"><div class="panel__head"><h2 class="panel__title">Limits</h2></div><div class="panel__body">
<p>What the mailbox and the drive folder hold against their limits. Type a size (500M, 2G, 1.5T), 0 or unlimited for none, or default for the realm's<%= join('', map { " ($_" . ($_ eq 'mail' ? 'boxes' : ' folders') . ': ' . (defined $limits->{$_}{default_mb} ? Hearth::Util::size_text($limits->{$_}{default_mb}) : 'not recorded yet') . ')' } @lf) %>.</p>
<div class="limits">
%   for my $f (@lf) {
%     my $row = $limits->{$f}{rows}{ $a->{account_id} };
  <form method="post" action="/admin/accounts/limit" class="limit<%= $row && $row->{over} ? ' limit--over' : '' %>"><input type="hidden" name="email" value="<%= $a->{email} %>"><input type="hidden" name="feature" value="<%= $f %>"><span class="limit__words"><%= $f eq 'mail' ? 'mailbox' : 'drive' %> <%= Hearth::Login::App::Controller::Main::limit_words($row, $limits->{$f}{default_mb}) %><%= $row && defined $row->{quota_mb} ? ' (own limit)' : '' %></span><input class="form-input" name="size" placeholder="500M, 2G, 1T or default" pattern="\s*(\d+(\.\d+)?\s*([kKmMgGtTpPeE]i?[bB]?|[bB])?|default|unlimited)\s*" aria-label="<%= $f eq 'mail' ? 'Mailbox' : 'Drive' %> limit for <%= $a->{email} %>" required><button type="submit" class="btn btn-sm">set</button></form>
%   }
</div>
</div></section>
% }

% if (my $vv = stash('vault_view')) {
<section class="panel" id="vault"><div class="panel__head"><h2 class="panel__title"><%= $vv->{name} %> Vault</h2></div><div class="panel__body">
<p>The Vault is <strong><%= $vv->{words} %></strong>. Enrolled: <strong><%= $vv->{status}{enrolled} ? 'yes' : 'no' %></strong> (available only says the person may enrol; what an enrolment holds is never shown here).<%= $vv->{default} ? ' The realm makes the Vault available to every account (vault.available_to_all).' : '' %></p>
<form method="post" action="/admin/accounts/vault" class="limit"><input type="hidden" name="email" value="<%= $a->{email} %>"><span class="limit__words">Make available for</span><input class="form-input" name="for" placeholder="1y, 6mo, 30d, 2w, 90 (minutes), 2d4h5m, or 0 for no end" pattern="\s*((\d+\s*([yYwWdDhHmM]|[mM][oO])\s*)+|\d+)\s*" aria-label="How long the Vault is available to <%= $a->{email} %>" required><input class="form-input" name="note" maxlength="200" placeholder="note (optional)" aria-label="Note"><button type="submit" class="btn btn-sm">make available</button></form>
% if ($vv->{status}{available} && !$vv->{default}) {
<form method="post" action="/admin/accounts/vault/revoke"><input type="hidden" name="email" value="<%= $a->{email} %>"><button type="submit" class="btn btn-sm btn-danger" onclick="return confirm('Take the Vault away from <%= $a->{email} %>? Nothing they locked is touched.')">Revoke</button></form>
% }
% if (@{ $vv->{grants} }) {
<p>Grants (<%= $vv->{total} %>, newest first):</p>
<ul>
%   for my $g (@{ $vv->{grants} }) {
  <li><%= when_text($g->{starts_at}) %> to <%= defined $g->{ends_at} ? when_text($g->{ends_at}) : 'no end' %> · <%= $g->{source} %><%= length $g->{granted_by} ? " · by $g->{granted_by}" : '' %><%= length $g->{note} ? " · $g->{note}" : '' %><%= defined $g->{revoked_at} ? ' · revoked ' . when_text($g->{revoked_at}) : $g->{active} ? ' · active' : ' · ended' %></li>
%   }
</ul>
% }
</div></section>
% }

<div class="actions" id="actions">
% if ($me) {
<section class="panel"><div class="panel__head"><h2 class="panel__title">Your own account</h2></div><div class="panel__body"><p>You cannot suspend, archive or delete your own account, or take its admin role, from here: another admin can.</p></div></section>
% }
% if (!$me && $st ne 'archived') {
<section class="panel" id="suspend"><div class="panel__head"><h2 class="panel__title"><%= $st eq 'disabled' ? 'Unsuspend' : 'Suspend' %></h2></div><div class="panel__body">
%   if ($st eq 'disabled') {
<p>Suspended<%= $stamp ? ' since ' . when_text($stamp) : '' %>: signed out everywhere, sign-in and mail refused. Unsuspending lets them sign in and get mail again.</p>
<form method="post" action="/admin/accounts/status"><input type="hidden" name="email" value="<%= $a->{email} %>"><input type="hidden" name="status" value="active"><button type="submit" class="btn btn-primary">Unsuspend</button></form>
%   } else {
<p>Signs them out everywhere; sign-in and mail to the account and its addresses are refused until unsuspended. Everything is kept.</p>
<form method="post" action="/admin/accounts/status"><input type="hidden" name="email" value="<%= $a->{email} %>"><input type="hidden" name="status" value="disabled"><button type="submit" class="btn btn-danger" onclick="return confirm('Suspend <%= $a->{email} %>?')">Suspend</button></form>
%   }
</div></section>
% }
% if (!$me && $st eq 'active' && exists $a->{locked_at}) {
<section class="panel" id="lock"><div class="panel__head"><h2 class="panel__title"><%= $a->{locked_at} ? 'Unlock' : 'Lock' %></h2></div><div class="panel__body">
%   if ($a->{locked_at}) {
<p>Locked<%= ' since ' . when_text($a->{locked_at}) %>. Unlocking lets it sign in again and tells it by mail; its sessions and tokens stay gone.</p>
<form method="post" action="/admin/accounts/unlock"><input type="hidden" name="email" value="<%= $a->{email} %>"><button type="submit" class="btn btn-primary">Unlock</button></form>
%   } else {
<p>Not a suspension: everything signed in goes at once and nothing signs in or is sent until it is unlocked, but mail to it still arrives. The person is told by mail (and can ask to be unlocked).</p>
<form method="post" action="/admin/accounts/lock"><input type="hidden" name="email" value="<%= $a->{email} %>">
  <div class="form-row"><label class="sr-only" for="lock-why">Why</label><input class="form-input" id="lock-why" name="why" type="text" maxlength="200" placeholder="why (optional; the mail says it)"></div>
  <div class="form-actions"><button type="submit" class="btn btn-danger" onclick="return confirm('Lock <%= $a->{email} %>?')">Lock</button></div></form>
%   }
</div></section>
% }
% if ($st ne 'archived') {
<section class="panel" id="password"><div class="panel__head"><h2 class="panel__title">Set a password</h2></div><div class="panel__body">
<p>Their sessions end when it is set; they can change it on their account page.</p>
<form method="post" action="/admin/accounts/password"><input type="hidden" name="email" value="<%= $a->{email} %>">
  <div class="form-row"><label class="sr-only" for="pw">New password</label><input class="form-input" id="pw" name="password" type="password" placeholder="new password (<%= password_min %> characters or more)" minlength="<%= password_min %>" required autocomplete="new-password"></div>
  <div class="form-actions"><button type="submit" class="btn">Set password</button></div></form>
</div></section>
<section class="panel" id="link"><div class="panel__head"><h2 class="panel__title"><%= $has_password ? 'Reset link' : 'Invitation link' %></h2></div><div class="panel__body">
<p>A link that works once, for <%= $has_password ? app->reset_hours . ' hours, to set a new password' : app->invite_days . ' days, to set the first password' %>: mailed to them, or shown here for you to hand over another way.</p>
<div class="form-actions">
<form method="post" action="/admin/accounts/link"><input type="hidden" name="email" value="<%= $a->{email} %>"><input type="hidden" name="how" value="mail"><button type="submit" class="btn">Mail the link</button></form>
<form method="post" action="/admin/accounts/link"><input type="hidden" name="email" value="<%= $a->{email} %>"><input type="hidden" name="how" value="show"><button type="submit" class="btn">Show the link</button></form>
</div>
</div></section>
<section class="panel" id="role"><div class="panel__head"><h2 class="panel__title">Admin role</h2></div><div class="panel__body">
%   if ($has_admin) {
<p>This account administers the realm: this page, the fleet screen, the metrics site, every account.</p>
%     if (!$me) {
<form method="post" action="/admin/accounts/role"><input type="hidden" name="email" value="<%= $a->{email} %>"><input type="hidden" name="role" value="admin"><input type="hidden" name="action" value="revoke"><button type="submit" class="btn" onclick="return confirm('Take the admin role from <%= $a->{email} %>?')">Revoke admin</button></form>
%     }
%   } else {
<p>An admin sees this page, the fleet screen and the metrics site, and can do everything here to every account.</p>
<form method="post" action="/admin/accounts/role"><input type="hidden" name="email" value="<%= $a->{email} %>"><input type="hidden" name="role" value="admin"><input type="hidden" name="action" value="grant"><button type="submit" class="btn" onclick="return confirm('Make <%= $a->{email} %> an admin?')">Make admin</button></form>
%   }
</div></section>
% }
% if (!$me) {
<section class="panel" id="archive"><div class="panel__head"><h2 class="panel__title"><%= $st eq 'archived' ? 'Restore' : 'Archive' %></h2></div><div class="panel__body">
%   if ($st eq 'archived') {
<p>Archived<%= $stamp ? ' since ' . when_text($stamp) : '' %>: locked out like a suspended account, everything kept, out of the lists. Restore makes it active again.</p>
<form method="post" action="/admin/accounts/status"><input type="hidden" name="email" value="<%= $a->{email} %>"><input type="hidden" name="status" value="active"><button type="submit" class="btn btn-primary">Restore</button></form>
%   } else {
<p>For an account that is over but may come back: locked out like a suspended one, everything kept (mail, files, notes, calendars), out of the day-to-day lists. Restore brings it back.</p>
<form method="post" action="/admin/accounts/status"><input type="hidden" name="email" value="<%= $a->{email} %>"><input type="hidden" name="status" value="archived"><button type="submit" class="btn" onclick="return confirm('Archive <%= $a->{email} %>?')">Archive</button></form>
%   }
</div></section>
<section class="panel danger-zone" id="delete"><div class="panel__head"><h2 class="panel__title">Delete</h2></div><div class="panel__body">
<p>For good. The account, its addresses, roles and sessions go now; <%= @$store_features ? 'the ' . join(', ', map { $what{$_} } @$store_features) . ($requests_ok ? ' are removed by their nodes within a minute (see Requests)' : ' stay on their nodes until sudo hearth account deprovision ' . $a->{email} . ' --purge runs there, since the request queue is not set up on this realm yet') : 'nothing else is kept anywhere' %>. Nothing can be restored afterwards.</p>
<form method="post" action="/admin/accounts/delete"><input type="hidden" name="email" value="<%= $a->{email} %>">
  <div class="form-row"><label class="form-label" for="confirm">Type the address to confirm</label><input class="form-input" id="confirm" name="confirm" type="text" placeholder="<%= $a->{email} %>" autocomplete="off" spellcheck="false" required></div>
  <div class="form-actions"><button type="submit" class="btn btn-danger" onclick="return confirm('Delete <%= $a->{email} %> for good?')">Delete</button></div></form>
</div></section>
% }
</div>

% if (@$recent) {
<section class="panel" id="recent"><div class="panel__head"><h2 class="panel__title">Recent activity</h2><a class="btn btn-sm" href="/admin/activity?email=<%= Mojo::Util::url_escape($a->{email}) %>">All of it</a></div><div class="panel__body">
<div class="table-wrap"><table class="table table--compact"><thead><tr><th>When</th><th>What</th><th>From</th></tr></thead><tbody>
%   for my $r (@$recent) {
<tr><td><%= when_text($r->{at}) %></td><td><%= $r->{words} %></td><td><%= $r->{client} %></td></tr>
%   }
</tbody></table></div>
</div></section>
% }
</div>

@@ admin_settings.html.ep
%# Settings: the realm's settings an administrator changes here (identity 019); the second factor's lifetime first
% layout 'hearth', title => 'Settings', app_name => 'Admin', menu_email => $s->{email};
<div class="wide">
<h1>Settings</h1>
%= include 'admin_banners'
<section class="panel" id="second-factor"><div class="panel__head"><h2 class="panel__title">Second factor lifetime</h2></div><div class="panel__body">
<p>How long a second factor proved by an administrator holds: the admin page asks for the code again after this, and the API's admin token (<code>POST /api/v1/auth/admin-token</code>) lives this long. A sign-in that proved the factor counts as a step-up too. A change applies to the step-ups after it; the ones made before keep their own expiry.</p>
% unless ($factor_on) {
<p class="banner banner--info">This realm does not ask its administrators for a second factor on the admin page (features.login.admin_second_factor is off): the lifetime still sets the API's admin token.</p>
% }
% unless ($sf->{stored}) {
<p class="banner banner--info">The realm's settings are not in the database yet (identity 019): run <code>sudo hearth apply</code> on an identity node. Until then the lifetime is <%= $sf->{default} %> minutes.</p>
% }
<p>Now: <strong><%= $sf->{minutes} %> minutes</strong><%= $sf->{custom} ? '' : ' (the default)' %><% if ($sf->{custom} && $sf->{updated_by}) { %>, set by <%= $sf->{updated_by} %><%= $sf->{updated_at} ? ' on ' . when_text($sf->{updated_at}) : '' %><% } %>.<% if (defined $sf_left && $sf_left > 0) { %> Your own step-up holds for <%= int(($sf_left + 59) / 60) %> more minute<%= int(($sf_left + 59) / 60) == 1 ? '' : 's' %>.<% } %></p>
<form method="post" action="/admin/settings/second-factor" class="search-row">
  <label class="form-label" for="sf-minutes">Minutes <small>(<%= $sf->{min} %> to <%= $sf->{max} %>)</small></label>
  <input class="form-input" id="sf-minutes" name="minutes" type="number" min="<%= $sf->{min} %>" max="<%= $sf->{max} %>" step="1" value="<%= $sf->{minutes} %>" required>
  <button type="submit" class="btn btn-primary">Save</button>
</form>
% if ($sf->{custom}) {
<form method="post" action="/admin/settings/second-factor"><input type="hidden" name="default" value="1"><button type="submit" class="btn btn-sm">Back to the default (<%= $sf->{default} %> minutes)</button></form>
% }
</div></section>
% if (my $sec = stash('sec')) {
%   my $src = sub { my $k = shift; $sec->{from}{$k} eq 'realm' ? '' : $sec->{from}{$k} eq 'config' ? ' (the config file)' : ' (the default)' };
%   my $onoff = begin
%     my ($k, $label) = @_;
  <div class="form-row"><label class="form-label" for="sec-<%= $k %>"><%= $label %><small><%= $src->($k) %></small></label>
  <select class="form-input" id="sec-<%= $k %>" name="<%= $k %>" style="max-width:7rem"><option value="on"<%= $sec->{$k} ? ' selected' : '' %>>on</option><option value="off"<%= $sec->{$k} ? '' : ' selected' %>>off</option></select></div>
%   end
%   my $num = begin
%     my ($k, $label) = @_;
  <div class="form-row"><label class="form-label" for="sec-<%= $k %>"><%= $label %> <small>(<%= $sec->{bounds}{$k}{min} %> to <%= $sec->{bounds}{$k}{max} %>)<%= $src->($k) %></small></label>
  <input class="form-input" id="sec-<%= $k %>" name="<%= $k %>" type="number" min="<%= $sec->{bounds}{$k}{min} %>" max="<%= $sec->{bounds}{$k}{max} %>" step="1" value="<%= $sec->{$k} %>" style="max-width:9rem"></div>
%   end
<section class="panel" id="security"><div class="panel__head"><h2 class="panel__title">Sign-in security</h2></div><div class="panel__body">
<p>How hard guessing a password is, what a forgot-password reset takes with it, and the password rules -- for the whole realm: the sign-in page, the API's sign-in and HTTP Basic (calendar and contacts sync, WebDAV). Set here, they come before the config file's <code>features.login.max_failures</code> and <code>max_failures_account</code>.</p>
%   unless ($sec->{stored}) {
<p class="banner banner--info">The realm's settings are not in the database yet (identity 019): run <code>sudo hearth apply</code> on an identity node. Until then the config file's numbers and the defaults hold.</p>
%   }
<form method="post" action="/admin/settings/security">
<h3>Failed sign-ins</h3>
<p class="text-muted">A client address is refused after this many failures in its window; an account after its own number from every client together -- guesses from many addresses cannot lock it out at the client's number. A browser the account's owner trusted goes past the account's count, never past the client's.</p>
  <%= $num->('client_failures', 'Per client address') %><%= $num->('client_minutes', 'Its window, minutes') %>
  <%= $num->('account_failures', 'Per account, from every client') %><%= $num->('account_minutes', 'Its window, minutes') %>
<h3>A forgot-password reset also</h3>
<p class="text-muted">Every session ends either way. The phone apps are connected apps: disconnected, they ask the person to sign in again.</p>
  <%= $onoff->('reset_revokes_tokens', 'Revokes personal API tokens') %><%= $onoff->('reset_revokes_apps', 'Disconnects apps') %><%= $onoff->('reset_revokes_browsers', 'Forgets trusted browsers') %>
<h3>Passwords</h3>
  <%= $onoff->('revoke_all_default', 'The account page\'s "Also disconnect apps, revoke tokens, forget browsers" ticked by default') %>
  <%= $onoff->('weak_check', 'Refuse easy passwords (common words, the address, keyboard runs)') %><%= $num->('min_length', 'The shortest password') %>
<h3>Security notices</h3>
<p class="text-muted">The mails an account gets when its password, recovery address, second factor, apps or tokens change, with a Lock link in each. The first goes at once; what follows within the window comes in one follow-up mail when it ends; at most four a day.</p>
  <%= $num->('notice_window_hours', 'The window, hours') %><%= $onoff->('notice_new_place', 'A notice for a sign-in from a new place') %>
<h3>App passwords</h3>
<p class="text-muted">Mail programs (IMAP, sending), calendar and contact apps and file managers (WebDAV) sign in with a password alone: no second factor reaches them. Where app passwords are required, those programs take only app passwords -- made on the account page, one per program, revocable on their own -- and the account's main password stops working there after the days of grace below; each use in the grace mails a notice (one a day). By default the realm requires them of nobody; each account may require them of itself. A grace starts for each account when this is set (or when its factor is confirmed, if later).</p>
  <div class="form-row"><label class="form-label" for="sec-app_passwords_enforce">Required of<small><%= $src->('app_passwords_enforce') %></small></label>
  <select class="form-input" id="sec-app_passwords_enforce" name="app_passwords_enforce" style="max-width:24rem">
%   for my $o ([ off => 'no account (each may choose; the default)' ], [ second_factor => 'every account with a second factor' ], [ all => 'every account' ]) {
    <option value="<%= $o->[0] %>"<%= ($sec->{app_passwords_enforce} // '') eq $o->[0] ? ' selected' : '' %>><%= $o->[1] %></option>
%   }
  </select></div>
  <%= $num->('app_passwords_grace_days', 'Days the main password still works there') %>
<p>Session ids stored hashed: <strong><%= $sec->{session_ids_hashed} ? 'yes' : 'no' %></strong><%= $sec->{session_ids_hashed} ? '' : ' -- turned on once by sudo hearth account sessions hash on an identity node, after every node runs 0.132 or later' %>.</p>
  <div class="form-row"><label class="form-label" for="sec-code">Code <small>(authenticator app, or a recovery code)</small></label>
  <input class="form-input" id="sec-code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" required style="max-width:9rem"></div>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Save</button></div>
</form>
<p class="text-muted">A change here asks for a fresh code from your second factor, besides the admin page's step-up (a code is good once). Only what you changed is written; root's <code>sudo hearth account security</code> does the same without a code.<% if ($sec->{custom} && $sec->{updated_by}) { %> Last set by <%= $sec->{updated_by} %><%= $sec->{updated_at} ? ' on ' . when_text($sec->{updated_at}) : '' %>.<% } %></p>
%   if ($sec->{custom}) {
<form method="post" action="/admin/settings/security" class="search-row"><input type="hidden" name="default" value="all"><label class="form-label" for="sec-code2">Code</label><input class="form-input" id="sec-code2" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" required style="max-width:9rem"><button type="submit" class="btn btn-sm">Back to the config file's and the defaults</button></form>
%   }
</div></section>
% }
% if (my $db = stash('dbuy')) {
<section class="panel" id="domains-buy"><div class="panel__head"><h2 class="panel__title">Buying domains</h2></div><div class="panel__body">
<p>The guard of <a href="/admin/domains#buy">Domains -> Buy a domain</a> (and <code>hearth domains buy</code>, the API's domains-buy): the most one order may cost, in dollars -- <strong>0 turns buying off</strong> -- and how many orders any 24 hours may hold. Set here, they hold for the whole realm and come before the config file's <code>features.domains.buy</code> on the domains nodes; Back to the config file's puts a number back to the config.</p>
%   unless ($db->{stored}) {
<p class="banner banner--info">The realm's settings are not in the database yet (identity 019): run <code>sudo hearth apply</code> on an identity node. Until then the config file's numbers hold.</p>
%   }
<p>Now: <strong><%= $db->{on} ? "at most \$$db->{max_usd} an order" : 'buying is off' %></strong> (<%= $db->{from}{max_usd} eq 'realm' ? 'set here' : 'the config file' %>), <strong><%= $db->{per_day} %> order<%= $db->{per_day} == 1 ? '' : 's' %> in any 24 hours</strong> (<%= $db->{from}{per_day} eq 'realm' ? 'set here' : 'the config file' %>)<% if ($db->{custom} && $db->{updated_by}) { %>; set by <%= $db->{updated_by} %><%= $db->{updated_at} ? ' on ' . when_text($db->{updated_at}) : '' %><% } %>. The config file says $<%= $db->{config}{max_usd} %> and <%= $db->{config}{per_day} %>.</p>
<form method="post" action="/admin/settings/domains-buy" class="search-row">
  <label class="form-label" for="db-max">Ceiling of one order, $ <small>(0 = off)</small></label>
  <input class="form-input" id="db-max" name="max_usd" type="text" inputmode="decimal" pattern="\$?[0-9]{1,6}(\.[0-9]{1,2})?" value="<%= $db->{max_usd} %>" style="max-width:9rem">
  <label class="form-label" for="db-pd">Orders in any 24 hours</label>
  <input class="form-input" id="db-pd" name="per_day" type="number" min="0" max="<%= $db->{per_day_max} %>" step="1" value="<%= $db->{per_day} %>" style="max-width:7rem">
  <label class="form-label" for="db-code">Code <small>(authenticator app, or a recovery code)</small></label>
  <input class="form-input" id="db-code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" required style="max-width:9rem">
  <button type="submit" class="btn btn-primary">Save</button>
</form>
<p class="text-muted">Money: a change here asks for a fresh code from your second factor, besides the admin page's step-up (a code is good once).</p>
%   if ($db->{custom}) {
<form method="post" action="/admin/settings/domains-buy" class="search-row"><input type="hidden" name="default" value="both"><label class="form-label" for="db-code2">Code</label><input class="form-input" id="db-code2" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" required style="max-width:9rem"><button type="submit" class="btn btn-sm">Back to the config file's ($<%= $db->{config}{max_usd} %>, <%= $db->{config}{per_day} %> a day)</button></form>
%   }
</div></section>
% }
</div>

@@ admin_invite.html.ep
%# Invite: an account without a password and its invitation link, or an account with a password
% layout 'hearth', title => 'Invite', app_name => 'Admin', menu_email => $s->{email};
<div class="wide">
<h1>Invite</h1>
%= include 'admin_banners'
<section class="panel" id="invite"><div class="panel__head"><h2 class="panel__title">Invite someone</h2></div><div class="panel__body">
<p>An account without a password; they set one through a link that works once, for <%= app->invite_days %> days.</p>
<form method="post" action="/admin/accounts/invite">
  <div class="form-row"><label class="form-label" for="iemail">Email</label>
  <input class="form-input" id="iemail" name="email" type="email" required autofocus></div>
  <div class="form-row"><label class="form-label" for="iname">Name <small>(optional)</small></label>
  <input class="form-input" id="iname" name="name" type="text"></div>
  <label class="check"><input type="checkbox" name="admin" value="1"> admin role</label><br>
  <label class="check"><input type="radio" name="how" value="mail" checked> mail the invitation to them</label>
  <label class="check"><input type="radio" name="how" value="show"> show me the link to hand over</label>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Invite</button></div>
</form>
</div></section>

<section class="panel" id="add"><div class="panel__head"><h2 class="panel__title">Add an account with a password</h2></div><div class="panel__body">
<p>When you hand the password over yourself; they can change it on their account page.</p>
<form method="post" action="/admin/accounts">
  <div class="form-row"><label class="form-label" for="email">Email</label>
  <input class="form-input" id="email" name="email" type="email" required></div>
  <div class="form-row"><label class="form-label" for="name">Name <small>(optional)</small></label>
  <input class="form-input" id="name" name="name" type="text"></div>
  <div class="form-row"><label class="form-label" for="password">Password <small>(<%= password_min %> characters or more)</small></label>
  <input class="form-input" id="password" name="password" type="password" minlength="<%= password_min %>" required autocomplete="new-password"></div>
  <label class="check"><input type="checkbox" name="admin" value="1"> admin role</label>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Add account</button></div>
</form>
</div></section>
<p class="form-hint" id="limits">How many invites every account may send is set under <a href="/admin/limits#invites">Limits</a>.</p>
</div>

@@ admin_limits.html.ep
%# Limits: the realm's limits in one place -- mail out for a limited account (identity 020) and the invite numbers
%# (identity 018). Good standing has no limit on mail out; an account's own numbers are on its page.
% layout 'hearth', title => 'Limits', app_name => 'Admin', menu_email => $s->{email};
<div class="wide">
<h1>Limits</h1>
%= include 'admin_banners'
<p class="lead">An account in good standing has <strong>no limit on mail out</strong>. The numbers here are for limited accounts and for invites. An account's own numbers, set on its page, stay as they are.</p>
<section class="panel" id="sends"><div class="panel__head"><h2 class="panel__title">Recipients a day for a limited account</h2></div><div class="panel__body">
% if ($sends) {
<p>A limited account still receives its mail; what it sends out is counted per recipient, per day, and refused past this number. <strong>0</strong> means a limited account sends nothing out (mail to the administrators' whathappened address always goes). An account set to "no limit even while limited" on its page is never counted.</p>
<p>Now: <strong><%= $sends->{per_day} %> recipient<%= $sends->{per_day} == 1 ? '' : 's' %> a day</strong><%= $sends->{custom} ? '' : ' (the default)' %><% if ($sends->{custom} && $sends->{updated_by}) { %>, set by <%= $sends->{updated_by} %><%= $sends->{updated_at} ? ' on ' . when_text($sends->{updated_at}) : '' %><% } %>.</p>
%   if ($sends->{editable}) {
<form method="post" action="/admin/limits/sends" class="search-row">
  <label class="form-label" for="sends-per-day">Recipients a day for a limited account <small>(<%= $sends->{min} %> to <%= $sends->{max} %>)</small></label>
  <input class="form-input" id="sends-per-day" name="per_day" type="number" min="<%= $sends->{min} %>" max="<%= $sends->{max} %>" step="1" inputmode="numeric" value="<%= $sends->{per_day} %>" required>
  <button type="submit" class="btn btn-primary">Save</button>
</form>
%     if ($sends->{custom}) {
<form method="post" action="/admin/limits/sends"><input type="hidden" name="default" value="1"><button type="submit" class="btn btn-sm">Back to the default (<%= $sends->{default} %>)</button></form>
%     }
%   } else {
<p class="form-hint">To change it here, the database needs identity 020: <code>sudo hearth apply</code> on an identity node.</p>
%   }
% } else {
<p class="banner banner--info">The standing tables are not in the database yet (identity 015): run <code>sudo hearth apply</code> on an identity node.</p>
% }
</div></section>
% my $is = stash('invite_numbers');
% if ($is) {
<section class="panel" id="invites"><div class="panel__head"><h2 class="panel__title">How many invites people may send</h2></div><div class="panel__body">
<p>Every account may send at most <strong><%= $is->{quota} %></strong> invite<%= $is->{quota} == 1 ? '' : 's' %> in any <strong><%= $is->{window_days} %></strong> days (plus what its score earns), from its <%= $is->{wait_days} %>th day. An invite that runs out unused or is withdrawn gives its place back. An account's own numbers, set on its page, stay as they are.</p>
%   if ($is->{settings_ok}) {
<form method="post" action="/admin/invites/settings" class="form-actions" style="flex-wrap:wrap;align-items:flex-end">
  <div class="form-row" style="margin:0"><label class="form-label" for="limits-n">Invites <small>(empty = <%= $is->{config_quota} %>, the config's)</small></label><input class="form-input" id="limits-n" name="limit" type="number" min="1" max="100000" step="1" inputmode="numeric" value="<%= $is->{quota_set} ? $is->{quota} : '' %>" placeholder="<%= $is->{config_quota} %>" style="max-width:8rem"></div>
  <div class="form-row" style="margin:0"><label class="form-label" for="limits-d">In any this many days <small>(empty = <%= $is->{config_window_days} %>)</small></label><input class="form-input" id="limits-d" name="days" type="number" min="1" max="3650" step="1" inputmode="numeric" value="<%= $is->{window_days_set} ? $is->{window_days} : '' %>" placeholder="<%= $is->{config_window_days} %>" style="max-width:8rem"></div>
  <button type="submit" class="btn btn-primary">Set for everyone</button>
</form>
%   } else {
<p class="form-hint">To change them here, the database needs identity 018: <code>sudo hearth apply</code> on an identity node. Until then: features.login.invites.quota and window_days in the config.</p>
%   }
</div></section>
% }
</div>

@@ admin_features.html.ep
%# Features: one card per feature of the realm -- nodes, ok/problem/down, the first problem, a headline from the facts
% layout 'hearth', title => 'Features', app_name => 'Admin', menu_email => $s->{email};
<div class="wide">
<h1>Features</h1>
%= include 'admin_banners'
% if (!@$cards) {
<p class="banner banner--info">Nothing to show yet: no master of this realm has refreshed the fleet overview (<a href="/admin/fleet">the fleet page</a> says what makes a master) and no node has written its facts (hearthd 0.89.0 does, every minute).</p>
% } else {
<p class="lead">One card per feature of the realm: how many nodes run it and how they are, from the fleet overview; the line under that from what the nodes report every minute. Certificates, Backups, Mail and Fleet upgrades have a page of their own.</p>
<div class="cards" id="cards">
%   for my $cd (@$cards) {
<section class="panel card" id="feature-<%= $cd->{name} %>"><div class="panel__body">
<div class="card__name"><% if ($cd->{href}) { %><a href="<%= $cd->{href} %>"><%= $cd->{name} %></a><% } else { %><%= $cd->{name} %><% } %></div>
<p class="card__line"><%= $cd->{nodes} %> node<%= $cd->{nodes} == 1 ? '' : 's' %></p>
<div class="card__counts">
%     if ($cd->{ok}) {
<span class="pill pill--ok"><%= $cd->{ok} %> ok</span>
%     }
%     if ($cd->{problem}) {
<span class="pill pill--error"><%= $cd->{problem} %> problem<%= $cd->{problem} == 1 ? '' : 's' %></span>
%     }
%     if ($cd->{down}) {
<span class="pill pill--error"><%= $cd->{down} %> down</span>
%     }
</div>
%     if ($cd->{first_problem}) {
<p class="card__line card__line--bad"><%= $cd->{first_problem} %></p>
%     }
%     if ($cd->{headline}) {
<p class="card__line"><%= $cd->{headline} %></p>
%     }
%     if ($cd->{href}) {
<p class="card__line"><a class="btn btn-sm" href="<%= $cd->{href} %>">Open</a></p>
%     }
</div></section>
%   }
</div>
% }
</div>

@@ no_facts.html.ep
%# the sentence a feature page says when no node has written facts for it yet
<p class="banner banner--info">No node has reported <%= stash('what') %> yet<%= $requests_ok ? ': the nodes write what they know every minute (hearth-fleet-requests.timer, hearthd 0.89.0).' : '. ' . Hearth::Login::App::Controller::Main::NO_QUEUE %></p>

@@ admin_certificates.html.ep
%# Certificates: the realm's bundles with Renew now, then every node's installed certificates (facts of 'certificates')
% layout 'hearth', title => 'Certificates', app_name => 'Admin', menu_email => $s->{email};
% my $days = sub { Hearth::Login::App::Controller::Main::days_text(shift) };
<div class="wide">
<h1>Certificates</h1>
%= include 'admin_banners'
% if (!@$nodes) {
%= include 'no_facts', what => 'its certificates'
% }
<section class="panel" id="bundles"><div class="panel__head"><h2 class="panel__title">Bundles <small>(<%= scalar @$bundles %>)</small></h2></div><div class="panel__body">
<p>The realm's certificate bundles: one certificate for a set of domains, ordered by the dns nodes and carried to every node that serves one of its names. Renew now has it reissued before its time (a node that orders bundles takes the request within a minute).</p>
% if (@$bundles) {
<div class="table-wrap"><table class="table table--compact" id="bundle-rows"><thead><tr><th>Bundle</th><th>Domains</th><th>Expires</th><th>Ordered</th><th></th></tr></thead><tbody>
%   for my $b (@$bundles) {
<tr><td><b><%= $b->{name} %></b>
%     if ($b->{set_aside}) {
 <span class="pill pill--warn">set aside</span>
%     }
%     if ($b->{last_error}) {
<div class="result"><%= $b->{last_error} %></div>
%     }
</td><td><%= join(', ', @{ $b->{domains} // [] }) %></td>
<td class="<%= defined $b->{days_left} && $b->{days_left} < 14 ? 'status--deleted' : '' %>"><%= $days->($b->{days_left}) %><%= $b->{not_after} ? ' (' . when_text($b->{not_after}) . ')' : '' %></td>
<td><%= $b->{ordered_by} // $b->{node} // '?' %><%= $b->{ordered_at} ? ', ' . when_text($b->{ordered_at}) : '' %><%= $b->{ordering_by} ? " · being ordered by $b->{ordering_by}" : '' %></td>
<td>
%     if ($requests_ok) {
<form method="post" action="/admin/requests"><input type="hidden" name="kind" value="certificates.renew"><input type="hidden" name="bundle" value="<%= $b->{name} %>"><input type="hidden" name="force" value="1"><input type="hidden" name="back" value="/admin/features/certificates"><button type="submit" class="btn btn-sm" onclick="return confirm('Have the bundle <%= $b->{name} %> reissued now?')">Renew now</button></form>
%     }
</td></tr>
%   }
</tbody></table></div>
%   if (!$requests_ok) {
<p class="form-hint"><%= Hearth::Login::App::Controller::Main::NO_QUEUE %></p>
%   }
% } else {
<p class="text-muted">No bundle reported<%= @$nodes ? ': the nodes that order them (the dns nodes) have written no facts, or the realm has per-node certificates alone' : '' %>.</p>
% }
</div></section>
% for my $n (@$nodes) {
<section class="panel"><div class="panel__head"><h2 class="panel__title"><%= $n->{node} %> <small>reported <%= ago_text($n->{at}) %></small></h2></div><div class="panel__body">
%   if ($n->{error}) {
<p class="banner banner--error"><%= $n->{error} %></p>
%   } elsif (!@{ $n->{certificates} }) {
<p class="text-muted">No certificate installed.</p>
%   } else {
<div class="table-wrap"><table class="table table--compact"><thead><tr><th>Names</th><th>Issuer</th><th>Expires</th><th>Bundle</th></tr></thead><tbody>
%     for my $x (@{ $n->{certificates} }) {
<tr><td><%= join(', ', @{ $x->{names} // [] }) %></td><td><%= $x->{issuer} // '?' %></td><td class="<%= defined $x->{days_left} && $x->{days_left} < 14 ? 'status--deleted' : '' %>"><%= $days->($x->{days_left}) %><%= $x->{not_after} ? ' (' . when_text($x->{not_after}) . ')' : '' %></td><td><%= $x->{bundle} // 'its own' %></td></tr>
%     }
</tbody></table></div>
%   }
</div></section>
% }
</div>

@@ admin_backups.html.ep
%# Backups: per node the last archive (when, ok, what that run added), the repository, how many archives, Back up now
% layout 'hearth', title => 'Backups', app_name => 'Admin', menu_email => $s->{email};
<div class="wide">
<h1>Backups</h1>
%= include 'admin_banners'
% if (!@$nodes) {
%= include 'no_facts', what => 'its backups'
% } else {
<p class="lead">Every node that backs itself up, as it last reported. Back up now runs that node's backup at once, beside the nightly one.</p>
<section class="panel" id="backup-rows"><div class="panel__body">
<div class="table-wrap"><table class="table table--compact"><thead><tr><th>Node</th><th>Last archive</th><th>Archives</th><th>Next</th><th></th></tr></thead><tbody>
%   for my $n (@$nodes) {
%     my $l = ref $n->{last} eq 'HASH' ? $n->{last} : undef;
<tr><td><b><%= $n->{node} %></b><small class="sub">reported <%= ago_text($n->{at}) %><%= $n->{repository} ? " · $n->{repository}" : '' %></small></td>
<td>
%     if ($n->{error}) {
<span class="status--deleted"><%= $n->{error} %></span>
%     } elsif (!$l) {
never
%     } else {
<%= when_text($l->{at}) %> (<%= ago_text($l->{at}) %>) <span class="pill <%= $l->{ok} ? 'pill--ok' : 'pill--error' %>"><%= $l->{ok} ? 'ok' : 'failed' %></span><%= defined $l->{archive} ? " · $l->{archive}" : '' %><%= defined $l->{bytes} ? ' · ' . Hearth::Util::bytes_text($l->{bytes}) . ' new in that run' : '' %>
%       if (!$l->{ok} && $l->{error}) {
<div class="result"><%= $l->{error} %></div>
%       }
%     }
</td><td><%= $n->{archives} // '?' %></td><td><%= $n->{next} ? when_text($n->{next}) : '–' %></td>
<td>
%     if ($requests_ok) {
<form method="post" action="/admin/requests"><input type="hidden" name="kind" value="backup.run"><input type="hidden" name="target" value="<%= $n->{node} %>"><input type="hidden" name="back" value="/admin/features/backups"><button type="submit" class="btn btn-sm" onclick="return confirm('Back up <%= $n->{node} %> now?')">Back up now</button></form>
%     }
</td></tr>
%   }
</tbody></table></div>
%   if (!$requests_ok) {
<p class="form-hint"><%= Hearth::Login::App::Controller::Main::NO_QUEUE %></p>
%   }
</div></section>
% }
</div>

@@ admin_mail.html.ep
%# Mail: per node the queue, the mailboxes and when their use was counted, the DKIM selectors
% layout 'hearth', title => 'Mail', app_name => 'Admin', menu_email => $s->{email};
<div class="wide">
<h1>Mail</h1>
%= include 'admin_banners'
% if (!@$nodes) {
%= include 'no_facts', what => 'its mail'
% }
% for my $n (@$nodes) {
<section class="panel"><div class="panel__head"><h2 class="panel__title"><%= $n->{node} %> <small>reported <%= ago_text($n->{at}) %></small></h2>
%   if ($n->{vip_holder}) {
<span class="pill pill--ok">holds the mail address</span>
%   }
</div><div class="panel__body">
%   if ($n->{error}) {
<p class="banner banner--error"><%= $n->{error} %></p>
%   } else {
<dl class="kv">
  <dt>Queue</dt><dd><%= $n->{queue} // '?' %> message<%= ($n->{queue} // 0) == 1 ? '' : 's' %> waiting to go out</dd>
  <dt>Mailboxes</dt><dd><%= $n->{mailboxes} // '?' %><%= $n->{usage_counted_at} ? ', use counted ' . ago_text($n->{usage_counted_at}) : '' %></dd>
%     if ($n->{storage}) {
  <dt>Mail store</dt><dd><%= $n->{storage} %></dd>
%     }
</dl>
%     if (ref $n->{dkim} eq 'ARRAY' && @{ $n->{dkim} }) {
<h3>DKIM selectors</h3>
<div class="table-wrap"><table class="table table--compact"><thead><tr><th>Selector</th><th>Domain</th><th>State</th><th>Signing</th><th>Key</th></tr></thead><tbody>
%       for my $d (@{ $n->{dkim} }) {
<tr><td><%= $d->{selector} // '?' %></td><td><%= $d->{domain} // '' %></td><td><%= $d->{state} // '' %></td><td><%= $d->{signing} ? 'yes' : 'no' %></td><td><%= $d->{key} ? 'present' : 'missing' %></td></tr>
%       }
</tbody></table></div>
%     }
%   }
</div></section>
% }
</div>

@@ admin_upgrades.html.ep
%# Fleet upgrades: every node's hearthd and the apt candidate, and Upgrade the fleet when a candidate is newer
% layout 'hearth', title => 'Fleet upgrades', app_name => 'Admin', menu_email => $s->{email};
% my $up = sub { my $s = shift; defined $s && $s =~ /^\d+$/ ? ($s >= 172800 ? 'up ' . int($s / 86400) . ' d' : $s >= 7200 ? 'up ' . int($s / 3600) . ' h' : 'up ' . int($s / 60) . ' min') : '' };
<div class="wide">
<h1>Fleet upgrades</h1>
%= include 'admin_banners'
% if (!@$nodes) {
%= include 'no_facts', what => 'its hearthd version'
% } else {
%   if ($candidate && @$behind) {
<section class="panel" id="upgrade"><div class="panel__body">
<p>hearthd <strong><%= $candidate %></strong> is in the repository; <%= scalar @$behind %> node<%= @$behind == 1 ? ' runs' : 's run' %> an older one. The roll-out is run by a master<%= @$masters ? ' (' . join(', ', @$masters) . ')' : '' %>: it upgrades every node in turn, prints each node's line to its journal (<code>journalctl -t hearth</code> there) and the request's result shows here under Requests.</p>
%     if ($requests_ok) {
<form method="post" action="/admin/requests"><input type="hidden" name="kind" value="fleet.upgrade"><input type="hidden" name="back" value="/admin/features/fleet"><button type="submit" class="btn btn-primary" onclick="return confirm('Upgrade every node of the fleet to hearthd <%= $candidate %>?')">Upgrade the fleet to <%= $candidate %></button></form>
%     } else {
<p class="form-hint"><%= Hearth::Login::App::Controller::Main::NO_QUEUE %></p>
%     }
</div></section>
%   } elsif ($candidate) {
<p class="banner banner--ok">Every node runs hearthd <%= $candidate %>, the newest the repository offers.</p>
%   } else {
<p class="banner banner--info">No node has reported what the repository offers yet: the candidate comes with the facts (hearthd 0.89.0, every minute).</p>
%   }
<section class="panel" id="versions"><div class="panel__body">
<div class="table-wrap"><table class="table table--compact"><thead><tr><th>Node</th><th>Address</th><th>hearthd</th><th>In the repository</th><th>Uptime</th><th>Reported</th></tr></thead><tbody>
%   for my $n (@$nodes) {
<tr><td><b><%= $n->{node} %></b></td><td><%= $n->{address} // '' %></td><td><%= $n->{hearthd} // '?' %>
%     if ($candidate && defined $n->{hearthd} && Hearth::Login::App::Controller::Main::vnum($n->{hearthd}) lt Hearth::Login::App::Controller::Main::vnum($candidate)) {
 <span class="pill pill--warn">behind</span>
%     }
%     if (defined $n->{reachable} && !$n->{reachable}) {
 <span class="pill pill--error">DOWN</span>
%     }
</td><td><%= $n->{candidate} // '–' %></td><td><%= $up->($n->{uptime}) || '–' %></td><td><%= $n->{at} ? ago_text($n->{at}) : 'from the fleet overview' %></td></tr>
%   }
</tbody></table></div>
</div></section>
% }
</div>

@@ admin_activity.html.ep
%# Activity: the identity audit log newest first, one address or everyone, 50 / 100 / 500 rows
% layout 'hearth', title => 'Activity', app_name => 'Admin', menu_email => $s->{email};
<div class="wide">
<h1>Activity</h1>
%= include 'admin_banners'
<section class="panel"><div class="panel__body">
<form method="get" action="/admin/activity" class="search-row" role="search">
  <div class="suggest"><label class="sr-only" for="email">An address</label><input class="form-input" id="email" name="email" type="search" value="<%= $email %>" placeholder="Everyone -- or an address, for its events alone" autocomplete="off" spellcheck="false" data-suggest="/admin/accounts/suggest" data-suggest-key="email"></div>
  <select class="form-select" name="last" aria-label="How many">
%   for my $n (50, 100, 500) {
    <option value="<%= $n %>"<%= $last == $n ? ' selected' : '' %>>last <%= $n %></option>
%   }
  </select>
  <button type="submit" class="btn btn-primary">Show</button>
</form>
</div></section>
<section class="panel" id="activity"><div class="panel__head"><h2 class="panel__title"><%= length $email ? $email : 'Everyone' %> <small>(<%= scalar @$rows %> event<%= @$rows == 1 ? '' : 's' %>, newest first)</small></h2></div><div class="panel__body">
% if (@$rows) {
<div class="table-wrap"><table class="table table--compact"><thead><tr><th>When</th><th>Who</th><th>What</th><th>From</th></tr></thead><tbody>
%   for my $r (@$rows) {
<tr><td><%= when_text($r->{at}) %></td><td><% if (length $r->{who}) { %><a href="/admin/activity?email=<%= Mojo::Util::url_escape($r->{who}) %>"><%= $r->{who} %></a><% } %></td><td><%= $r->{words} %></td><td><%= $r->{client} %></td></tr>
%   }
</tbody></table></div>
% } else {
<p class="text-muted">Nothing recorded.</p>
% }
</div></section>
</div>

@@ admin_requests.html.ep
%# Requests: the queue, newest first, repainting itself every 15 s from ?fragment=1
% layout 'hearth', title => 'Requests', app_name => 'Admin', menu_email => $s->{email};
<div class="wide">
<h1>Requests</h1>
%= include 'admin_banners'
% if (!$requests_ok) {
<p class="banner banner--info"><%= Hearth::Login::App::Controller::Main::NO_QUEUE %></p>
% } else {
<p class="lead">What the admin page has asked of the nodes. A button writes a row here; every node with a database runs <code>hearth fleet requests run</code> each minute, takes the rows its features serve and records the result. A row nobody can take is failed after an hour. This table repaints itself every 15 seconds.</p>
%= include 'requests_table'
% }
</div>

@@ requests_table.html.ep
%# the queue alone: rendered into the Requests page and for its repaint (?fragment=1)
<section class="panel" id="requests" data-src="/admin/requests?fragment=1" data-every="15">
<div class="panel__head"><h2 class="panel__title">The queue <small>(<%= scalar @$rows %> newest)</small></h2></div>
<div class="panel__body">
% if (!@$rows) {
<p class="text-muted">Nothing asked yet.</p>
% } else {
<div class="table-wrap"><table class="table table--compact"><thead><tr><th>Asked</th><th>What</th><th>By</th><th>State</th><th>Node</th><th>Result</th><th></th></tr></thead><tbody>
%   for my $r (@$rows) {
<tr class="request request--<%= $r->{state} %>"><td><%= when_text($r->{asked_at}) %><small class="sub"><%= ago_text($r->{asked_at}) %></small></td>
<td><%= $r->{words} %>
%     if (length $r->{args_text}) {
<small class="sub"><%= $r->{args_text} %></small>
%     }
%     if ($r->{target}) {
<small class="sub">for <%= $r->{target} %></small>
%     }
</td>
<td><%= $r->{asked_by} %></td>
<td><span class="state--<%= $r->{state} %>"><%= $r->{state} %></span>
%     if ($r->{state} eq 'queued') {
<small class="sub">waiting for a node that does this</small>
%     } elsif ($r->{state} eq 'running' && $r->{started_at}) {
<small class="sub">since <%= when_text($r->{started_at}) %></small>
%     } elsif ($r->{ended_at}) {
<small class="sub"><%= when_text($r->{ended_at}) %></small>
%     }
</td>
<td><%= $r->{node} // '–' %></td>
<td><% if (defined $r->{result} && length $r->{result}) { %><div class="result"><%= $r->{result} %></div><% } else { %>–<% } %></td>
<td>
%     if ($r->{state} eq 'queued') {
<form method="post" action="/admin/requests/cancel"><input type="hidden" name="request_id" value="<%= $r->{request_id} %>"><button type="submit" class="btn btn-sm">Cancel</button></form>
%     }
</td></tr>
%   }
</tbody></table></div>
% }
</div></section>

@@ admin_fleet.html.ep
% layout 'hearth', title => 'Fleet', app_name => 'Admin', menu_email => $s->{email};
<div class="wide">
<h1>The fleet</h1>
%= include 'admin_banners'
<p class="lead">Every node of the fleet, and every feature on it: whether the node answers, and whether each feature runs and is well. Refreshed every minute by <code>hearth-fleet-refresh.timer</code> on a master of the realm and read here from the realm's database; this page repaints itself every 30 seconds.</p>
%= include 'fleet_grid', compact => 0
</div>

@@ fleet_grid.html.ep
%# The grid itself: rows the nodes, columns the features any node enables. Rendered into the admin page (compact:
%# no words under the table, the host cell shorter) and the fleet page, and alone for the page's repaint
%# (?fragment=1). `ov` is the overview as the file holds it, or undef; `now` the time it was read.
% my $compact = stash('compact') ? 1 : 0;
% my $age = $ov ? Hearth::Fleet::Overview::age($ov, $now) : '';
% my $stale = $ov ? Hearth::Fleet::Overview::stale($ov, $now) : 0;
% my %word = (ok => 'ok', problem => 'problem', down => 'down', off => '–');
% my $title = sub { my $c = shift; join("\n", @{ $c->{problems} // [] }, (map { "note: $_" } @{ $c->{notes} // [] })) };
% my $up = sub { my $s = shift; defined $s ? ($s >= 172800 ? 'up ' . int($s / 86400) . ' d' : $s >= 7200 ? 'up ' . int($s / 3600) . ' h' : 'up ' . int($s / 60) . ' min') : '' };
<section class="panel fleet" id="fleet" data-src="/admin/fleet?fragment=1<%= $compact ? '&compact=1' : '' %>" data-age="<%= $age %>">
<div class="panel__head"><h2 class="panel__title">Fleet
% if ($ov) {
<small><%= $ov->{summary}{nodes} %> node<%= $ov->{summary}{nodes} == 1 ? '' : 's' %>, asked from <%= $ov->{from}{hostname} // 'this node' %></small>
% }
</h2>
% if ($compact) {
<a class="btn btn-sm" href="/admin/fleet">Fleet page</a>
% }
% if ($ov) {
%   my $by = $ov->{written_by} || $ov->{from}{hostname} || '';
<span class="fleet__age<%= $stale ? ' is-stale' : '' %>" title="<%= ($ov->{source} // 'file') eq 'database' ? "read from the realm's database" : 'read from the file on this node' %>"><%= $by ? "from $by, " : 'updated ' %><%= Hearth::Fleet::Overview::ago($age) %></span>
% }
</div>
<div class="panel__body">
% if (!$ov) {
<p class="banner banner--info">No fleet overview yet: no master of this realm has refreshed it. A master &mdash; a node with a key from <code>sudo hearth fleet key</code> and <code>fleet.nodes</code> in its config &mdash; keeps it every minute with <code>hearth-fleet-refresh.timer</code> in the realm's database, and every login node shows it from there.</p>
% } else {
%   my $s = $ov->{summary};
%   if ($stale) {
<p class="banner banner--warn">This overview is <%= Hearth::Fleet::Overview::ago($age) =~ s/ ago$//r %> old: no master has refreshed it since <%= POSIX::strftime('%Y-%m-%d %H:%M:%S', localtime($ov->{generated_at})) %> (the last was <%= $ov->{written_by} || $ov->{from}{hostname} || 'unknown' %>) &mdash; check <code>hearth-fleet-refresh.timer</code> on the masters (<code>journalctl -u hearth-fleet-refresh</code>).</p>
%   }
<div class="stat-grid fleet__stats">
  <div class="stat"><div class="stat__label">Nodes</div><div class="stat__value"><%= $s->{nodes} %></div></div>
  <div class="stat <%= $s->{unreachable} ? 'stat--bad' : 'stat--ok' %>"><div class="stat__label">Reachable</div><div class="stat__value"><%= $s->{reachable} %> of <%= $s->{nodes} %></div></div>
  <div class="stat <%= $s->{problems} ? 'stat--bad' : 'stat--ok' %>"><div class="stat__label">Features with problems</div><div class="stat__value"><%= $s->{problems} %></div></div>
</div>
<div class="table-wrap fleet__wrap"><table class="table table--compact fleet__grid">
<thead><tr><th class="fleet__host">Node</th>
%   for my $f (@{ $ov->{features} }) {
<th class="fleet__f"><%= $f %></th>
%   }
</tr></thead>
<tbody>
%   for my $n (@{ $ov->{nodes} }) {
%     my $who = $n->{hostname} // $n->{node};
%     if (!$n->{reachable}) {
<tr class="fleet__node fleet__node--unreachable"><td class="fleet__host"><span class="fleet__name"><%= $who %></span><small><%= $n->{node} %><%= $n->{hearthd} ? " · hearthd $n->{hearthd}" : '' %><%= $n->{last_contact} ? ' · last seen ' . Hearth::Fleet::Overview::ago($now - $n->{last_contact}) : '' %></small> <span class="pill pill--error">DOWN</span></td>
<td class="fleet__unreachable" colspan="<%= scalar @{ $ov->{features} } || 1 %>">UNREACHABLE: <%= $n->{error} %></td></tr>
%     } else {
<tr class="fleet__node fleet__node--<%= ($n->{counts}{down} || $n->{counts}{problem} || @{ $n->{problems} // [] }) ? 'problem' : 'ok' %>"><td class="fleet__host"><span class="fleet__name"><%= $who %></span>
%       unless ($compact) {
<small><%= $n->{node} %> · hearthd <%= $n->{hearthd} // '?' %><%= defined $n->{uptime_seconds} ? ' · ' . $up->($n->{uptime_seconds}) : '' %><%= defined $n->{ram_avail_mb} && defined $n->{ram_mb} ? " · RAM $n->{ram_avail_mb} of $n->{ram_mb} MB free" : '' %><%= defined $n->{disk_avail_mb} ? " · disk $n->{disk_avail_mb} MB free" : '' %></small>
%       }
<span class="pill pill--ok">up</span><%= $n->{healthy} ? '' : defined $n->{healthy} ? ' ' : '' %>
%       if (defined $n->{healthy} && !$n->{healthy}) {
<span class="pill pill--error" title="<%= join('; ', @{ $n->{problems} // [] }) || 'hearth doctor is not healthy there' %>">not healthy</span>
%       }
</td>
%       for my $f (@{ $ov->{features} }) {
%         my $c = $n->{features}{$f} // { state => 'off' };
<td class="fleet__cell fleet__cell--<%= $c->{state} %>" title="<%= $title->($c) %>"><%= $word{ $c->{state} } // $c->{state} %><% if ($c->{role}) { %> <small class="fleet__role"><%= $c->{role} %></small><% } %></td>
%       }
</tr>
%     }
%   }
</tbody></table></div>
<div class="fleet__cards">
%   for my $n (@{ $ov->{nodes} }) {
%     my $who = $n->{hostname} // $n->{node};
%     if (!$n->{reachable}) {
<div class="fleet__card fleet__card--unreachable"><span class="fleet__name"><%= $who %></span> <span class="pill pill--error">DOWN</span><small><%= $n->{node} %><%= $n->{hearthd} ? " · hearthd $n->{hearthd}" : '' %></small><div class="fleet__err">UNREACHABLE: <%= $n->{error} %></div></div>
%     } else {
<div class="fleet__card"><span class="fleet__name"><%= $who %></span> <span class="pill pill--ok">up</span>
%       if (defined $n->{healthy} && !$n->{healthy}) {
 <span class="pill pill--error">not healthy</span>
%       }
<small><%= $n->{node} %> · hearthd <%= $n->{hearthd} // '?' %><%= defined $n->{uptime_seconds} ? ' · ' . $up->($n->{uptime_seconds}) : '' %></small>
<div class="fleet__chips">
%       for my $f (grep { ($n->{features}{$_}{state} // 'off') ne 'off' } @{ $ov->{features} }) {
%         my $c = $n->{features}{$f};
<span class="fleet__chip fleet__chip--<%= $c->{state} %>" title="<%= $title->($c) %>"><%= $f %><%= $c->{state} eq 'ok' ? '' : ": $word{ $c->{state} }" %></span>
%       }
</div></div>
%     }
%   }
</div>
%   my @lines = Hearth::Fleet::Overview::problem_lines($ov);
%   if (!$compact && @lines) {
<ul class="fleet__problems">
%     for my $l (@lines) {
%       my ($who, $rest) = split /: /, $l, 2;
<li><b><%= $who %></b>: <%= $rest %></li>
%     }
</ul>
%   }
%   if (!$compact) {
<p class="fleet__legend"><span class="fleet__cell--ok">ok</span><span class="fleet__cell--problem">problem</span><span class="fleet__cell--down">down: a unit is not running</span><span class="fleet__cell--off">– not enabled there</span> Hover a cell for the words. Asked at <%= POSIX::strftime('%Y-%m-%d %H:%M:%S', localtime($ov->{generated_at})) %> by hearthd <%= $ov->{hearth} %>.</p>
%#  the second block: each node and the hearthd it runs (one version across the fleet, or which are behind)
%   my %by; push @{ $by{ $_->{hearthd} // '?' } }, ($_->{hostname} // $_->{node}) for @{ $ov->{nodes} };
%   my $vnum = sub { my $v = shift; my @p = ($v // '') =~ /(\d+)/g; join '', map { sprintf '%06d', $p[$_] // 0 } 0 .. 3 };
%   my @versions = sort { $vnum->($b) cmp $vnum->($a) } grep { $_ ne '?' } keys %by;
%   push @versions, '?' if $by{'?'};
%   my $newest = $versions[0];
<div class="fleet__versions" id="fleet-versions">
<h2>Versions</h2>
%   if (@versions == 1 && $newest ne '?') {
<p class="fleet__versions-line fleet__versions-line--ok">All <%= scalar @{ $ov->{nodes} } %> node<%= @{ $ov->{nodes} } == 1 ? '' : 's' %> run hearthd <%= $newest %>.</p>
%   } else {
<p class="fleet__versions-line fleet__versions-line--warn"><%= scalar @versions %> versions in the fleet: <%= join('; ', map { ($_ eq '?' ? 'unknown' : $_) . ' on ' . join(', ', @{ $by{$_} }) } @versions) %> &mdash; <code>hearth fleet upgrade</code> brings every node to the newest.</p>
%   }
<div class="table-wrap"><table class="table table--compact fleet__vtable">
<thead><tr><th>Node</th><th>Address</th><th>hearthd</th><th>Uptime</th><th>Last answered</th></tr></thead>
<tbody>
%   for my $n (@{ $ov->{nodes} }) {
<tr><td><b><%= $n->{hostname} // $n->{node} %></b></td><td><%= $n->{node} %></td><td><%= $n->{hearthd} // '?' %>
%     if (defined $n->{hearthd} && @versions > 1 && $n->{hearthd} ne $newest) {
 <span class="pill pill--warn">behind</span>
%     }
%     if (!$n->{reachable}) {
 <span class="pill pill--error">DOWN</span>
%     }
</td><td><%= ($n->{reachable} && defined $n->{uptime_seconds}) ? $up->($n->{uptime_seconds}) : '–' %></td><td><%= $n->{last_contact} ? Hearth::Fleet::Overview::ago($now - $n->{last_contact}) : 'never' %></td></tr>
%   }
</tbody></table></div>
</div>
%   my %vip;   # feature => { address, holders, members }, from what the nodes report (docs/redundancy.md)
%   for my $n (@{ $ov->{nodes} }) { for my $v (@{ $n->{vips} // [] }) { next unless ref $v eq 'HASH' && defined $v->{feature}; my $e = $vip{ $v->{feature} } //= { address => $v->{address}, holders => [], members => [] }; my $who = $n->{hostname} // $n->{node}; push @{ $e->{members} }, $who; push @{ $e->{holders} }, $who if $v->{held} } }
%   if (%vip) {
<div class="fleet__versions fleet__pools" id="fleet-pools">
<h2>Floating addresses</h2>
<p class="fleet__versions-line">A pool's clients reach it at one address that moves to another member when the holder fails.</p>
<div class="table-wrap"><table class="table table--compact fleet__ptable">
<thead><tr><th>Feature</th><th>Address</th><th>Held by</th><th>Members</th></tr></thead>
<tbody>
%     for my $f (sort keys %vip) {
%       my $e = $vip{$f}; my @h = @{ $e->{holders} };
<tr><td><b><%= $f %></b></td><td><%= $e->{address} %></td><td>
%       if (@h == 1) {
<%= $h[0] %>
%       } elsif (!@h) {
<span class="pill pill--error">nobody</span>
%       } else {
<span class="pill pill--error">split: <%= join(', ', @h) %></span>
%       }
</td><td><%= join(', ', @{ $e->{members} }) %></td></tr>
%     }
</tbody></table></div>
</div>
%   }
%   }
% }
</div>
</section>
