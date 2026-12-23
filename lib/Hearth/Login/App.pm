package Hearth::Login::App;
use Mojo::Base 'Mojolicious', -signatures;
use Hearth::App::Metrics ();
use Hearth;
use Hearth::Config;
use Hearth::Theme;
use Hearth::DB::Client;
use Hearth::Identity::Store;
use Hearth::Identity::Password;
use Hearth::Mailer;
use Hearth::Fleet::Overview ();
use POSIX ();
use Hearth::Util ();
use Hearth::Quotas ();

# The login service: sign in with a suite account, get a session cookie that
# every site under base_domain can see. Runs as hearth-login behind nginx
# (login.<base_domain>, the web feature's reverse proxy).
#
#   GET  /healthz   {"ok":true,"hearthd":"0.6.0","db":"ok"}
#   GET  /login     the form (?next=/where/to/go, same base_domain only)
#   POST /login     email + password -> session cookie, 302 to next
#   GET  /whoami    the signed-in account as JSON (cookie or Authorization: Bearer), 401 otherwise
#                   ?role=admin: 403 unless the account has that role (a site for admins only)
#   GET  /auth      the same for nginx's auth_request on a site with auth: basic -- the cookie, a
#                   bearer token, or HTTP Basic (email + password, for a phone's calendar client);
#                   401 with WWW-Authenticate otherwise. A checked password is remembered 10 minutes.
#   GET  /logout    end the session
#   GET  /          the account page when signed in, else the form
#
# Self-service, signed in (the account page at /account), in collapsible blocks (<details>: open with a few rows,
# "Show all N" past that; a filter box hides rows as you type -- plain HTML, the list is complete without the script):
# Your addresses (the masked addresses mail has come to, Block each), Blocked addresses (the block list every page
# shares: the partial blocklist, Unblock each), Your domains (the own domain and the catch-alls whose mail reaches
# the account), Block an address (typed in), The footer link in your mail (the per-account switch), Password, Sessions.
#   POST /account/password          change the password (current one required)
#   POST /account/block             block one of your masked addresses (an address at your own domain, an alias,
#                                   a catch-all hit): mail to it is refused from then on
#   POST /account/unblock           let it through again
#   POST /account/blocklink         on=1|0: the footer (block link + reply line) in your incoming mail
#   POST /account/sessions/clear    sign out everywhere else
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
#   POST /admin/accounts/limit   email, feature=mail|drive, size: the account's mailbox or folder limit (500M, 2G, 1T, 0 =
#                                unlimited, default = the suite's) -- written to mail.quotas / drive.quotas straight through
#                                the login's handle (Hearth::Quotas; docs/login.md "Limits"): the mail and drive nodes read them
#
# The fleet screen (docs/fleet.md, "The fleet screen"), for the admin role like the rest of /admin:
#   GET  /admin/fleet            every node of the fleet and every feature on it, ok/problem/down, from the overview
#                                hearth-fleet-refresh.timer writes every minute on a master of the suite -- read here
#                                from the suite's database (the row fleet.overview, through the login's own handle),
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
# the throttle: this many failed sign-ins for an address or from a client in 15 minutes, and sign-in is refused for a while
has max_failures => sub ($self) { my $f = $self->hearth->{features}{login}; (ref $f eq 'HASH' ? $f->{max_failures} : undef) // 10 };
has cookie_name  => 'hearth_session';
has oauth_access_seconds => sub ($self) { my $f = $self->hearth->{features}{login}; (ref $f eq 'HASH' ? $f->{oauth_access_seconds} : undef) // 3600 };
has reset_hours  => sub ($self) { my $f = $self->hearth->{features}{login}; (ref $f eq 'HASH' ? $f->{reset_hours} : undef) // 2 };
has invite_days  => sub ($self) { my $f = $self->hearth->{features}{login}; (ref $f eq 'HASH' ? $f->{invite_days} : undef) // 7 };
has mailer       => sub ($self) { Hearth::Mailer->for_suite($self->hearth) };
has fleet_overview_file => sub ($self) { Hearth::Fleet::Overview::file() };     # what the fleet feature's timer writes on a master (the fallback here)
# the fleet overview in the suite's database, read through the login's own handle (Hearth::Fleet::Store on the store's
# dbh, following it when the store reconnects); a fake in tests, or undef set by hand for none
sub fleet_store ($self, @set) {
    if (@set) { $self->{fleet_store} = $set[0]; $self->{fleet_store_set} = 1; return $self }
    return $self->{fleet_store} if $self->{fleet_store_set};
    my $dbh = eval { my $s = $self->store; $s->can('dbh') ? $s->dbh : undef } or return undef;
    return $self->{fleet_store} if $self->{fleet_store} && $self->{fleet_store}->dbh == $dbh;
    require Hearth::Fleet::Store;
    return $self->{fleet_store} = Hearth::Fleet::Store->new(dbh => $dbh);
}
# the mailbox and drive limits in the suite's database (Hearth::Quotas on the store's dbh, following it when the store
# reconnects): the admin page shows and sets them from here, where neither mail nor the drive runs; a fake in tests
sub quotas ($self, @set) {
    if (@set) { $self->{quotas} = $set[0]; $self->{quotas_set} = 1; return $self }
    return $self->{quotas} if $self->{quotas_set};
    my $dbh = eval { my $s = $self->store; $s->can('dbh') ? $s->dbh : undef } or return undef;
    return $self->{quotas} if $self->{quotas} && $self->{quotas}->dbh == $dbh;
    require Hearth::Quotas;
    return $self->{quotas} = Hearth::Quotas->new(dbh => $dbh);
}
# the cookie-signing secret every login node of the suite shares (docs/login.md): /etc/hearth/secrets/login.secret,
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
has mail_domains => sub ($self) {
    my $m = $self->hearth->{features}{mail};
    my $extra = ref $m eq 'HASH' ? $m->{domains} : undef;
    my %seen;
    return [ grep { !$seen{$_}++ } map { lc } ($self->base_domain, (ref $extra eq 'ARRAY' ? @$extra : ())) ];
};

sub startup ($self) {
    $self->secrets([ $self->shared_secret // _random(32) ]);   # only for Mojolicious' own flash/CSRF cookie; sessions live in the database
    Hearth::App::Metrics::install($self, app => 'login');   # /metrics for the metrics node (through nginx)
    $self->mode('production') unless $ENV{MOJO_MODE};
    push @{ $self->renderer->classes }, __PACKAGE__;
    $self->helper(current => sub ($c) {
        return $c->stash->{current} if exists $c->stash->{current};
        my $id = $c->cookie($self->cookie_name);
        if (!$id && (my $auth = $c->req->headers->authorization)) { ($id) = $auth =~ /^Bearer\s+([A-Za-z0-9]+)$/ }
        my $s = ($id && $id =~ /^[A-Za-z0-9]{32,128}$/) ? eval { $self->store->session($id) } : undef;
        $self->store->touch_session($id) if $s;
        return $c->stash->{current} = $s;
    });
    # the shared look (header, footer, stylesheet): the same helpers every app has
    Hearth::Theme::install($self, config => sub { $self->hearth }, login_base => sub ($c) { ($c->req->url->to_abs->scheme // 'http') . '://login.' . $self->base_domain });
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
    # the account page and its actions: signed in, and the POSTs from a page of ours
    my $me = $r->under('/account')->to('main#signed_in');
    $me->get('/')->to('main#account');
    my $act = $me->under('/')->to('main#same_origin');
    $act->post('/password')->to('main#password');
    $act->post('/block')->to('main#address_block');
    $act->post('/unblock')->to('main#address_unblock');
    $act->post('/blocklink')->to('main#blocklink_toggle');
    $act->post('/sessions/clear')->to('main#sessions_clear');
    # the click-to-block link from a mail: GET only shows, POST (from a page of ours) blocks
    $r->get('/block/:token')->to('main#block_form');
    # OAuth2 for the suite's own apps that cannot ride the cookie (Roundcube): code, token, who, is-it-live
    $r->get('/oauth/authorize')->to('main#oauth_authorize');
    $r->post('/oauth/token')->to('main#oauth_token');
    $r->get('/oauth/userinfo')->to('main#oauth_userinfo');
    $r->any([qw(GET POST)] => '/oauth/introspect')->to('main#oauth_introspect');
    my $blk = $r->under('/block/:token')->to('main#same_origin');
    $blk->post('/')->to('main#block');
    $blk->post('/unblock')->to('main#block_unblock');
    # the admin page: accounts, roles, password resets -- for the admin role
    my $adm = $r->under('/admin')->to('main#admin_only');
    $adm->get('/')->to('main#admin');
    $adm->get('/fleet')->to('main#admin_fleet');
    $adm->get('/fleet.json')->to('main#admin_fleet_json');
    my $aact = $adm->under('/')->to('main#same_origin');
    $aact->post('/accounts')->to('main#admin_add');
    $aact->post('/accounts/status')->to('main#admin_status');
    $aact->post('/accounts/password')->to('main#admin_password');
    $aact->post('/accounts/role')->to('main#admin_role');
    $aact->post('/accounts/link')->to('main#admin_link');
    $aact->post('/accounts/invite')->to('main#admin_invite');
    $aact->post('/accounts/limit')->to('main#admin_limit');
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

sub healthz ($c) {
    my $db = eval { $c->app->store->count_sessions; 'ok' } // 'error';
    $c->res->headers->cache_control('no-store');
    $c->render(json => { ok => ($db eq 'ok' ? \1 : \0), hearthd => $Hearth::VERSION, db => $db }, status => ($db eq 'ok' ? 200 : 503));
}

sub index ($c) {
    my $s = $c->current or return $c->redirect_to('/login');
    return $c->redirect_to('/account');
}

# ---- the account page ---------------------------------------------------------------

# under('/account'): a session, or off to the form (and back here afterwards)
sub signed_in ($c) {
    my $s = $c->current;
    return 1 if $s;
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
    my @sessions = eval { $store->sessions_of($s->{account_id}) };
    # the click-to-block link (the mail feature): only when the suite has its table; a row = opted out
    my $bl = eval { $c->app->blocklinks };
    my $blocklink = ($bl && eval { $bl->optout_table_ok }) ? { on => ($bl->opted_out($s->{account_id}) ? 0 : 1) } : undef;
    my @masked = $c->masked_addresses;
    # the blocks: Your addresses (delivering; an administrator's catch-all row is a domain, below), Blocked addresses, Your domains
    my @delivering = grep { $_->{state} ne 'blocked' && !($_->{kind} eq 'catchall' && $_->{row}) } @masked;
    $c->stash(s => $s, own_domain => $c->own_domain, delivering => \@delivering, blocked => [ blocked_rows(@masked) ], domains => [ $c->domains_of ],
              sessions => \@sessions, blocklink => $blocklink, notice => $o{notice} // $c->flash('notice'), error => $o{error} // $c->flash('error'));
    return $c->render('account', status => ($o{error} ? 400 : 200));
}

# the blocked ones among the masked addresses, for the block list every page shares (the partial blocklist): the
# newest block first (identity 008's blocked_at; the rows that do not say when last), then by when mail last came, then by name
sub blocked_rows (@masked) {
    return sort { ($b->{blocked_at} // '') cmp ($a->{blocked_at} // '') || ($b->{last_seen} // '') cmp ($a->{last_seen} // '') || $a->{address} cmp $b->{address} }
           grep { $_->{state} eq 'blocked' } @masked;
}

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

# the domains whose mail reaches the account, as a whole: its own domain (when its address is under a mail domain)
# and the catch-alls an administrator pointed at it (a paused one is in the block list too)
sub domains_of ($c) {
    my $s = $c->current;
    my $own = $c->own_domain;
    my @out = $own ? ({ domain => $own, what => 'your own domain: every address at it is yours and lands in your mailbox', own => 1 }) : ();
    for my $a (grep { $_->{address} =~ /^@/ } eval { $c->app->store->aliases_of($s->{account_id}) }) {
        my $d = lc substr($a->{address}, 1);
        next if $own && $d eq $own;
        push @out, { domain => $d, what => ($a->{enabled} // 1) ? 'everything at this domain reaches you: a catch-all set up by an administrator' : 'its catch-all is paused: nothing at it reaches you until it is unblocked', paused => (($a->{enabled} // 1) ? 0 : 1) };
    }
    return @out;
}

# the signed-in account's own domain (ann@example.com: ann.example.com), or undef when its address is not
# under one of the mail domains (then no domain is served for it)
sub own_domain ($c) {
    my $s = $c->current or return undef;
    my ($domain) = lc($s->{email}) =~ /@(.+)$/;
    return (grep { $_ eq ($domain // '') } @{ $c->app->mail_domains }) ? Hearth::Util::own_domain($s->{email}) : undef;
}

# The account's masked addresses for the page: its exact alias rows (a blocked address is a paused row;
# an administrator's alias, forward or catch-all is a row too) and the addresses the block links saw mail
# come to -- at its own domain, or through a catch-all -- that have no row. Each: address, state
# (delivering | blocked), kind (domain | alias | forward | catchall), what the row says, when mail last
# came, and for a blocked one when and through what it was blocked (blocked_at, blocked_via, blocked_link:
# identity 008). Blocked ones first, then by when they were last seen, newest first, then by name.
sub masked_addresses ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    my $own = $c->own_domain // '';
    my (%by, @out);
    for my $a (eval { $store->aliases_of($s->{account_id}) }) {
        my $addr = lc $a->{address};
        my ($domain) = $addr =~ /@(.+)$/;
        my $kind = $addr =~ /^@/ ? 'catchall' : $a->{forward_to} ? 'forward' : (length $own && $domain eq $own) ? 'domain' : 'alias';
        $by{$addr} = { address => $addr, state => (($a->{enabled} // 1) ? 'delivering' : 'blocked'), kind => $kind, forward_to => $a->{forward_to}, row => 1,
                       blocked_at => $a->{blocked_at}, blocked_via => $a->{blocked_via}, blocked_link => $a->{blocked_link} };
    }
    my $bl = eval { $c->app->blocklinks };
    for my $r ($bl && eval { $bl->table_ok } ? eval { $bl->seen($s->{account_id}) } : ()) {
        my $addr = lc $r->{address};
        if (my $have = $by{$addr}) { $have->{last_seen} //= $r->{last_seen}; $have->{messages} //= $r->{messages}; next }
        next if $r->{kind} eq 'alias';                               # an alias that is a row no more: an administrator removed it
        $by{$addr} = { address => $addr, state => 'delivering', kind => $r->{kind}, last_seen => $r->{last_seen}, messages => $r->{messages} };
    }
    return sort { ($b->{state} eq 'blocked') <=> ($a->{state} eq 'blocked') || ($b->{last_seen} // '') cmp ($a->{last_seen} // '') || $a->{address} cmp $b->{address} } values %by;
}

sub password ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    my ($cur, $new, $again) = map { $c->param($_) // '' } qw(current password password2);
    return $c->account(error => 'The current password is not right.') unless Hearth::Identity::Password::verify($cur, $store->password_hash($s->{account_id}));
    return $c->account(error => 'The new password must be at least 10 characters.') if length($new) < 10;
    return $c->account(error => 'The two copies of the new password differ.') if $new ne $again;
    $store->set_password($s->{account_id}, Hearth::Identity::Password::hash($new));
    $store->delete_other_sessions($s->{account_id}, $s->{session_id});
    $c->flash(notice => 'Password changed. Every other session was signed out.');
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
    return $c->account(error => "$address is blocked already.") if $k->{alias} && !($k->{alias}{enabled} // 1);
    eval { $store->block_alias($s->{account_id}, $address, via => 'page', domains => $c->app->mail_domains); 1 } or return $c->account(error => "$address could not be blocked: " . ($@ =~ s/\s+$//r));
    $c->flash(notice => "$address is blocked: mail to it is refused from now on.");
    return $c->redirect_to('/account');
}

# ...and let one through again
sub address_unblock ($c) {
    my $s = $c->current;
    my $address = lc($c->param('address') // ''); $address =~ s/^\s+|\s+$//g;
    my $n = eval { $c->app->store->unblock_alias($s->{account_id}, $address, via => 'page') };
    return $c->account(error => "$address is not a blocked address of yours.") unless $n;
    $c->flash(notice => "$address is unblocked: mail to it reaches you again.");
    return $c->redirect_to('/account');
}

# the click-to-block link in your incoming mail: on (the default) or off for your account
sub blocklink_toggle ($c) {
    my $s = $c->current;
    my $bl = eval { $c->app->blocklinks };
    return $c->account(error => 'The block link is not set up in this suite.') unless $bl && eval { $bl->optout_table_ok };
    my $want = ($c->param('on') // '') eq '1' ? 1 : 0;
    $bl->set_optout($s->{account_id}, $want ? 0 : 1);
    eval { $c->app->store->_audit($s->{account_id}, $want ? 'blocklink.on' : 'blocklink.off', {}) };
    $c->flash(notice => $want ? 'Block links are back in your incoming mail.' : 'Your incoming mail carries no block link now; addresses can still be blocked here.');
    return $c->redirect_to('/account');
}

sub sessions_clear ($c) {
    my $s = $c->current;
    my $n = $c->app->store->delete_other_sessions($s->{account_id}, $s->{session_id});
    $c->flash(notice => $n ? "Signed out of $n other session" . ($n == 1 ? '' : 's') . '.' : 'No other sessions.');
    return $c->redirect_to('/account');
}

# ---- the admin page ---------------------------------------------------------------------

sub is_admin ($s) { return $s && grep { $_ eq 'admin' } split /,/, ($s->{roles} // '') }

# under('/admin'): signed in with the admin role, else off to the form (or 403)
sub admin_only ($c) {
    my $s = $c->current;
    if (!$s) { $c->redirect_to('/login?next=' . Mojo::Util::url_escape($c->req->url->path->to_string)); return undef }
    return 1 if is_admin($s);
    $c->render(text => "The admin page is for accounts with the admin role.\n", status => 403);
    return undef;
}

sub admin ($c, %o) {
    my $s = $c->current;
    my $store = $c->app->store;
    my @accounts = eval { @{ $store->list(all => 1) } };
    my @roles = eval { $store->known_roles };
    $c->stash(s => $s, accounts => \@accounts, roles => [ map { $_->{role} } @roles ], notice => $o{notice} // $c->flash('notice'), error => $o{error} // $c->flash('error'),
              ov => $c->fleet_overview, now => time, limits => $c->limits);
    return $c->render('admin', status => ($o{error} ? 400 : 200));
}

# ---- limits: what each mailbox and drive folder holds and may hold (Hearth::Quotas, docs/login.md "Limits") ----------------

# { mail => undef | { default_mb, rows }, drive => ... } -- undef when the feature's schema is not in the suite's database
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

# POST /admin/accounts/limit: email, feature (mail|drive), size ("500M", "2G", "1.5T", "0" or "unlimited", "default")
sub admin_limit ($c) {
    my $a = _admin_target($c, $c->param('email')) or return $c->admin(error => 'No such account.');
    my $f = $c->param('feature') // '';
    return $c->admin(error => "feature must be mail or drive.") unless grep { $_ eq $f } Hearth::Quotas::features();
    my $q = $c->app->quotas;
    my $what = $f eq 'mail' ? 'mailbox' : 'drive folder';
    return $c->admin(error => "The $f feature's tables are not in this suite's database: nothing to set.") unless $q && eval { $q->table_ok($f) };
    my $size = $c->param('size') // '';
    $size =~ s/^\s+|\s+$//g;
    if (lc $size eq 'default') {
        eval { $q->clear_quota($f, $a->{account_id}); 1 } or return $c->admin(error => "Could not change the limit: " . ($@ =~ s/\s+$//r));     # no row to remove is fine: it was the default already
        my $d = eval { $q->default_mb($f) };
        $c->flash(notice => "$a->{email}: $what limit back to the suite's default" . (defined $d ? ' (' . Hearth::Util::size_text($d) . ').' : '.'));
        return $c->redirect_to('/admin');
    }
    my $mb = $size =~ /^(0|unlimited|none)$/i ? 0 : Hearth::Util::parse_size($size);
    return $c->admin(error => "A limit looks like 500M, 2G or 1T (0 for unlimited, default for the suite's); '$size' is not one.") unless defined $mb;
    eval { $q->set_quota($f, $a->{account_id}, $mb); 1 } or return $c->admin(error => "Could not set the limit: " . ($@ =~ s/\s+$//r));
    $c->flash(notice => "$a->{email}: $what limit " . Hearth::Util::size_text($mb) . ($f eq 'mail' ? ' (Dovecot reads it at the next sign-in or delivery).' : ' (the drive reads it at once).'));
    return $c->redirect_to('/admin');
}

# ---- the fleet screen: the overview the masters' timer keeps, read, never asked for here --------------------------

# the structure as last kept (Hearth::Fleet::Overview::load: the suite's database while fresh, else the fresher of it
# and the file here), or undef when no master of the suite has refreshed it yet; the database handle is the login's own
sub fleet_overview ($c) { return scalar Hearth::Fleet::Overview::load(store => $c->app->fleet_store, path => $c->app->fleet_overview_file) }

sub admin_fleet ($c) {
    my $s = $c->current;
    my $compact = $c->param('compact') ? 1 : 0;
    $c->stash(s => $s, ov => $c->fleet_overview, now => time, compact => $compact);
    $c->res->headers->cache_control('no-store');
    return $c->render('fleet_grid', layout => undef) if $c->param('fragment');      # the page's repaint every 30 s
    return $c->render('admin_fleet');
}

sub admin_fleet_json ($c) {
    $c->res->headers->cache_control('no-store');
    my $ov = $c->fleet_overview
        or return $c->render(json => { error => 'no fleet overview yet: no master of this suite has refreshed it (on a master -- sudo hearth fleet key, fleet.nodes in the config -- hearth-fleet-refresh.timer keeps it every minute in the suite\'s database, where every login node reads it)' }, status => 404);
    my $now = time;
    return $c->render(json => { %$ov, age_seconds => Hearth::Fleet::Overview::age($ov, $now), stale => (Hearth::Fleet::Overview::stale($ov, $now) ? \1 : \0) });
}

# the account an admin action names: active or disabled, never yourself for status and role
sub _admin_target ($c, $email) {
    my $a = ($email // '') =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/ ? eval { $c->app->store->find($email) } : undef;
    return $a && $a->{status} ne 'deleted' ? $a : undef;
}

sub admin_add ($c) {
    my $store = $c->app->store;
    my $email = lc($c->param('email') // ''); $email =~ s/^\s+|\s+$//g;
    my $name  = $c->param('name') // ''; $name =~ s/^\s+|\s+$//g;
    my $pw    = $c->param('password') // '';
    my $admin = $c->param('admin') ? 1 : 0;
    return $c->admin(error => "'$email' is not an email address.") unless $email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return $c->admin(error => 'The password must be at least 10 characters.') if length($pw) < 10;
    return $c->admin(error => "$email exists already.") if $store->find($email) || $store->find_alias($email);
    my $id = eval { $store->create(email => $email, display_name => (length $name ? $name : undef), secret_hash => Hearth::Identity::Password::hash($pw), roles => [ 'user', ($admin ? 'admin' : ()) ]) };
    return $c->admin(error => "$email could not be added: " . ($@ =~ s/\s+$//r)) unless defined $id;
    $c->flash(notice => "$email added" . ($admin ? ' with the admin role.' : '.'));
    return $c->redirect_to('/admin');
}

sub admin_status ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    my $a = _admin_target($c, $c->param('email')) or return $c->admin(error => 'No such account.');
    my $to = $c->param('status') // '';
    return $c->admin(error => 'status must be active or disabled.') unless $to =~ /^(active|disabled)$/;
    return $c->admin(error => 'You cannot disable your own account from here.') if $a->{account_id} == $s->{account_id} && $to eq 'disabled';
    $store->set_status($a->{account_id}, $to);
    $c->flash(notice => "$a->{email} is now $to.");
    return $c->redirect_to('/admin');
}

sub admin_password ($c) {
    my $store = $c->app->store;
    my $a = _admin_target($c, $c->param('email')) or return $c->admin(error => 'No such account.');
    my $pw = $c->param('password') // '';
    return $c->admin(error => 'The new password must be at least 10 characters.') if length($pw) < 10;
    $store->set_password($a->{account_id}, Hearth::Identity::Password::hash($pw));
    $store->delete_other_sessions($a->{account_id}, '');
    $c->flash(notice => "Password set for $a->{email}; their sessions were signed out.");
    return $c->redirect_to('/admin');
}

sub admin_role ($c) {
    my $s = $c->current;
    my $store = $c->app->store;
    my $a = _admin_target($c, $c->param('email')) or return $c->admin(error => 'No such account.');
    my ($role, $what) = ($c->param('role') // '', $c->param('action') // '');
    return $c->admin(error => "Unknown role '$role'.") unless grep { $_->{role} eq $role } $store->known_roles;
    return $c->admin(error => 'action must be grant or revoke.') unless $what =~ /^(grant|revoke)$/;
    return $c->admin(error => 'You cannot take the admin role from your own account from here.') if $what eq 'revoke' && $role eq 'admin' && $a->{account_id} == $s->{account_id};
    $what eq 'grant' ? $store->grant($a->{account_id}, $role) : $store->revoke($a->{account_id}, $role);
    $c->flash(notice => "$a->{email}: $role " . ($what eq 'grant' ? 'granted.' : 'revoked.'));
    return $c->redirect_to('/admin');
}

sub form ($c) {
    $c->stash(error => undef, email => '', next => $c->param('next') // '', notice => $c->flash('notice'));
    $c->render('form');
}

# ---- the click-to-block link -------------------------------------------------------------------

# the link the token names, or undef (unknown, too old, malformed, or no mail.block_links anywhere in the suite)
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
sub link_base ($c) {
    my $u = $c->req->url->to_abs;
    my $scheme = $c->req->headers->header('X-Forwarded-Proto') // $u->scheme // 'http';
    my $host = $u->host // ('login.' . $c->app->base_domain);
    my $port = $u->port;
    return "$scheme://$host" . (($port && $port != 80 && $port != 443) ? ":$port" : '');
}

sub reset_mail ($c, $a, $link) {
    my $bd = $c->app->base_domain;
    return (subject => "Reset your password at $bd",
            body => "Hello,\n\nSomeone -- hopefully you -- asked to reset the password of $a->{email} at $bd.\nSet a new one here; the link works once, for " . $c->app->reset_hours . " hours:\n\n  $link\n\nIf that was not you, nothing happens: your password stays as it is.\n");
}
sub invite_mail ($c, $a, $link) {
    my $bd = $c->app->base_domain;
    return (subject => "Your account at $bd",
            body => 'Hello' . (defined $a->{display_name} && length $a->{display_name} ? " $a->{display_name}" : '') . ",\n\nAn account was made for you at $bd: $a->{email}.\nSet your password here; the link works once, for " . $c->app->invite_days . " days:\n\n  $link\n\nThen sign in at " . $c->link_base . "/login\n");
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
        eval { $c->app->mailer->send(to => $a->{email}, $c->reset_mail($a, $link)); 1 } or do {
            my $e = $@; $c->app->log->error("reset mail to $a->{email} failed: $e");
            eval { $store->mail_failed($a->{account_id}, 'reset', $e) };
        };
    }
    $c->stash(notice => "If $email has an account here, a message with a link is on its way. The link works for " . $c->app->reset_hours . ' hours.', error => undef, email => '');
    return $c->render('forgot');
}

sub _token ($c) {
    my $raw = $c->param('token') // '';
    return undef unless $raw =~ /^[A-Za-z0-9]{32,128}$/;
    return eval { $c->app->store->token($raw) };
}

sub reset_form ($c) {
    my $t = $c->_token or return $c->render('expired', status => 404);
    $c->stash(t => $t, error => undef);
    return $c->render('reset');
}

sub reset ($c) {
    my $t = $c->_token or return $c->render('expired', status => 404);
    my $store = $c->app->store;
    my ($new, $again) = map { $c->param($_) // '' } qw(password password2);
    $c->stash(t => $t);
    return $c->render('reset', error => 'The password must be at least 10 characters.', status => 400) if length($new) < 10;
    return $c->render('reset', error => 'The two copies differ.', status => 400) if $new ne $again;
    return $c->render('expired', status => 410) unless $t->{status} eq 'active';
    $store->set_password($t->{account_id}, Hearth::Identity::Password::hash($new));
    $store->spend_token($c->param('token'));
    $store->delete_other_sessions($t->{account_id}, '');
    $c->flash(notice => $t->{kind} eq 'invite' ? 'Your password is set. Sign in with it.' : 'Password changed; every session was signed out. Sign in with the new one.');
    return $c->redirect_to('/login');
}

# a one-time link for an account (a reset, or an invitation when it has no password yet):
# mailed to the address, or shown for the admin to hand over any other way
sub admin_link ($c) {
    my $store = $c->app->store;
    my $a = _admin_target($c, $c->param('email')) or return $c->admin(error => 'No such account.');
    my $how  = ($c->param('how') // 'show') eq 'mail' ? 'mail' : 'show';
    my $kind = $store->password_hash($a->{account_id}) ? 'reset' : 'invite';
    my $raw  = $store->create_token($a->{account_id}, $kind, $kind eq 'reset' ? $c->app->reset_hours : $c->app->invite_days * 24);
    my $link = $c->link_base . "/reset/$raw";
    my $life = $kind eq 'reset' ? $c->app->reset_hours . ' hours' : $c->app->invite_days . ' days';
    if ($how eq 'mail') {
        eval { $c->app->mailer->send(to => $a->{email}, ($kind eq 'reset' ? $c->reset_mail($a, $link) : $c->invite_mail($a, $link))); 1 }
            or do { my $e = $@ =~ s/\s+$//r; eval { $store->mail_failed($a->{account_id}, $kind, $e) }; return $c->admin(error => "Could not mail $a->{email} ($e). Hand the link over yourself; it works once, for $life: $link") };
        $c->flash(notice => ($kind eq 'reset' ? 'A reset link' : 'An invitation') . " was mailed to $a->{email}; it works once, for $life.");
        return $c->redirect_to('/admin');
    }
    return $c->admin(notice => ($kind eq 'reset' ? 'Reset link' : 'Invitation link') . " for $a->{email}, once, for $life -- hand it over yourself: $link");
}

# a new account without a password, and its invitation link (mailed, or shown)
sub admin_invite ($c) {
    my $store = $c->app->store;
    my $email = lc($c->param('email') // ''); $email =~ s/^\s+|\s+$//g;
    my $name  = $c->param('name') // ''; $name =~ s/^\s+|\s+$//g;
    my $admin = $c->param('admin') ? 1 : 0;
    my $how   = ($c->param('how') // 'mail') eq 'show' ? 'show' : 'mail';
    return $c->admin(error => "'$email' is not an email address.") unless $email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return $c->admin(error => "$email exists already.") if $store->find($email) || $store->find_alias($email);
    my $id = eval { $store->create(email => $email, display_name => (length $name ? $name : undef), secret_hash => undef, roles => [ 'user', ($admin ? 'admin' : ()) ]) };
    return $c->admin(error => "$email could not be added: " . ($@ =~ s/\s+$//r)) unless defined $id;
    my $a = { account_id => $id, email => $email, display_name => (length $name ? $name : undef) };
    my $raw  = $store->create_token($id, 'invite', $c->app->invite_days * 24);
    my $link = $c->link_base . "/reset/$raw";
    my $life = $c->app->invite_days . ' days';
    if ($how eq 'mail') {
        eval { $c->app->mailer->send(to => $email, $c->invite_mail($a, $link)); 1 }
            or do { my $e = $@ =~ s/\s+$//r; eval { $store->mail_failed($id, 'invite', $e) }; return $c->admin(error => "$email added, but the invitation could not be mailed ($e). Hand the link over yourself; it works once, for $life: $link") };
        $c->flash(notice => "$email added" . ($admin ? ' with the admin role' : '') . "; an invitation was mailed, it works once, for $life.");
        return $c->redirect_to('/admin');
    }
    return $c->admin(notice => "$email added" . ($admin ? ' with the admin role' : '') . ". Invitation link, once, for $life -- hand it over yourself: $link");
}

sub login ($c) {
    my $email = $c->param('email') // '';
    my $pw    = $c->param('password') // '';
    my $next  = $c->param('next') // '';
    my $store = $c->app->store;
    # too many failures lately, for this address or from this client: refuse before even checking
    my $client = $c->tx->remote_address;
    my $fails = eval { $store->recent_failures($email, $client, 15) } // 0;
    if ($fails >= $c->app->max_failures) {
        eval { $store->login_throttled($email, $client) };
        $c->stash(error => 'Too many failed sign-ins for this address or from here. Wait 15 minutes and try again.', email => $email, next => $next);
        $c->res->headers->header('Retry-After' => 900);
        return $c->render('form', status => 429);
    }
    my $a = $email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/ ? eval { $store->find($email) } : undef;
    my $ok = $a && $a->{status} eq 'active' && Hearth::Identity::Password::verify($pw, $store->password_hash($a->{account_id}));
    if (!$ok) {
        $store->login_failed($email, $c->tx->remote_address);
        $c->stash(error => 'That email and password do not match an active account.', email => $email, next => $next);
        return $c->render('form', status => 401);
    }
    my $id = Hearth::Login::App::_random(48);
    $store->create_session(session_id => $id, account_id => $a->{account_id}, days => $c->app->session_days, client => $c->tx->remote_address);
    $c->cookie($c->app->cookie_name => $id, { %{ $c->_cookie_opts }, expires => time + $c->app->session_days * 86400 });
    return $c->redirect_to($c->_safe_next($next));
}

sub logout ($c) {
    if (my $id = $c->cookie($c->app->cookie_name)) { eval { $c->app->store->delete_session($id) } }
    $c->cookie($c->app->cookie_name => '', { %{ $c->_cookie_opts }, expires => 1 });
    return $c->redirect_to('/login');
}

sub whoami ($c) {
    $c->res->headers->cache_control('no-store');
    my $s = $c->current or return $c->render(json => { error => 'not signed in' }, status => 401);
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

sub oauth_authorize ($c) {
    $c->res->headers->cache_control('no-store');
    my %p = map { $_ => ($c->param($_) // '') } qw(response_type client_id redirect_uri scope state);
    my $client = length $p{client_id} ? eval { $c->app->store->oauth_client($p{client_id}) } : undef;
    return $c->render(text => "Unknown OAuth client.\n", status => 400) unless $client;
    return $c->render(text => "The redirect URI is not the one registered for this client.\n", status => 400) unless $p{redirect_uri} eq $client->{redirect_uri};
    return $c->_oauth_redirect($p{redirect_uri}, error => 'unsupported_response_type', state => $p{state}) unless $p{response_type} eq 'code';
    my $s = $c->current or return $c->redirect_to('/login?next=' . Mojo::Util::url_escape($c->req->url->to_string));
    my $code = Hearth::Login::App::_random(48);
    $c->app->store->create_oauth_code(code => $code, client_id => $client->{client_id}, session_id => $s->{session_id}, account_id => $s->{account_id}, redirect_uri => $p{redirect_uri}, minutes => 5);
    return $c->_oauth_redirect($p{redirect_uri}, code => $code, state => $p{state});
}

sub _oauth_client_auth ($c) {
    my ($id, $secret) = ($c->param('client_id'), $c->param('client_secret'));
    if ((my $auth = $c->req->headers->authorization // '') =~ /^Basic\s+(\S+)/) { ($id, $secret) = split /:/, Mojo::Util::b64_decode($1), 2 }
    return (defined $id && length $id) ? eval { $c->app->store->oauth_client_ok($id, $secret) } : undef;
}

sub oauth_token ($c) {
    $c->res->headers->cache_control('no-store');
    my $store = $c->app->store;
    my $client = $c->_oauth_client_auth or return $c->render(json => { error => 'invalid_client' }, status => 401);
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
    # a site for one role asks for it (?role=admin, from the web feature's role => on the site): 403 keeps the door
    # shut without sending the account to sign in again (it is signed in; it is just not that)
    if (my $need = $c->param('role')) { return $c->render(json => { error => "needs the $need role" }, status => 403) unless grep { $_ eq $need } split /,/, ($s->{roles} // '') }
    my $h = $c->res->headers;
    $h->header('X-Hearth-Account' => $s->{account_id});
    $h->header('X-Hearth-Email' => $s->{email});
    $h->header('X-Hearth-Roles' => $s->{roles} // '');
    $h->header('X-Remote-User' => lc $s->{email});      # one spelling for the stock apps behind it (Radicale's folder is named by it)
    $c->render(json => { account_id => $s->{account_id}, email => $s->{email}, display_name => $s->{display_name},
                         roles => [ grep { length } split /,/, $s->{roles} // '' ], via => ($s->{basic} ? 'basic' : 'session') });
}

sub basic_session ($c, $email, $pw) {
    my $store = $c->app->store;
    my $client = $c->tx->remote_address;
    my $fails = eval { $store->recent_failures($email, $client, 15) } // 0;
    if ($fails >= $c->app->max_failures) {
        eval { $store->login_throttled($email, $client) };
        $c->res->headers->header('Retry-After' => 900);
        $c->render(json => { error => 'too many failed sign-ins; wait 15 minutes' }, status => 429);
        return undef;
    }
    my $a = $email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/ ? eval { $store->find($email) } : undef;
    return $c->_basic_fail($email, $client) unless $a && $a->{status} eq 'active';
    my $cache = $c->app->{basic_cache} //= {};
    my $key = Mojo::Util::sha1_sum(lc($a->{email}) . "\0" . $pw);
    my $now = time;
    my $ok = ($cache->{$key} && $cache->{$key}{until} > $now && $cache->{$key}{account_id} == $a->{account_id}) ? 1
           : Hearth::Identity::Password::verify($pw, $store->password_hash($a->{account_id}));
    return $c->_basic_fail($email, $client) unless $ok;
    unless ($cache->{$key} && $cache->{$key}{until} > $now) {
        delete @$cache{ grep { $cache->{$_}{until} <= $now } keys %$cache } if keys %$cache > 500;
        $cache->{$key} = { account_id => $a->{account_id}, until => $now + 600 };
        eval { $store->basic_ok($a->{account_id}, $client) };
    }
    return { account_id => $a->{account_id}, email => $a->{email}, display_name => $a->{display_name}, status => $a->{status},
             roles => join(',', eval { $store->roles_of($a->{account_id}) }), basic => 1 };
}
sub _basic_fail ($c, $email, $client) { eval { $c->app->store->login_failed($email, $client) }; return undef }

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

# Only go where we are told if it stays home: a relative path, or a URL under base_domain.
sub _safe_next ($c, $next) {
    return '/' unless defined $next && length $next;
    return $next if $next =~ m{^/(?!/)};
    if ($next =~ m{^https?://([^/]+)}) {
        my $h = lc $1;
        $h =~ s/:\d+$//;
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
.item .limits{flex:1 1 100%;display:flex;flex-wrap:wrap;gap:var(--space-2) var(--space-6);font-size:var(--app-sm);color:var(--text-secondary)}
.item .limits form.limit{display:flex;flex-wrap:wrap;align-items:center;gap:var(--space-2)}.item .limits .limit__words{min-width:14rem}.item .limits .form-input{width:12rem;min-height:32px;padding:2px 8px}
.item .limits form.limit--over .limit__words{color:var(--error);font-weight:var(--weight-semibold)}.item.over .addr{color:var(--error)}
.sessions{list-style:none;color:var(--text-secondary);font-size:var(--app-sm)}.sessions li{padding:var(--space-2) 0;border-top:1px solid var(--border);overflow-wrap:anywhere}.sessions li:first-child{border-top:none;padding-top:0}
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
</style></head><body class="app">
<%= theme_header app => (stash('app_name') // 'Sign in'), email => (stash('menu_email') // ''), home => '/', links => (stash('links') // []) %>
<div class="app__body"><main class="app__main"><%= content %></main></div>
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
</script>
</body></html>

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
<p class="lead"><%= $t->{kind} eq 'invite' ? "Set the password for $t->{email}." : "For $t->{email}. Every signed-in session ends when it is set." %></p>
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
<form method="post" action="/reset/<%= param('token') %>" class="panel"><div class="panel__body">
  <div class="form-row"><label class="form-label" for="password">Password <small>(10 characters or more)</small></label>
  <input class="form-input" id="password" name="password" type="password" autocomplete="new-password" required minlength="10" autofocus></div>
  <div class="form-row"><label class="form-label" for="password2">Password, again</label>
  <input class="form-input" id="password2" name="password2" type="password" autocomplete="new-password" required minlength="10"></div>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Set password</button></div>
</div></form>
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

@@ account.html.ep
%# The account page in blocks (<details>): Your addresses, Blocked addresses, Your domains, Block an address, The footer
%# link in your mail -- each open when it has a few rows, closed with "Show all N" past that; the two lists carry a
%# filter box. Password and Sessions are plain panels. Stash from account(): delivering, blocked, domains, own_domain,
%# blocklink, sessions.
% layout 'hearth', title => 'Your account', app_name => 'Account', menu_email => $s->{email}, links => (Hearth::Login::App::Controller::Main::is_admin($s) ? [ { href => '/admin', label => 'Accounts (admin)' } ] : []);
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
<p class="lead"><strong><%= $s->{display_name} // $s->{email} %></strong> &lt;<%= $s->{email} %>&gt;<br>
<small>roles: <%= $s->{roles} || 'none' %> · this session until <%= substr("$s->{expires_at}", 0, 16) %></small></p>

<details class="panel block" id="addresses"<%== @$delivering > $few ? '' : ' open' %>>
<summary><h2 class="panel__title">Your addresses <small>(<%= $fmt->(scalar @$delivering) %>)</small></h2><%= $more->(scalar @$delivering) %></summary>
<div class="panel__body">
% if ($own_domain) {
<p>Every address at <strong>@<%= $own_domain %></strong> is yours and lands in your mailbox -- there is nothing to set up. Give each party an address of its own, say <code>shop@<%= $own_domain %></code> to the shop, and when one starts bringing mail you do not want, block it here (or with the link in the mail): mail to it is refused from then on, every other address keeps working. You can also write <em>from</em> such an address (in webmail, an identity under Settings; in any other client, the From address), so the other side only ever sees it.</p>
% } else {
<p>Your address is not under one of this suite's mail domains, so no domain of your own is served here.</p>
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
<p class="text-muted">None: your address is not under one of this suite's mail domains, and no catch-all points at you.</p>
% }
</div></details>

<details class="panel block" id="block-one" open>
<summary><h2 class="panel__title">Block an address</h2><%= $more->(0) %></summary>
<div class="panel__body">
<form method="post" action="/account/block">
  <div class="form-row"><label class="form-label" for="address">An address of yours that is not listed yet</label>
  <input class="form-input" id="address" name="address" type="text" placeholder="<%= $own_domain ? "shop\@$own_domain" : 'name@domain' %>" required></div>
  <div class="form-actions"><button type="submit" class="btn btn-danger">Block</button></div>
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

<section class="panel"><div class="panel__head"><h2 class="panel__title">Password</h2></div><div class="panel__body">
<form method="post" action="/account/password">
  <div class="form-row"><label class="form-label" for="current">Current password</label>
  <input class="form-input" id="current" name="current" type="password" autocomplete="current-password" required></div>
  <div class="form-row"><label class="form-label" for="password">New password <small>(10 characters or more)</small></label>
  <input class="form-input" id="password" name="password" type="password" autocomplete="new-password" required minlength="10"></div>
  <div class="form-row"><label class="form-label" for="password2">New password, again</label>
  <input class="form-input" id="password2" name="password2" type="password" autocomplete="new-password" required minlength="10"></div>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Change password</button></div>
</form>
</div></section>

<section class="panel"><div class="panel__head"><h2 class="panel__title">Sessions <small>(<%= scalar @$sessions %>)</small></h2></div><div class="panel__body">
<ul class="sessions">
% for my $x (@$sessions) {
<li><%= $x->{session_id} eq $s->{session_id} ? 'this one' : 'another' %> · from <%= $x->{client} // '?' %> · last seen <%= substr("$x->{last_seen_at}", 0, 16) %> · until <%= substr("$x->{expires_at}", 0, 16) %></li>
% }
</ul>
% if (@$sessions > 1) {
<div class="form-actions"><form method="post" action="/account/sessions/clear"><button type="submit" class="btn">Sign out everywhere else</button></form></div>
% }
</div></section>
</div>

@@ admin.html.ep
% layout 'hearth', title => 'Admin', app_name => 'Admin', menu_email => $s->{email}, links => [ { href => '/admin/fleet', label => 'Fleet' } ];
<div class="wide">
<h1>Admin</h1>
<p class="lead">Signed in as <%= $s->{email} %> · <a href="/account">Your account</a> · <a href="/admin/fleet">The fleet</a></p>
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }
% if ($notice) {
<p class="banner banner--ok notice"><%= $notice %></p>
% }
%= include 'fleet_grid', compact => 1
<section class="panel" id="accounts"><div class="panel__head"><h2 class="panel__title">Every account <small>(<%= scalar @$accounts %>)</small></h2></div><div class="panel__body">
% my @lf = grep { $limits->{$_} } Hearth::Quotas::features();
<p class="limits-default" id="limits">
% if (@lf) {
Limits for everyone:
%   for my $f (@lf) {
  <span><%= $f eq 'mail' ? 'mailboxes' : 'drive folders' %> <strong><%= defined $limits->{$f}{default_mb} ? Hearth::Util::size_text($limits->{$f}{default_mb}) : 'not recorded yet' %></strong></span>
%   }
<small>(<code>features.mail.quota</code> / <code>features.drive.quota</code> on the nodes that run them<%= (grep { !defined $limits->{$_}{default_mb} } @lf) ? '; a node records its default at hearth apply' : '' %>; an account's own limit below overrides it).</small>
% } else {
No mailbox or drive limits to show: neither feature has its tables in this suite's database.
% }
% for my $f (grep { !$limits->{$_} } Hearth::Quotas::features()) {
  <small>No <%= $f %> feature in this suite.</small>
% }
</p>
<div class="rows">
% for my $a (@$accounts) {
%   my @over = grep { $limits->{$_} && $limits->{$_}{rows}{ $a->{account_id} } && $limits->{$_}{rows}{ $a->{account_id} }{over} } @lf;
  <div class="item <%= $a->{status} %><%= @over ? ' over' : '' %>"><div class="who"><span class="addr"><%= $a->{email} %></span><small><%= $a->{display_name} // '' %> · <%= $a->{status} %> · <%= $a->{roles} || 'no roles' %> · since <%= substr($a->{created_at} // '', 0, 10) %></small></div>
% if ($a->{status} ne 'deleted' && @lf) {
      <div class="limits">
%   for my $f (@lf) {
%     my $row = $limits->{$f}{rows}{ $a->{account_id} };
        <form method="post" action="/admin/accounts/limit" class="limit<%= $row && $row->{over} ? ' limit--over' : '' %>"><input type="hidden" name="email" value="<%= $a->{email} %>"><input type="hidden" name="feature" value="<%= $f %>"><span class="limit__words"><%= $f eq 'mail' ? 'mailbox' : 'drive' %> <%= Hearth::Login::App::Controller::Main::limit_words($row, $limits->{$f}{default_mb}) %><%= $row && defined $row->{quota_mb} ? ' (own limit)' : '' %></span><input class="form-input" name="size" placeholder="500M, 2G, 1T or default" pattern="\s*(\d+(\.\d+)?\s*([kKmMgGtTpPeE]i?[bB]?|[bB])?|default|unlimited)\s*" aria-label="<%= $f eq 'mail' ? 'Mailbox' : 'Drive' %> limit for <%= $a->{email} %>" required><button type="submit" class="btn btn-sm">set</button></form>
%   }
      </div>
% }
% if ($a->{status} ne 'deleted') {
      <div class="acts">
%   if ($a->{account_id} != $s->{account_id}) {
        <form method="post" action="/admin/accounts/status"><input type="hidden" name="email" value="<%= $a->{email} %>"><input type="hidden" name="status" value="<%= $a->{status} eq 'active' ? 'disabled' : 'active' %>"><button type="submit" class="btn btn-sm"><%= $a->{status} eq 'active' ? 'disable' : 'enable' %></button></form>
%     my $has_admin = grep { $_ eq 'admin' } split /,/, ($a->{roles} // '');
        <form method="post" action="/admin/accounts/role"><input type="hidden" name="email" value="<%= $a->{email} %>"><input type="hidden" name="role" value="admin"><input type="hidden" name="action" value="<%= $has_admin ? 'revoke' : 'grant' %>"><button type="submit" class="btn btn-sm"><%= $has_admin ? 'revoke admin' : 'make admin' %></button></form>
%   }
        <form method="post" action="/admin/accounts/password" class="pw"><input type="hidden" name="email" value="<%= $a->{email} %>"><input class="form-input" name="password" type="password" placeholder="new password" minlength="10" required autocomplete="new-password" aria-label="New password for <%= $a->{email} %>"><button type="submit" class="btn btn-sm">set</button></form>
        <form method="post" action="/admin/accounts/link"><input type="hidden" name="email" value="<%= $a->{email} %>"><input type="hidden" name="how" value="mail"><button type="submit" class="btn btn-sm">mail a reset link</button></form>
        <form method="post" action="/admin/accounts/link"><input type="hidden" name="email" value="<%= $a->{email} %>"><input type="hidden" name="how" value="show"><button type="submit" class="btn btn-sm">show a reset link</button></form>
      </div>
% }
  </div>
% }
</div>
</div></section>

<section class="panel"><div class="panel__head"><h2 class="panel__title">Add an account</h2></div><div class="panel__body">
<form method="post" action="/admin/accounts">
  <div class="form-row"><label class="form-label" for="email">Email</label>
  <input class="form-input" id="email" name="email" type="email" required></div>
  <div class="form-row"><label class="form-label" for="name">Name <small>(optional)</small></label>
  <input class="form-input" id="name" name="name" type="text"></div>
  <div class="form-row"><label class="form-label" for="password">Password <small>(10 characters or more; they can change it on their account page)</small></label>
  <input class="form-input" id="password" name="password" type="password" minlength="10" required autocomplete="new-password"></div>
  <label class="check"><input type="checkbox" name="admin" value="1"> admin role</label>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Add account</button></div>
</form>
</div></section>

<section class="panel"><div class="panel__head"><h2 class="panel__title">Invite someone</h2></div><div class="panel__body">
<p>An account without a password; they set one through a link that works once, for <%= app->invite_days %> days.</p>
<form method="post" action="/admin/accounts/invite">
  <div class="form-row"><label class="form-label" for="iemail">Email</label>
  <input class="form-input" id="iemail" name="email" type="email" required></div>
  <div class="form-row"><label class="form-label" for="iname">Name <small>(optional)</small></label>
  <input class="form-input" id="iname" name="name" type="text"></div>
  <label class="check"><input type="checkbox" name="admin" value="1"> admin role</label><br>
  <label class="check"><input type="radio" name="how" value="mail" checked> mail the invitation to them</label>
  <label class="check"><input type="radio" name="how" value="show"> show me the link to hand over</label>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Invite</button></div>
</form>
</div></section>
<p class="form-hint">Removing an account for good is a command, not a click: <code>sudo hearth account deprovision &lt;email&gt; [--purge]</code>.</p>
</div>

@@ admin_fleet.html.ep
% layout 'hearth', title => 'Fleet', app_name => 'Admin', menu_email => $s->{email}, links => [ { href => '/admin', label => 'Accounts' } ];
<div class="wide">
<h1>The fleet</h1>
<p class="lead">Every node of the fleet, and every feature on it: whether the node answers, and whether each feature runs and is well. Refreshed every minute by <code>hearth-fleet-refresh.timer</code> on a master of the suite and read here from the suite's database; this page repaints itself every 30 seconds.</p>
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
<span class="fleet__age<%= $stale ? ' is-stale' : '' %>" title="<%= ($ov->{source} // 'file') eq 'database' ? "read from the suite's database" : 'read from the file on this node' %>"><%= $by ? "from $by, " : 'updated ' %><%= Hearth::Fleet::Overview::ago($age) %></span>
% }
</div>
<div class="panel__body">
% if (!$ov) {
<p class="banner banner--info">No fleet overview yet: no master of this suite has refreshed it. A master &mdash; a node with a key from <code>sudo hearth fleet key</code> and <code>fleet.nodes</code> in its config &mdash; keeps it every minute with <code>hearth-fleet-refresh.timer</code> in the suite's database, and every login node shows it from there.</p>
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
