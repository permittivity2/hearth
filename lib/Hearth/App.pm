package Hearth::App;
use Mojo::Base 'Mojolicious', -signatures;
use Hearth;
use Hearth::Config;
use Hearth::Theme;
use Hearth::DB::Client;
use Hearth::Identity::Store;
use Hearth::Identity::Standing;
use Hearth::Util qw(bool size_text);
use Hearth::App::Metrics ();

# The shared half of Hearth's web apps (notes, drive, search): the hearth
# config, the session (the login's cookie, looked up in identity.sessions),
# stores on one database handle that is checked before use, the helpers the
# templates share, and the controller base with the two guards every page has.
#
#   package Hearth::Notes::App;
#   use Mojo::Base 'Hearth::App', -signatures;
#   sub startup ($self) { $self->hearth_startup(__PACKAGE__); my $r = $self->routes; ... }
#
#   package Hearth::Notes::App::Controller::Main;
#   use Mojo::Base 'Hearth::App::Controller', -signatures;
#   ... $r->under('/')->to('main#signed_in'), ->to('main#same_origin')

has cookie_name => 'hearth_session';
has config_ttl  => 0;      # seconds a loaded config is kept; 0: for the life of the process (hearth apply restarts a daemon that must see a change)

# the hearth config: loaded once (or every config_ttl seconds); a test pins one with ->hearth({...})
sub hearth ($self, @set) {
    if (@set) { $self->{hearth} = $set[0]; $self->{hearth_pinned} = 1; return $self }
    return $self->{hearth} if $self->{hearth} && ($self->{hearth_pinned} || !$self->config_ttl || ($self->{hearth_at} // 0) > time - $self->config_ttl);
    $self->{hearth} = Hearth::Config->new->load;
    $self->{hearth_at} = time;
    return $self->{hearth};
}
sub base_domain ($self) { return $self->hearth->{base_domain} }
sub feature ($self, $name) { my $f = $self->hearth->{features}{$name}; return ref $f eq 'HASH' ? $f : {} }
sub on ($self, $name) { my $f = $self->hearth->{features}{$name}; return ref $f eq 'HASH' && bool($f->{enabled}) ? $f : undef }

# a store (Hearth::Identity::Store, Hearth::Notes::Store ...) on one database handle shared by
# every store of the app and checked before use: a restart of postgres must not leave the daemon
# answering 503 until someone restarts it. A test sets a fake with ->store_for('identity', $fake).
sub identity ($self, @set) { return $self->store_for('identity', 'Hearth::Identity::Store', @set) }
sub store_for ($self, $key, $class = undef, @set) {
    my $stores = $self->{stores} //= {};
    if (@set) { $stores->{$key} = $set[0]; return $self }
    if (my $s = $stores->{$key}) {
        return $s unless $s->can('dbh') && $s->dbh && $s->dbh->can('ping');     # a fake store in tests
        return $s if eval { $s->dbh->ping };
        %$stores = ();                                                           # one handle under all: remake them all
    }
    my ($other) = grep { $_->can('dbh') && $_->dbh } values %$stores;
    my $dbh = $other ? $other->dbh : Hearth::DB::Client->connect($self->hearth);
    return $stores->{$key} = $class->new(dbh => $dbh);
}

# what every app's startup does: secrets for Mojolicious' own flash cookie (sessions live in the
# database), production mode, the templates of the subclass, the shared helpers
sub hearth_startup ($self, $class) {
    $self->secrets([ random_string(32) ]);
    $self->mode('production') unless $ENV{MOJO_MODE};
    push @{ $self->renderer->classes }, $class;
    # /metrics (Hearth::App::Metrics), first so no guard of the app's own is in its way; the app's name
    # is the class's middle word (Hearth::Notes::App -> notes)
    Hearth::App::Metrics::install($self, app => lc(($class =~ /^Hearth::([A-Za-z]+)/)[0] // 'hearth'));
    $self->hook(before_server_start => sub ($server, $app) { require Hearth::Util; Hearth::Util::close_listeners_on_exec($server) });   # the listening sockets close on exec
    # who this is: the login's cookie, or `Authorization: Bearer <...>` -- a session id first (as a page's script sends it),
    # else an API token (docs/api.md): a sign-in, personal or admin token of the suite's API is good at every app, so a
    # script downloads a file from the drive with its token, and the API's relay reaches the app through its own site
    $self->helper(current => sub ($c) {
        return $c->stash->{current} if exists $c->stash->{current};
        my $id = $c->cookie($self->cookie_name);
        my $bearer;
        if (!$id && (my $auth = $c->req->headers->authorization)) { ($bearer) = $auth =~ /^Bearer\s+([A-Za-z0-9]+)$/; $id = $bearer }
        my $s = ($id && $id =~ /^[A-Za-z0-9]{32,128}$/) ? eval { $self->identity->session($id) } : undef;
        eval { $self->identity->touch_session($id) } if $s;
        # a session that may only set up a second factor (identity 014, enrol_only) is nobody here: the app sends the person to
        # the login, which sends them to the account page's Security block -- the one place such a session may go
        $s = undef if $s && $s->{enrol_only};
        $s //= current_from_token($self->identity, $bearer) if defined $bearer;
        # a banned account (docs/invites.md) is nobody to the apps: they send it to the login, which shows it the page that says why
        $s = undef if $s && ($s->{standing} // '') eq 'banned';
        return $c->stash->{current} = $s;
    });
    # the login service's address, with the scheme this request came in on (behind nginx: X-Forwarded-Proto)
    $self->helper(login_base => sub ($c) { ($c->req->url->to_abs->scheme // 'http') . '://login.' . $self->base_domain });
    $self->helper(stamp => sub ($c, $t) { return stamp($t) });
    $self->helper(human_size => sub ($c, $n) { return human_size($n) });
    $self->helper(size_text => sub ($c, $mb) { return size_text($mb) });
    # the shared look: theme_head / theme_header / theme_footer in the templates, /_theme/<file> served
    # ...and the invite box in its header (docs/invites.md): the signed-in account's invites, from the suite's database
    Hearth::Theme::install($self, config => sub { $self->hearth }, invite => sub ($c) { my $s = $c->current; return ($s && !$s->{api_token}) ? $self->invite_bar($s->{account_id}) : undef });
    return $self;
}
# invites and standing (Hearth::Identity::Standing) on the app's one database handle; a test sets a fake with ->store_for('standing', ...)
sub standing ($self) {
    my $s = $self->store_for('standing', 'Hearth::Identity::Standing');
    $s->{cfg} = sub { $self->hearth } if ref $s eq 'Hearth::Identity::Standing';
    return $s;
}
# a share link of this account's is paused while its standing is limited or banned (docs/invites.md); a store that cannot
# say (a test's fake) pauses nothing
sub link_paused ($self, $account_id) {
    my $i = eval { $self->identity } or return 0;
    return 0 unless $i->can('standing_of');
    my $s = eval { $i->standing_of($account_id) } // 'good';
    return $s eq 'good' ? 0 : 1;
}
# the page header's invite facts, or undef (nobody signed in, a database before identity 015, a fake store without it)
# (a test's fake identity store has no handle: nothing is asked then)
sub invite_bar ($self, $id) {
    my $i = eval { $self->identity };
    return undef unless $i && $i->can('dbh') && ref $i->dbh && eval { $i->dbh->isa('DBI::db') };
    my $s = eval { $self->standing } or return undef;
    return $s->can('invite_bar') ? scalar eval { $s->invite_bar($id) } : undef;
}

# a timestamp for a page: an epoch, or the database's text cut to the minute
sub stamp ($t) {
    return '' unless defined $t;
    return substr("$t", 0, 16) if $t =~ /^\d{4}-/;
    my @t = localtime $t;
    return sprintf('%04d-%02d-%02d %02d:%02d', $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1]);
}
sub human_size ($n) {
    return '' unless defined $n;
    return sprintf('%.1f GB', $n / 1073741824) if $n >= 1073741824;
    return sprintf('%.1f MB', $n / 1048576) if $n >= 1048576;
    return sprintf('%.0f KB', $n / 1024) if $n >= 1024;
    return "$n B";
}
# An API token as the apps see its holder: the same hash a session row gives (account_id, email, display_name,
# status, roles as the comma-joined string, session_id -- undef for a personal token, expires_at: the token's),
# plus api_token => 1, kind (session|personal|admin), scope (read|write|admin) and token_name. The store's
# api_token_resolve checks the token (an unknown, expired or revoked one, or a suspended account: undef) and
# touches last_used_at; a store without that function (a fake in a test) resolves nothing.
sub current_from_token ($store, $raw) {
    return undef unless defined $raw && $raw =~ /^[A-Za-z0-9]{32,128}$/ && $store && $store->can('api_token_resolve');
    my $t = eval { $store->api_token_resolve($raw) };
    return undef unless ref $t eq 'HASH' && defined $t->{account_id};
    my $roles = ref $t->{roles} eq 'ARRAY' ? join(',', @{ $t->{roles} }) : ($t->{roles} // '');
    return { account_id => $t->{account_id}, email => $t->{email}, display_name => $t->{display_name}, status => $t->{status}, roles => $roles,
             session_id => $t->{session_id}, expires_at => $t->{expires_at}, standing => $t->{standing}, standing_reason => $t->{standing_reason}, api_token => 1, kind => $t->{kind}, scope => ($t->{scope} // 'write'), token_name => $t->{name} };
}
# a `read` token may only read: true for one on a request that is not a GET or a HEAD (the guards answer 403)
sub token_may_only_read ($c, $cur = $c->current) {
    return ($cur && $cur->{api_token} && ($cur->{scope} // '') eq 'read' && $c->req->method !~ /^(?:GET|HEAD)$/) ? 1 : 0;
}
use constant READ_ONLY_TOKEN => 'this token may only read';

sub random_string ($n) {
    my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9);
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, $n or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $c[ ord($_) % @c ] } split //, $bytes;
}

package Hearth::App::Controller;
use Mojo::Base 'Mojolicious::Controller', -signatures;
use Mojo::Util ();
use Hearth;

# an API route of an app: /api/... (notes, drive, search, contacts), or /app/api/... (the calendar's web view lives under /app/)
sub is_api ($c) { return $c->req->url->path->to_string =~ m{^(?:/app)?/api(?:/|$)} ? 1 : 0 }

# under('/'): a session, or off to the login (and back here afterwards); the API gets a 401. An API token of scope
# read on anything but a GET or HEAD: 403 JSON (docs/api.md "Scopes"), whatever the route
sub signed_in ($c) {
    $c->res->headers->cache_control('no-store');
    if (my $cur = $c->current) {
        return 1 unless Hearth::App::token_may_only_read($c, $cur);
        $c->render(json => { error => Hearth::App::READ_ONLY_TOKEN }, status => 403);
        return undef;
    }
    return $c->render(json => { error => 'not signed in' }, status => 401) && undef if $c->is_api;
    $c->redirect_to($c->login_base . '/login?next=' . Mojo::Util::url_escape($c->req->url->to_abs->to_string));
    return undef;
}

# a POST must come from a page under base_domain (on top of the SameSite cookie) -- or
# carry a bearer token (no browser, no CSRF)
sub same_origin ($c) {
    return 1 if ($c->req->headers->authorization // '') =~ /^Bearer\s/;
    my $src = $c->req->headers->origin // $c->req->headers->referrer // '';
    my ($host) = $src =~ m{^https?://([^/:]+)} ? lc $1 : ('');
    my $bd = $c->app->base_domain;
    return 1 if length $host && ($host eq $bd || $host =~ /\.\Q$bd\E$/ || $host eq lc($c->req->url->to_abs->host // ''));
    return $c->render(json => { error => "this request did not come from a page of $bd" }, status => 403) && undef if $c->is_api;
    $c->render(text => "This request did not come from a page of $bd.\n", status => 403);
    return undef;
}

# /healthz: the database (identity) and whatever else the app adds: ($ok, %fields)
sub health ($c, $ok = 1, %more) {
    my $db = eval { $c->app->identity->count_sessions; 'ok' } // 'error';
    $ok &&= $db eq 'ok';
    $c->res->headers->cache_control('no-store');
    return $c->render(json => { ok => ($ok ? \1 : \0), hearthd => $Hearth::VERSION, db => $db, %more }, status => ($ok ? 200 : 503));
}

1;
