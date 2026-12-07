package Hearth::Login::App;
use Mojo::Base 'Mojolicious', -signatures;
use Hearth;
use Hearth::Config;
use Hearth::DB::Client;
use Hearth::Identity::Store;
use Hearth::Identity::Password;

# The login service: sign in with a suite account, get a session cookie that
# every site under base_domain can see. Runs as hearth-login behind nginx
# (login.<base_domain>, the web feature's reverse proxy).
#
#   GET  /healthz   {"ok":true,"hearthd":"0.6.0","db":"ok"}
#   GET  /login     the form (?next=/where/to/go, same base_domain only)
#   POST /login     email + password -> session cookie, 302 to next
#   GET  /whoami    the signed-in account as JSON (cookie or Authorization: Bearer), 401 otherwise
#   GET  /logout    end the session
#   GET  /          who is signed in, or the form

has hearth       => sub ($self) { Hearth::Config->new->load };
has store        => sub ($self) { Hearth::Identity::Store->new(dbh => Hearth::DB::Client->connect($self->hearth)) };
has base_domain  => sub ($self) { $self->hearth->{base_domain} };
has session_days => sub ($self) { my $f = $self->hearth->{features}{login}; (ref $f eq 'HASH' ? $f->{session_days} : undef) // 30 };
has cookie_name  => 'hearth_session';

sub startup ($self) {
    $self->secrets([ _random(32) ]);          # only for Mojolicious' own flash/CSRF cookie; sessions live in the database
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
    my $r = $self->routes;
    $r->get('/healthz')->to('main#healthz');
    $r->get('/')->to('main#index');
    $r->get('/login')->to('main#form');
    $r->post('/login')->to('main#login');
    $r->any([qw(GET POST)] => '/logout')->to('main#logout');
    $r->get('/whoami')->to('main#whoami');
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
use Hearth;
use Hearth::Identity::Password;

sub healthz ($c) {
    my $db = eval { $c->app->store->count_sessions; 'ok' } // 'error';
    $c->res->headers->cache_control('no-store');
    $c->render(json => { ok => ($db eq 'ok' ? \1 : \0), hearthd => $Hearth::VERSION, db => $db }, status => ($db eq 'ok' ? 200 : 503));
}

sub index ($c) {
    my $s = $c->current or return $c->redirect_to('/login');
    $c->render('index', s => $s);
}

sub form ($c) {
    $c->stash(error => undef, email => '', next => $c->param('next') // '');
    $c->render('form');
}

sub login ($c) {
    my $email = $c->param('email') // '';
    my $pw    = $c->param('password') // '';
    my $next  = $c->param('next') // '';
    my $store = $c->app->store;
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
    # headers too: nginx's auth_request hands them to the protected app
    my $h = $c->res->headers;
    $h->header('X-Hearth-Account' => $s->{account_id});
    $h->header('X-Hearth-Email' => $s->{email});
    $h->header('X-Hearth-Roles' => $s->{roles} // '');
    $c->render(json => { account_id => $s->{account_id}, email => $s->{email}, display_name => $s->{display_name},
                         roles => [ grep { length } split /,/, $s->{roles} // '' ], expires_at => "$s->{expires_at}" });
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
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title><%= title %> · <%= app->base_domain %></title>
<style>
body{font:17px/1.5 system-ui,sans-serif;max-width:26em;margin:10vh auto;padding:0 1em;color:#222}
h1{font-weight:600;font-size:1.4em}label{display:block;margin:.8em 0 .2em}
input{font:inherit;width:100%;padding:.5em;border:1px solid #bbb;border-radius:4px;box-sizing:border-box}
button{font:inherit;margin-top:1em;padding:.6em 1.2em;border:0;border-radius:4px;background:#333;color:#fff;cursor:pointer}
.error{background:#fde8e8;border:1px solid #f5b5b5;padding:.6em .8em;border-radius:4px}small{color:#666}
</style></head><body>
<%= content %>
<p><small><%= app->base_domain %> · signed in with Hearth</small></p>
</body></html>

@@ form.html.ep
% layout 'hearth', title => 'Sign in';
<h1>Sign in to <%= app->base_domain %></h1>
% if ($error) {
<p class="error"><%= $error %></p>
% }
<form method="post" action="/login">
  <input type="hidden" name="next" value="<%= $next %>">
  <label for="email">Email</label>
  <input id="email" name="email" type="email" autocomplete="username" required autofocus value="<%= $email %>">
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required>
  <button type="submit">Sign in</button>
</form>

@@ index.html.ep
% layout 'hearth', title => 'Signed in';
<h1>Signed in</h1>
<p><strong><%= $s->{display_name} // $s->{email} %></strong> &lt;<%= $s->{email} %>&gt;<br>
roles: <%= $s->{roles} || 'none' %> · session until <%= $s->{expires_at} %></p>
<form method="post" action="/logout"><button type="submit">Sign out</button></form>
