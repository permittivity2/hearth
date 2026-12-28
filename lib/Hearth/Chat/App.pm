package Hearth::Chat::App;
use Mojo::Base 'Hearth::App', -signatures;
use Hearth;

# The chat page: for now a placeholder in the suite's look, behind the login (chat.<base_domain>,
# a web site with auth); reads the session cookie itself and sends strangers to sign in.
#
#   GET /          the page: "Coming end of Q1 2027 or before"
#   GET /healthz   {"ok":true,"hearthd":"...","db":"ok"}

use constant SOON => 'Coming end of Q1 2027 or before';

sub startup ($self) {
    $self->hearth_startup(__PACKAGE__);
    my $r = $self->routes;
    $r->get('/healthz')->to('main#healthz');
    my $me = $r->under('/')->to('main#signed_in');
    $me->get('/')->to('main#index');
    return;
}

package Hearth::Chat::App::Controller::Main;
use Mojo::Base 'Hearth::App::Controller', -signatures;

sub healthz ($c) { return $c->health(1) }
sub index ($c) { return $c->render('index', soon => Hearth::Chat::App::SOON) }

package Hearth::Chat::App;   # the templates below belong to the app class, not the controller

1;

__DATA__

@@ index.html.ep
<!doctype html>
<html lang="en"><head><%= theme_head('Chat') %>
<style>.soon{max-width:40rem;margin:var(--space-6) auto;text-align:center;color:var(--text-secondary);font-size:var(--app-md)}</style>
</head><body class="app">
% my $me = current();
<%= theme_header app => 'Chat', email => ($me ? $me->{email} // '' : ''), home => '/' %>
<div class="app__body"><main class="app__main">
<p class="soon"><%= $soon %></p>
</main></div>
<%= theme_footer %>
</body></html>
