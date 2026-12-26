package Hearth::AI::App;
use Mojo::Base 'Mojolicious', -signatures;
use Mojo::UserAgent;
use Mojo::Util qw(secure_compare);
use JSON::PP ();
use Time::HiRes ();
use Hearth;
use Hearth::Config;
use Hearth::DB::Client;
use Hearth::AI::Store;
use Hearth::Util qw(read_secret bool errmsg node_label slurp);

# hearth-ai: the ONE place in a suite that talks to Anthropic. Internal only: it listens on the node's
# fleet address over HTTPS with the node certificate (port 8475, features.ai), no public name. An app that
# wants a model's answer sends the Messages API request it would have sent to Anthropic to
#
#   POST /v1/messages     Authorization: Bearer <ai.token>
#                         X-Hearth-Client: <who: search, calendar ...>      (required)
#                         X-Hearth-Consent: <the consent tag>               (required, [A-Za-z0-9._:-]{1,120})
#                         X-Hearth-Account: <opaque key>                    (optional: per-account totals)
#   GET  /v1/usage        today and the last days, per client (?days=N, default 30)
#   GET  /v1/ping         { ok, client }
#   GET  /healthz         unsigned: { ok, hearthd, node, db }
#
# and gets Anthropic's answer back, status and bytes untouched. This service adds the API key (the suite
# secret ai.anthropic.key), pins the API version headers, holds each client to a daily budget, and records
# every call (client, model, tokens, cache reads, latency, status, the consent) in ai.requests -- so the key
# lives in one file, the spend is visible in one table, and a caller needs no credential of its own.
#
# WHY A BYTE-FOR-BYTE PASS-THROUGH: Anthropic's prompt caching is a byte-prefix match on the request.
# Re-encoding the caller's JSON here would reorder keys per process and silently turn every request into a
# cache write. The body is forwarded exactly as received; a decoded copy is read only for the usage row.
#
# CONSENT STAYS WITH THE APP. Each caller records its own informed consent (the wording, hashed) and names
# it in X-Hearth-Consent; a request without one is refused. This service logs the assertion; it never sees
# who the person is unless the caller sends an opaque X-Hearth-Account (a hash is enough).
#
# The upstream call is not blocking: a non-streaming answer that thinks for a minute sends nothing meanwhile
# (inactivity 180 s, request 180 s -- search found 40 s too short), and the other callers must not wait for it.
# No prompt, answer, token or key is ever logged.

use constant ANTHROPIC_URL => 'https://api.anthropic.com/v1/messages';
use constant API_VERSION   => '2026-10-21';
use constant BETA          => 'server-side-fallback-2026-07-01';
use constant IDENT         => 'hearth-ai';

has config_ttl => 60;      # a budget changed in the config is seen within a minute, without a restart
has 'upstream_ua';
has secrets_dir => sub { $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' };

# the hearth config: loaded every config_ttl seconds; a test pins one with ->hearth({...})
sub hearth ($self, @set) {
    if (@set) { $self->{hearth} = $set[0]; $self->{hearth_pinned} = 1; return $self }
    return $self->{hearth} if $self->{hearth} && ($self->{hearth_pinned} || ($self->{hearth_at} // 0) > time - $self->config_ttl);
    my $cfg = eval { Hearth::Config->new->load };
    if ($cfg) { $self->{hearth} = $cfg; $self->{hearth_at} = time }
    else { $self->log->error('config error: ' . errmsg($@)); $self->{hearth} //= { base_domain => 'example.com', features => {} } }
    return $self->{hearth};
}
sub fcfg ($self) { my $f = $self->hearth->{features}; my $a = ref $f eq 'HASH' ? $f->{ai} : undef; return ref $a eq 'HASH' ? $a : {} }
sub _num ($v, $default) { return (defined $v && !ref $v && $v =~ /\A\d+\z/) ? $v + 0 : $default }
sub budget ($self) {
    my $b = $self->fcfg->{budget};
    $b = {} unless ref $b eq 'HASH';
    return { requests => _num($b->{requests}, 2000), web_searches => _num($b->{web_searches}, 200) };
}
sub upstream ($self) { my $u = $self->fcfg->{upstream}; return (defined $u && !ref $u && length $u) ? $u : ANTHROPIC_URL }
sub node_name ($self, @set) {
    if (@set) { $self->{node_name} = $set[0]; return $self }
    return $self->{node_name} //= node_label(eval { slurp(($ENV{HEARTH_PROC} // '/proc') . '/sys/kernel/hostname') } // '') . '.' . lc($self->hearth->{base_domain} // 'example.com');
}

# ---- the secrets: read when they change on disk (hearth ai key needs no restart) ---------------------------

sub secret ($self, $name) {
    my $f = $self->secrets_dir . "/$name";
    my @st = stat $f or return undef;
    my $c = $self->{secret}{$name};
    return $c->[2] if $c && $c->[0] == $st[9] && $c->[1] == $st[7];
    my $v = eval { read_secret($f) };
    $self->log->warn("cannot read $f: " . errmsg($@) . ' (hearth apply makes it readable by the hearth group)') unless defined $v;
    $self->{secret}{$name} = [ $st[9], $st[7], $v ] if defined $v;
    return $v;
}

# ---- the accounting table: one handle, checked before use ------------------------------------------------

sub store ($self, @set) {
    if (@set) { $self->{store} = $set[0]; $self->{store_pinned} = 1; return $self }
    my $s = $self->{store};
    return $s if $s && ($self->{store_pinned} || eval { $s->ping });
    return $self->{store} = Hearth::AI::Store->new(dbh => Hearth::DB::Client->connect($self->hearth));
}

# ---- startup ----------------------------------------------------------------------------------------------

sub startup ($self) {
    $self->secrets([ Hearth::Util::random_token(32, 'alnum') ]);     # Mojolicious wants one; no cookie is ever set here
    $self->mode('production') unless $ENV{MOJO_MODE};
    my $f = $self->fcfg;
    my $timeout = _num($f->{timeout}, 180);
    $self->upstream_ua(Mojo::UserAgent->new->connect_timeout(10)->inactivity_timeout(_num($f->{inactivity_timeout}, $timeout))->request_timeout(_num($f->{request_timeout}, $timeout)));
    $self->max_request_size(_num($f->{max_body_mb}, 4) * 1024 * 1024);
    $self->hook(after_dispatch => sub ($c) { $c->res->headers->header('X-Hearth-Node' => $self->node_name); $c->res->headers->cache_control('no-store') });
    $self->hook(before_server_start => sub ($server, $app) { require Hearth::Util; Hearth::Util::close_listeners_on_exec($server) });   # the listening sockets close on exec

    # who is calling: the suite's token, or a 401 already rendered
    $self->helper(authed => sub ($c) {
        my $token = $self->secret('ai.token');
        unless (defined $token) { $c->render(json => { error => 'the AI service has no token yet (hearth apply makes one)' }, status => 503); return undef }
        my ($given) = ($c->req->headers->authorization // '') =~ /\ABearer\s+(\S+)\z/;
        return 1 if defined $given && secure_compare($given, $token);
        $c->render(json => { error => 'unknown token' }, status => 401);
        return undef;
    });
    $self->helper(client_name => sub ($c) {
        my $n = $c->req->headers->header('X-Hearth-Client');
        return (defined $n && $n =~ /\A[A-Za-z0-9._-]{1,40}\z/) ? $n : undef;
    });

    my $r = $self->routes;
    $r->get('/healthz')->to(cb => sub ($c) {
        my $db = eval { $self->store->ping; 'ok' } // 'error';
        $c->render(json => { ok => ($db eq 'ok' ? \1 : \0), hearthd => $Hearth::VERSION, node => $self->node_name, db => $db }, status => ($db eq 'ok' ? 200 : 503));
    });
    $r->post('/v1/messages')->to(cb => sub ($c) { $self->_messages($c) });
    $r->get('/v1/usage')->to(cb => sub ($c) { $self->_usage($c) });
    $r->get('/v1/ping')->to(cb => sub ($c) { $c->authed or return; $c->render(json => { ok => \1, client => $c->client_name }) });
    return;
}

# ---- POST /v1/messages: the pass-through ------------------------------------------------------------------

sub _messages ($self, $c) {
    $c->authed or return;
    my $client = $c->client_name
        or return $c->render(json => { error => 'X-Hearth-Client is required: the name this caller goes by (letters, digits . _ -)' }, status => 400);
    my $consent = $c->req->headers->header('X-Hearth-Consent') // '';
    return $c->render(json => { error => 'X-Hearth-Consent is required: name the consent this request is made under' }, status => 400)
        unless $consent =~ /\A[A-Za-z0-9._:-]{1,120}\z/;
    my $account = $c->req->headers->header('X-Hearth-Account');
    $account = undef unless defined $account && $account =~ /\A[A-Za-z0-9._@+-]{1,200}\z/;

    my $raw = $c->req->body;
    my $req = eval { JSON::PP->new->utf8->decode($raw) };
    return $c->render(json => { error => 'the body must be a JSON object (a Messages API request)' }, status => 400)
        unless ref $req eq 'HASH' && $req->{model} && ref $req->{messages} eq 'ARRAY';
    my $key = $self->secret('ai.anthropic.key');
    return $c->render(json => { error => 'no API key on the AI service (hearth ai key)' }, status => 503) unless defined $key && length $key;

    # The budget is read from the accounting table; a database blip must not stop an answer the caller can
    # still degrade without (it is logged instead).
    my $budget = $self->budget;
    my ($today, $searches) = eval { $self->store->today($client) };
    unless (defined $today) { $self->log->warn("could not read today's usage for $client (budget not enforced this call): " . errmsg($@)); ($today, $searches) = (0, 0) }
    if ($today >= $budget->{requests}) {
        $self->_record($client, $req, consent => $consent, account => $account, status => 429, error => 'daily budget', ms => 0);
        return $c->render(json => { error => "daily request budget reached for $client" }, status => 429);
    }
    # A request carrying a web-search tool is also held to the search budget: each search costs on its own,
    # whatever the token count.
    my $wants_search = grep { ref $_ eq 'HASH' && ($_->{type} // '') =~ /\Aweb_search/ } @{ ref $req->{tools} eq 'ARRAY' ? $req->{tools} : [] };
    if ($wants_search && $searches >= $budget->{web_searches}) {
        $self->_record($client, $req, consent => $consent, account => $account, status => 429, error => 'daily search budget', ms => 0);
        return $c->render(json => { error => "daily web-search budget reached for $client" }, status => 429);
    }

    $c->inactivity_timeout(_num($self->fcfg->{timeout}, 180) + 20);     # the connection waits on Anthropic in silence
    $c->render_later;
    my $t0 = [Time::HiRes::gettimeofday];
    $self->upstream_ua->post_p($self->upstream, {
        'x-api-key'         => $key,
        'anthropic-version' => API_VERSION,
        'anthropic-beta'    => BETA,
        'content-type'      => 'application/json',
        'accept-encoding'   => 'identity',
    }, $raw)->then(sub ($tx) {
        my $ms = int(1000 * Time::HiRes::tv_interval($t0));
        my $res = $tx->res;
        my $body = eval { $res->json } // {};
        $body = {} unless ref $body eq 'HASH';
        my $uerr = $body->{error};
        $self->_record($client, $req, consent => $consent, account => $account, status => $res->code, ms => $ms,
            usage => $body->{usage}, model_used => $body->{model},
            error => ($res->code >= 400 ? (ref $uerr eq 'HASH' ? ($uerr->{message} // $uerr->{type}) : (defined $uerr && !ref $uerr ? $uerr : 'HTTP ' . $res->code)) : undef));
        # Anthropic's answer, status and bytes as they came.
        $c->res->headers->content_type($res->headers->content_type // 'application/json');
        $c->res->headers->header('X-Hearth-AI-Latency-Ms' => $ms);
        $c->render(data => $res->body, status => $res->code);
    })->catch(sub ($err) {
        my $ms = int(1000 * Time::HiRes::tv_interval($t0));
        my $why = errmsg($err);
        $self->_record($client, $req, consent => $consent, account => $account, status => 0, error => $why, ms => $ms);
        $c->render(json => { error => "the AI service could not reach its upstream: $why", kind => 'transport' }, status => 502);
    });
    return;
}

sub _record ($self, $client, $req, %a) {
    my $u = ref $a{usage} eq 'HASH' ? $a{usage} : {};
    my $tool = ref $u->{server_tool_use} eq 'HASH' ? $u->{server_tool_use} : {};
    eval {
        $self->store->record(client => $client, consent => $a{consent}, account => $a{account}, model => $req->{model}, model_used => $a{model_used},
            status => $a{status}, error => $a{error}, latency_ms => $a{ms},
            input_tokens => $u->{input_tokens}, output_tokens => $u->{output_tokens},
            cache_read_tokens => $u->{cache_read_input_tokens}, cache_write_tokens => $u->{cache_creation_input_tokens},
            max_tokens => $req->{max_tokens}, web_searches => ($tool->{web_search_requests} // 0));
        1;
    } or $self->log->warn('could not record usage: ' . errmsg($@));
    return;
}

# ---- GET /v1/usage -----------------------------------------------------------------------------------------

sub _usage ($self, $c) {
    $c->authed or return;
    my $days = ($c->param('days') // '') =~ /\A(\d{1,3})\z/ && $1 > 0 ? $1 + 0 : 30;
    my $out = eval { { today => $self->store->totals(1), totals => $self->store->totals($days), rows => $self->store->usage($days) } };
    return $c->render(json => { error => 'cannot read the usage: ' . errmsg($@) }, status => 503) unless $out;
    return $c->render(json => { days => $days, budget => $self->budget, %$out });
}

1;
