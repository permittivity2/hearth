package Hearth::API::App;
use Mojo::Base 'Hearth::App', -signatures;
use Carp ();
use Mojo::File ();
use Hearth;
use Hearth::API::Auth;
use Hearth::API::Account;
use Hearth::API::Mail;
use Hearth::API::Drive;
use Hearth::API::Notes;
use Hearth::API::Calendar;
use Hearth::API::Contacts;
use Hearth::API::Search;
use Hearth::API::Billing;
use Hearth::API::Chat;
use Hearth::API::Devices;
use Hearth::API::AppPasswords;
use Hearth::API::Vault;
use Hearth::API::Admin;
use Hearth::API::Relay;
use Hearth::API::Reference ();
use Hearth::API::Abilities ();
use Hearth::API::MCP ();
use Hearth::Login::OAuth ();
use Hearth::App::Metrics ();
use Hearth::Util ();

# The public API, api.<base_domain> (docs/api.md): what a script, a phone, an AI client or another
# system does instead of a browser page. JSON only: every answer is JSON, every error is
# {"error": "plain words"} with the status that says what went wrong, the unknown path too. Runs as
# hearth-api behind nginx (the web feature's site api.<base_domain>, no auth_request: the daemon
# checks the token itself).
#
#   GET  /healthz            {"ok":true,"hearthd":"...","db":"ok","abilities":N}
#   GET  /api/v1             the index, behind the token like the reference (any scope; 401 without one): {"version":"v1",
#                            "hearthd":"...","abilities":[{id,title,method,path,who,scope,summary,params}]} -- what the token's
#                            account may use (no admin ability for a plain account); path as the reference shows it, a placeholder
#                            in braces (/api/v1/blocks/{address}); params [{name,in,required,about}], enough to build the call.
#                            hearth-cli reads it right after signing in and builds its command tree from it (index_record below).
#   *    /api/v1/...         the abilities: Hearth::API::Auth, ::Account, ::Mail, ::Drive, ::Notes, ::Calendar, ::Contacts, ::Search, ::Billing, ::Chat, ::Devices, ::AppPasswords
#                            and ::Admin register theirs at startup, in that order, from the records of Hearth::API::Abilities (the contract;
#                            the handlers are named after the ids); the mail ones speak IMAP and submission as the person
#                            (Hearth::Mail::Client); the drive, notes, calendar, contacts and search ones are relayed to the apps' own
#                            routes on a node that runs the feature (Hearth::API::Relay, `relay` below) with the caller's token
#   GET  /                   the reference, behind the same token as the API (any scope; 401 JSON without one) -- or, for a browser,
#                            behind the realm's session cookie (docs_current below): getting-started.md, /llms.txt, /reference.md,
#                            /reference.json, /<id>.md, /skill/SKILL.md -- the files `hearth api docs` writes under
#                            /var/lib/hearth/api/docs (Hearth::API::Reference), served as they are: the full set to an account
#                            with the admin role, the set under docs/user/ (no admin ability) to everyone else -- so a page lists
#                            what the asker may use, and nothing of the reference is public. A browser (Accept: text/html) gets the
#                            same reference as pages in the realm's look, rendered live from the records with the same role filter
#                            (Hearth::API::Reference's html_*): GET / and /reference the index (a table of contents by family, a
#                            search box, every ability with its four examples), /reference/<id> and /<id> one ability,
#                            /getting-started and /apps-and-ai-clients the pages rendered from their Markdown; a browser without
#                            a session is sent to the login and back. The HTML is never written to disk: Markdown is the source.
#   POST /mcp                the realm's MCP server for the token's account (Hearth::API::MCP; docs/api.md "Apps and AI clients"): one
#                            tool per ability the token may use, run in-process as the account; 401 with WWW-Authenticate: Bearer
#                            resource_metadata=... without a token, which is what sends an MCP client into the OAuth flow
#   GET  /.well-known/oauth-protected-resource[/mcp]   RFC 9728: who the authorization server is (https://login.<bd>) and the scopes
#   GET  /.well-known/oauth-authorization-server       the login's OAuth 2.1 metadata, served here too (Hearth::Login::OAuth::metadata)
#   GET  /.well-known/openid-configuration             the same document under the other name
#   POST /billing/stripe/webhook  Stripe's events for the billing feature (Hearth::API::Billing): no token, the signature on the raw body
#   anything else            404 {"error":"no such ability"}; a handler that dies answers 500 {"error":"something went wrong ..."}
#
# The token. A call carries `Authorization: Bearer <token>` and nothing else is read: no cookie, no
# ?token=, no HTTP Basic (the sign-in ability alone takes `Authorization: Basic base64(email:password)` in place of
# a body: Hearth::API::Auth). `api_current` resolves it once per request through the identity store
# (api_token_resolve: a sign-in token of the OAuth client hearth-api, a personal token, or the one-hour admin token
# the step-up mints) to { account_id, email, display_name, roles, status, kind => 'session'|'personal'|'admin', scope,
# name, ... } and keeps the answer in the stash. Scopes order read < write < admin; a token's scope must be at
# least the ability's. A sign-in token is write, an administrator's too; a personal token is read or write; only an
# admin token (kind admin, from POST /auth/admin-token with a code from the authenticator app) is scope admin. A bad
# or missing token answers nothing here; the guards do. A fifth kind, `app` -- an app's or an AI client's token from the
# OAuth 2.1 flow at the login (docs/api.md "Apps and AI clients") -- is a read or write token like a personal one, except
# that the account's own doors are not its business: every /auth/ ability but check-token, and set-account (the recovery
# address), answer it 403 (NOT_FOR_APPS below).
#
# The guards render the error themselves and return undef, so a handler writes
# `my $me = $c->need('write') or return;`:
#   $c->need($scope)    401 {"error":"not signed in"} + WWW-Authenticate: Bearer   no, unknown or expired token
#                       403 {"error":"this token may only read"}                   a write ability, a read token
#                       403 {"error":"needs the one-hour admin token: ...", "how": "/auth/admin-token"}   scope admin asked of a lesser token
#   $c->need_admin      need('read'), then 403 {"error":"needs the admin role"} unless the account holds it, then the
#                       403 above unless the token is the admin token (kind admin)
#   $c->api_error($status, 'plain words', %more)    renders {"error": ..., %more} and returns undef
#   $c->audit($event, %detail)               an identity audit row for the signed-in account with via => 'api' and, for a
#                                            personal token, token => its name; account_id => $id in %detail names another
#                                            account (a sign-in, before there is a token). Every write audits.
#
# An ability is the one way a route is added, and its record is the reference (Hearth::API::Reference
# writes the pages from $app->abilities, in the order registered):
#
#   $app->ability(
#       id      => 'sign-in',          # lowercase words joined by hyphens, unique: the reference page's name
#       title   => 'Sign in',          # plain words, a verb first
#       method  => 'POST',             # GET POST PUT PATCH DELETE
#       path    => '/auth/login',      # under /api/v1 (prepended here); :name placeholders -- #name for a segment that may
#                                      # hold a dot (an address); the index and the reference show {name}
#       who     => 'anyone',           # anyone | signed-in | admin
#       scope   => 'write',            # read | write | admin: what the token must have. None for anyone; admin for admin;
#                                      # a signed-in ability defaults to read for GET and write otherwise
#       summary     => 'One line for the index and the top of the page.',
#       description => 'A short paragraph: what it does, anything surprising.',
#       params  => [ { name => 'email', in => 'body', required => 1, about => 'The address.', example => 'you@example.com' } ],
#                                      # in: path | query | body
#       body     => '{"items": [1]}',  # optional: a raw example body when params cannot express it
#       response => '{"token": "..."}',   # an example answer, JSON text
#       status   => 201,               # optional: the success status when it is not 200
#       notes    => [ 'An unknown address answers 401, the same as a wrong password.' ],
#       handler  => sub ($c) { my $me = $c->need('write') or return; ... },
#   );
#
# ability() derives the guard from who (anyone: none; signed-in: need(scope); admin: need_admin), runs
# it before the handler, records the ability, and refuses a second one with the same id or the same
# method and path.

has abilities => sub { [] };
has docs_dir  => sub { $ENV{HEARTH_API_DOCS} // '/var/lib/hearth/api/docs' };
# the mail server as the person (Hearth::Mail::Client), made per request by the mail abilities: a code ref taking the
# connection settings, so a test hands in a fake
has mail_client => sub { return sub (%o) { require Hearth::Mail::Client; return Hearth::Mail::Client->new(%o) } };
has relay     => sub ($self) { Hearth::API::Relay->new(app => $self) };     # the relay to the apps (a test gives one with its own nodes)
# the realm's mailer, for the second factor's mails (a code for a step-up, the recovery address's confirmation; Hearth::API::Auth); a test gives a fake transport
has mailer    => sub ($self) { require Hearth::Mailer; Hearth::Mailer->for_suite($self->hearth) };

my %RANK = (read => 1, write => 2, admin => 3);
sub scope_rank ($s) { return $RANK{ $s // '' } // 0 }
# what an admin ability says to a token that is not the admin token (docs/api.md, "Tokens")
use constant ADMIN_TOKEN_NEEDED => 'needs the one-hour admin token: POST /auth/admin-token with a code from your authenticator app (or a recovery code), then send that token';
# the roles of a resolved token: the store answers a list; a session row would say 'admin,user'
sub roles_of ($me) { my $r = $me->{roles}; return ref $r eq 'ARRAY' ? @$r : grep { length } split /,/, ($r // '') }
# what an app's token may never do (the person does these on the account page, with hearth-cli or a personal token): the auth
# group -- sessions, the password, personal tokens, the second factor, the connected apps themselves -- but check-token, and
# the recovery address
# -- and what hands a leased domain away (remove, give, approve a request): an app with a write token never ends or moves the
# account's leases, whether or not the account has a second factor (docs/domains.md "Leasing domains")
use constant NOT_FOR_APPS => 'an app\'s token may not do this: the account\'s own doors (sessions, password, tokens, the second factor, connected apps, the recovery address, handing a leased domain away) are the person\'s, on the account page or with hearth-cli';
sub not_for_apps ($a) { return Hearth::API::Abilities::not_for_apps($a) }
# what the index says of one ability (GET /api/v1, and the copy hearth-cli ships as cli/abilities.json -- t/64-cli-abilities.t keeps
# it current): the record without its prose and code, the path with placeholders in braces, and the parameters with name, in,
# required and about, enough for a client to build the call -- a path parameter is an argument, a body one a field, a query one a ?name=;
# `type` only where the record names one (`file`: a multipart part carrying a file, which a client sends as a part, not a field)
sub index_record ($a) {
    return { id => $a->{id}, title => $a->{title}, method => $a->{method}, path => Hearth::API::Reference::show_path($a), who => $a->{who}, scope => $a->{scope}, summary => $a->{summary},
             params => [ map { { name => $_->{name}, in => $_->{in}, required => ($_->{required} ? \1 : \0), about => $_->{about}, (defined $_->{type} ? (type => $_->{type}) : ()) } } @{ $a->{params} // [] } ] };
}

sub startup ($self) {
    $self->hearth_startup(__PACKAGE__);
    $self->controller_class('Hearth::API::App::Controller::Main');
    # a body up to the site's cap (Hearth::API: client_max_body_size 64m -- an upload the relay carries, a message with files
    # attached, a part of a chunked upload); Mojolicious would otherwise stop at its own 16 MB
    $self->max_request_size(65 * 1048576);
    # the daemon's own counters beside the request counts, at /metrics for the metrics node (docs/api.md "Metrics it exposes";
    # the ApiTokenRefusals and ApiSignInThrottles alerts read them)
    Hearth::App::Metrics::counter($self, hearth_api_refused_total => 'Calls whose credential opened nothing: no such token, expired, or its session ended.');
    Hearth::App::Metrics::counter($self, hearth_api_signin_throttled_total => 'Sign-ins refused by the throttle: too many failures lately for the address or from the client.');
    # every error is JSON: the unknown path, and an exception in a handler (the log has the details)
    $self->hook(before_render => sub ($c, $args) {
        my $t = $args->{template} // '';
        if    ($t =~ /^not_found(?:\.|$)/) { delete $args->{template}; @$args{qw(json status)} = ({ error => 'no such ability' }, 404) }
        elsif ($t =~ /^exception(?:\.|$)/) { delete $args->{template}; @$args{qw(json status)} = ({ error => 'something went wrong on the server' }, 500) }
    });
    # the security notices say from where and by whom (Hearth::Security::Notice::$CONTEXT): this request's, around each action
    $self->hook(around_action => sub ($next, $c, $action, $last) {
        require Hearth::Security::Notice;
        local $Hearth::Security::Notice::CONTEXT = { client => $c->tx->remote_address, ua => scalar $c->req->headers->user_agent, via => 'api',
                                                     actor => sub { my $m = $c->stash->{api_current}; ref $m eq 'HASH' ? $m->{email} : undef } };
        return $next->();
    });
    # the token (Authorization: Bearer <token>, nothing else), resolved once per request
    $self->helper(api_current => sub ($c) {
        my $stash = $c->stash;
        return $stash->{api_current} if exists $stash->{api_current};
        my ($raw) = ($c->req->headers->authorization // '') =~ /^Bearer\s+([A-Za-z0-9_.~-]{16,256})\s*$/;
        my $me = defined $raw ? eval { $self->identity->api_token_resolve($raw) } : undef;
        $c->app->log->error("api: the token could not be checked: $@") if $@;
        $me = undef unless ref $me eq 'HASH' && defined $me->{account_id};
        # a credential the account's lock revoked (identity 030): no one is signed in, but the guards say why (api_locked)
        $stash->{api_locked} = eval { $self->identity->lock_tombstone($raw) } if !$me && defined $raw && $self->identity->can('lock_tombstone');
        # the device the token belongs to (identity 029): seen now, from this address -- at most a write a minute
        if ($me && defined $me->{device_id}) { require Hearth::Identity::Devices; eval { Hearth::Identity::Devices::touch($self->identity, $me->{device_id}, $c->tx->remote_address) } }
        $stash->{current} = $me;      # Hearth::App's `current` sees the same person -- and never a cookie
        return $stash->{api_current} = $me;
    });
    # who reads the reference: the bearer (api_current), or -- for a browser -- the realm's session cookie, which the login sets for
    # every site of the base domain (Hearth::App's `current` reads the same cookie); the API's abilities themselves never read it.
    # The answer looks like api_current's (account_id, email, roles, kind => 'cookie', scope read), and the theme's header sees
    # the person through the stash
    $self->helper(docs_current => sub ($c) {
        my $stash = $c->stash;
        return $stash->{docs_current} if exists $stash->{docs_current};
        my $me = $c->api_current;
        if (!$me && (my $id = $c->cookie($self->cookie_name))) {
            my $s = $id =~ /^[A-Za-z0-9]{32,128}$/ ? eval { $self->identity->session($id) } : undef;
            if (ref $s eq 'HASH' && defined $s->{account_id} && !$s->{enrol_only} && ($s->{standing} // '') ne 'banned') {     # a session that may only enrol a factor (or a banned account) reads nothing here
                $me = { account_id => $s->{account_id}, email => $s->{email}, display_name => $s->{display_name}, roles => $s->{roles}, status => $s->{status}, kind => 'cookie', scope => 'read', session_id => $s->{session_id} };
                $stash->{current} = $s;
            }
        }
        return $stash->{docs_current} = $me;
    });
    $self->helper(api_error => sub ($c, $status, $message, %more) {
        $c->res->headers->cache_control('no-store');
        $c->render(json => { error => $message, %more }, status => $status);
        return undef;
    });
    $self->helper(need => sub ($c, $scope = 'read') {
        my $me = $c->api_current;
        # a locked account (identity 030) hears that it is locked and how to unlock it -- an administrator's, the one line that
        # says where (Hearth::Identity::Lock::api_answer), and nothing else
        if (!$me && ref(my $la = $c->stash->{api_locked}) eq 'HASH') {
            $c->res->headers->cache_control('no-store');
            require Hearth::Identity::Lock;
            $c->render(json => Hearth::Identity::Lock::api_answer($self->identity, $self->hearth, $la), status => 403);
            return undef;
        }
        unless ($me) {
            # a credential that was sent and opened nothing: one journal line (the badips feature's rules read it, docs/badips.md),
            # the daemon's counter (hearth_api_refused_total: the ApiTokenRefusals alert) and an audit row -- token.refused, with
            # the client's address and the first six characters of the credential's hash, never the credential; the store keeps it
            # to one row a minute per client, a scan sends thousands. None of it for a call that sent none; the stash keeps it to
            # once however often a handler asks.
            my $auth = $c->req->headers->authorization // '';
            if (length $auth && !$c->stash->{api_token_refused_logged}++) {
                my $client = $c->tx->remote_address;
                $c->app->log->warn("token refused from $client");
                Hearth::App::Metrics::count($self, 'hearth_api_refused_total');
                my $cred = $auth =~ /^\S+\s+(\S.*?)\s*$/ ? $1 : $auth;
                eval { $self->identity->token_refused($client, $cred); 1 } or $c->app->log->error('api: the refused token could not be recorded: ' . ($@ =~ s/\s+$//r));
            }
            $c->res->headers->www_authenticate('Bearer');
            return $c->api_error(401, 'not signed in');
        }
        # a banned account (docs/invites.md) may do nothing here: the sentence says why and where to read more
        if (($me->{standing} // '') eq 'banned') {
            my $why = $me->{standing_reason};
            return $c->api_error(403, 'this account is banned' . (defined $why && length $why ? ": $why" : ''), how => 'https://login.' . $self->base_domain . '/standing');
        }
        my $want = scope_rank($scope);
        if (scope_rank($me->{scope} // 'write') < $want) {
            return $c->api_error(403, ADMIN_TOKEN_NEEDED, how => '/auth/admin-token') if $want >= $RANK{admin};
            return $c->api_error(403, 'this token may only read');
        }
        return $me;
    });
    # the admin abilities: the role first (a plain account can never get an admin token, so that is what it hears), then
    # the token must be the step-up's -- kind admin, scope admin -- not an administrator's sign-in or personal token
    $self->helper(need_admin => sub ($c) {
        my $me = $c->need('read') or return undef;
        return $c->api_error(403, 'needs the admin role') unless grep { $_ eq 'admin' } roles_of($me);
        return $c->api_error(403, ADMIN_TOKEN_NEEDED, how => '/auth/admin-token') unless ($me->{kind} // '') eq 'admin' && scope_rank($me->{scope}) >= $RANK{admin};
        return $me;
    });
    # an audit row (identity.audit) for the signed-in account: via api, and the name of a personal token
    $self->helper(audit => sub ($c, $event, %detail) {
        my $me = $c->api_current;
        my $id = delete $detail{account_id} // ($me ? $me->{account_id} : undef);
        $detail{via} = 'api';
        $detail{token} = $me->{name} if $me && ($me->{kind} // '') eq 'personal' && defined $me->{name} && length $me->{name};
        $detail{app} = $me->{name} // $me->{client_id} if $me && ($me->{kind} // '') eq 'app';
        eval { $self->identity->_audit($id, $event, \%detail); 1 } or $c->app->log->error("api: could not record $event: $@");
        return 1;
    });

    my $r = $self->routes;
    $r->get('/healthz')->to('main#healthz');
    $r->get('/api/v1')->to('main#index');
    # the OAuth 2.1 documents an app or an AI client reads before anything else (public, like every .well-known document):
    # the protected-resource metadata for the API and for its MCP server (RFC 9728), and the login's own metadata here too
    $r->get('/.well-known/oauth-protected-resource')->to('main#protected_resource', path => '');
    $r->get('/.well-known/oauth-protected-resource/mcp')->to('main#protected_resource', path => '/mcp');
    $r->get('/.well-known/oauth-authorization-server')->to('main#oauth_metadata');
    $r->get('/.well-known/openid-configuration')->to('main#oauth_metadata');
    Hearth::API::MCP->register($self);
    # the abilities, in this order (the reference follows it)
    Hearth::API::Auth->register($self);
    Hearth::API::Account->register($self);
    Hearth::API::Mail->register($self);
    Hearth::API::Drive->register($self);
    Hearth::API::Notes->register($self);
    Hearth::API::Calendar->register($self);
    Hearth::API::Contacts->register($self);
    Hearth::API::Search->register($self);
    Hearth::API::Billing->register($self);
    Hearth::API::Chat->register($self);
    Hearth::API::Devices->register($self);
    Hearth::API::AppPasswords->register($self);
    Hearth::API::Vault->register($self);
    Hearth::API::Admin->register($self);
    # the reference: the files as `hearth api docs` wrote them, and the HTML view for a browser (docs, html_index, html_page)
    $r->get('/')->to('main#front');
    $r->get('/reference')->to('main#html_index');
    $r->get('/reference/:id' => [ id => qr/[a-z0-9][a-z0-9-]*/ ])->to('main#html_page');
    $r->get('/skill/SKILL.md')->to('main#docs', file => 'skill/SKILL.md');
    $r->get('/:file' => [ file => qr/[a-z0-9][a-z0-9-]*(?:\.(?:md|json|txt))?/ ])->to('main#docs');
}

sub ability ($self, %a) {
    my $id = $a{id} // '?';
    my $bad = sub ($why) { Carp::croak("ability '$id': $why") };
    for my $k (qw(id title method path who summary response)) { $bad->("$k is required") unless defined $a{$k} && length $a{$k} }
    $bad->('handler must be a code ref') unless ref $a{handler} eq 'CODE';
    $bad->('the id is lowercase words joined by hyphens') unless $id =~ /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;
    $bad->('method must be GET, POST, PUT, PATCH or DELETE') unless $a{method} =~ /^(?:GET|POST|PUT|PATCH|DELETE)$/;
    $bad->('path starts with / and carries no query') unless $a{path} =~ m{^/[^\s?]*$};
    $bad->('who is anyone, signed-in or admin') unless $a{who} =~ /^(?:anyone|signed-in|admin)$/;
    if ($a{who} eq 'anyone') { $bad->('an ability for anyone takes no scope') if defined $a{scope} }
    elsif ($a{who} eq 'admin') { $a{scope} //= 'admin'; $bad->('an admin ability has the scope admin') unless $a{scope} eq 'admin' }
    else { $a{scope} //= $a{method} eq 'GET' ? 'read' : 'write'; $bad->('a signed-in ability has the scope read or write') unless $a{scope} =~ /^(?:read|write)$/ }
    $a{params} //= []; $a{notes} //= []; $a{status} //= 200;
    $bad->('params is a list') unless ref $a{params} eq 'ARRAY';
    $bad->('every param has a name and in: path, query or body') for grep { ref $_ ne 'HASH' || !defined $_->{name} || ($_->{in} // '') !~ /^(?:path|query|body)$/ } @{ $a{params} };
    $bad->('notes is a list') unless ref $a{notes} eq 'ARRAY';
    $bad->('status is an HTTP status') unless $a{status} =~ /^[1-5]\d\d$/;
    for my $o (@{ $self->abilities }) {
        $bad->('that id is taken') if $o->{id} eq $id;
        $bad->("$a{method} $a{path} is '$o->{id}' already") if $o->{method} eq $a{method} && $o->{path} eq $a{path};
    }
    my $rec = { %a };
    push @{ $self->abilities }, $rec;
    my ($handler, $who, $scope) = @a{qw(handler who scope)};
    my $m = lc $a{method};
    my $apps_may = not_for_apps($rec) ? 0 : 1;
    $self->routes->$m('/api/v1' . $a{path})->to(cb => sub ($c) {
        $c->res->headers->cache_control('no-store');
        $c->stash(ability => $rec);
        my $me;
        if ($who eq 'admin') { $me = $c->need_admin or return }
        elsif ($who eq 'signed-in') { $me = $c->need($scope) or return }
        return $c->api_error(403, NOT_FOR_APPS) if $me && !$apps_may && ($me->{kind} // '') eq 'app';
        return $handler->($c);
    })->name("api-$id");
    return $rec;
}

package Hearth::API::App::Controller::Main;
use Mojo::Base 'Hearth::App::Controller', -signatures;
use Mojo::File ();
use Mojo::Util ();
use Hearth;
use Hearth::API::Reference ();
use Hearth::API::Abilities ();

sub healthz ($c) { return $c->health(1, abilities => scalar @{ $c->app->abilities }) }

# the OAuth 2.1 documents (Hearth::Login::OAuth): the protected-resource metadata of this API (and of /mcp), and the login's
# metadata as the login serves it -- whether apps may register themselves is read from features.login here, as on the login
sub protected_resource ($c) { return Hearth::Login::OAuth::render_metadata($c, Hearth::Login::OAuth::protected_resource($c->app->base_domain, $c->stash('path') // '')) }
sub oauth_metadata ($c) {
    my $f = $c->app->feature('login'); my $o = ref $f->{oauth} eq 'HASH' ? $f->{oauth} : {};
    return Hearth::Login::OAuth::render_metadata($c, Hearth::Login::OAuth::metadata($c->app->base_domain, registration => (defined $o->{registration} ? (Hearth::Util::bool($o->{registration}) ? 1 : 0) : 1)));
}

# the index: behind the token like every page of the reference (the catalogue is nobody's to read unsigned; hearth-cli
# fetches it once signed in), and the abilities the token's account may use -- the admin ones only for an account
# holding the admin role
sub index ($c) {
    $c->res->headers->cache_control('no-store');
    my $me = $c->need('read') or return;
    my @abil = grep { $_->{who} ne 'admin' || Hearth::API::Abilities::is_admin(Hearth::API::App::roles_of($me)) } @{ $c->app->abilities };
    return $c->render(json => { version => 'v1', hearthd => $Hearth::VERSION, abilities => [ map { Hearth::API::App::index_record($_) } @abil ] });
}

# the reference files, behind the token like every ability (any scope: a read token is enough; 401 JSON without one) or,
# for a browser, the realm's session cookie: only names of the shape the writer makes, read as they are from the docs
# directory -- the full set for an account with the admin role, the set under user/ (written without the admin abilities)
# for everyone else, so a plain account never learns a page that is not for it (404, as for a page that does not exist).
# A name without an extension asked for by a browser (Accept: text/html) is the HTML view: an ability's page, or one of
# the two prose pages rendered from its Markdown.
my %TYPE  = (md => 'text/markdown;charset=UTF-8', json => 'application/json;charset=UTF-8', txt => 'text/plain;charset=UTF-8');
my %FIXED = map { $_ => 1 } qw(getting-started.md llms.txt reference.md reference.json skill/SKILL.md apps-and-ai-clients.md);
my %PROSE = ('getting-started' => 'Getting started', 'apps-and-ai-clients' => 'Apps and AI clients');
# does the client want a page: a browser says text/html in Accept; curl, a script and an AI client do not
sub wants_html ($c) { return (($c->req->headers->accept // '') =~ m{text/html}) ? 1 : 0 }
# the reader: the token or the cookie; a stranger is sent to the login (a browser) or told 401 as JSON (anything else, with
# the refused token recorded as `need` does)
sub docs_guard ($c) {
    $c->res->headers->append(Vary => 'Accept');
    my $me = $c->docs_current;
    return $me if $me;
    return $c->need('read') unless wants_html($c);
    $c->redirect_to($c->login_base . '/login?next=' . Mojo::Util::url_escape($c->req->url->to_abs->to_string));
    return undef;
}
# the reference writer for this reader: the abilities the account may use, out of the live app's (Hearth::API::Reference)
sub reference_for ($c, $me) {
    my $app = $c->app;
    my $admin = Hearth::API::Abilities::is_admin(Hearth::API::App::roles_of($me));
    my @abil = grep { $admin || $_->{who} ne 'admin' } @{ $app->abilities };
    my $cfg = $app->hearth;
    my $certs = ref $cfg->{features}{certificates} eq 'HASH' ? $cfg->{features}{certificates} : {};
    return (Hearth::API::Reference->new(abilities => \@abil, all => $app->abilities, base_domain => $app->base_domain,
                                       apt_source => Hearth::API::Abilities::apt_source($cfg), apt_key_url => Hearth::API::Abilities::apt_key_url($cfg),
                                       own_ca => (($certs->{manager} // 'internal') eq 'letsencrypt' ? 0 : 1)), $admin);
}
# a page in the realm's look: the theme's head, header and footer around what the writer made
sub html_render ($c, $title, $body, $status = 200) {
    $c->res->headers->cache_control('private, no-store');
    return $c->render(inline => <<'EOT', title => $title, body => $body, style => Hearth::API::Reference::html_style(), script => Hearth::API::Reference::html_script(), status => $status, format => 'html');
<!doctype html><html lang="en"><head><%= theme_head $title %><style><%== $style %></style></head><body class="app has-pane">
<%= theme_header app => 'API', home => '/', links => [ { href => '/getting-started', label => 'Getting started' } ] %>
%# the skin's pane pattern (the admin and account pages, the notes): on a phone the side nav is a drawer shown while this
%# checkbox is ticked by the bar's button in the page, and closed by the backdrop after the nav
<input type="checkbox" id="pane-toggle" class="sidenav-toggle sr-only" aria-label="Show the abilities">
<div class="app__body"><%== $body %></div>
<%= theme_footer %>
<script><%== $script %></script></body></html>
EOT
}
# GET /: the HTML index for a browser, getting-started.md for everyone else
sub front ($c) { return wants_html($c) ? $c->html_index : do { $c->stash(file => 'getting-started.md'); $c->docs } }
sub html_index ($c) {
    my $me = $c->docs_guard or return;
    my ($ref, $admin) = reference_for($c, $me);
    return html_render($c, 'The API', $ref->html_index(email => $me->{email}, admin => $admin));
}
sub html_page ($c) {
    my $me = $c->docs_guard or return;
    my ($ref, $admin) = reference_for($c, $me);
    my $id = $c->stash('id') // '';
    my ($a) = grep { $_->{id} eq $id } $ref->abilities;
    return html_render($c, 'No such ability', '<main class="app__main ref-main"><h1>No such ability</h1><p>There is no ability <code>' . Hearth::API::Reference::esc($id) . '</code> for your account. <a href="/">The reference</a> lists what there is.</p></main>', 404) unless $a;
    return html_render($c, $a->{title}, $ref->html_page($a));
}
sub docs ($c) {
    my $me = $c->docs_guard or return;
    my $file = $c->stash('file') // '';
    if ($file !~ /\./ && wants_html($c)) {
        # a browser asked for a page by name: an ability's, or a prose page from its Markdown
        if (grep { $_->{id} eq $file } @{ $c->app->abilities }) { $c->stash(id => $file); return $c->html_page }
        if (my $title = $PROSE{$file}) {
            my $md = docs_file($c, $me, "$file.md");
            return $c->api_error(503, 'the reference has not been written yet (sudo hearth api docs)') unless defined $md;
            my ($ref) = reference_for($c, $me);
            return html_render($c, $title, $ref->html_markdown($md));
        }
        $c->stash(id => $file);
        return $c->html_page;
    }
    $file .= '.md' unless $file =~ /\./;
    return $c->api_error(404, 'no such ability') unless $file =~ m{^(?:[a-z0-9][a-z0-9-]*\.(md|json|txt)|skill/SKILL\.(md))$};
    my $ext = $1 // $2;
    my $path = docs_path($c, $me, $file);
    unless (-f $path) {
        return $c->api_error(503, 'the reference has not been written yet (sudo hearth api docs)') if $FIXED{$file};
        return $c->api_error(404, 'no such ability');
    }
    my $text = eval { Mojo::File->new($path)->slurp };
    return $c->api_error(503, 'the reference could not be read') unless defined $text;
    my $h = $c->res->headers;
    $h->content_type($TYPE{$ext});
    $h->cache_control('private, max-age=300');
    return $c->render(data => $text);
}
# the file of the reader's set: the full set for an administrator, user/ for everyone else
sub docs_path ($c, $me, $file) { return $c->app->docs_dir . (Hearth::API::Abilities::is_admin(Hearth::API::App::roles_of($me)) ? '' : '/user') . "/$file" }
sub docs_file ($c, $me, $file) { my $p = docs_path($c, $me, $file); return -f $p ? eval { Mojo::File->new($p)->slurp } : undef }

1;
