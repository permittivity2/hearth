package Hearth::API;
use v5.36;
use parent 'Hearth::Daemon';
use File::Path qw(make_path);
use Hearth;
use Hearth::DB::Client;
use Hearth::Identity::Store;
use Hearth::Util qw(table slurp spew_atomic random_token errmsg);

# Feature module `api`: the public API at api.<base_domain> (docs/api.md) -- what a script, a
# phone, an AI client or another system does instead of a browser page: sign in and hold a token,
# read and change the account's own things, and for an administrator the accounts and the fleet.
# The daemon is Hearth::API::App behind /usr/bin/hearth-api and hearth-api.service; the daemon's
# half (the service account, the health check, the restart after an upgrade or a config change,
# the site) is Hearth::Daemon's. This adds what the API needs on the node:
#
#   - the OAuth client `hearth-api` in the identity store (identity.oauth_clients): the sign-in
#     tokens the API mints belong to it, as the search daemon's mail tokens belong to hearth-search
#   - the reference (Hearth::API::Reference): llms.txt, getting-started.md, one Markdown page per
#     ability (with its cURL, hearth-cli, Perl and MCP examples), reference.md/.json and a Claude Code
#     skill, written from the abilities the app registers into /var/lib/hearth/api/docs on every apply
#     (and by `hearth api docs`), where the daemon serves them at https://api.<base_domain>/ behind the
#     token -- twice: everything, for an account with the admin role, and under docs/user/ the same
#     files without the admin abilities, for everyone else (nothing of the reference is public); the
#     daemon renders the same records as HTML pages for a signed-in browser (never written to disk)
#   - the site developer.<base_domain>: a 301 to https://api.<base_domain>/ for every path (old links)
#   - the verbs an operator wants: an account's personal tokens, and revoking one
#
# It needs identity (the stores it reads and writes in-process) and web (nginx) on the node; the
# login feature need not be here -- sessions and tokens live in the database. The identity schema
# the tokens need (identity/010) is identity's own, applied by its reconcile on every apply.
#
#   features:
#     api:
#       enabled: true
#       listen: http://127.0.0.1:8087   # where the daemon listens (loopback; nginx proxies to it)
#       token_seconds: 86400            # how long a sign-in token lives (a day); the refresh token lives with the session
#       apt_source: "deb [signed-by=/etc/apt/keyrings/<name>.asc] https://<where>/apt unstable main"
#                                       # the realm's apt line hearth-cli installs from, shown on the account page and in
#                                       # getting-started; when unset, the line this node installed hearthd from
#       apt_key_url: https://<where>/apt/<name>.asc   # where the key that line names is published (the page shows the download)
#       mail_host: 198.51.100.141       # the mail server the mail abilities open as the person (IMAP 993, submission 587). Unset, the
#                                       # API finds it: features.search.mail_host, else features.webmail.mail_host, else the mail
#                                       # feature's vip (or the loopback) when mail runs here, else the fleet overview's word -- the
#                                       # mail vip a mail node holds, else any mail node's address (Hearth::API::Mail::settings)
#       mail_name: imap.example.com     # the name its certificate carries for IMAP (default imap.<base_domain> for an address, the host name otherwise)
#       smtp_name: smtp.example.com     # ... and for submission (default smtp.<base_domain> for an address)
#       mail_raw_max_mb: 64             # the biggest message mail-raw and mail-part serve whole (a bigger one: 413, never read)
#       mail_raw_mcp_max_kb: 512        # ... and the biggest an AI client gets through the MCP server (mail-raw as base64 in JSON)
#
#   hearth api status | url
#   hearth api tokens <email> [--json]       the account's personal tokens: id, name, scope, created, last used, expires
#   hearth api tokens revoke <email> <id>    a personal token stops working now
#   hearth api docs [--to <dir>]             write the reference from the abilities (what every apply does)

use constant OAUTH_CLIENT => 'hearth-api';

sub init ($self, %o) { $self->SUPER::init(%o); $self->{connect} = $o{connect}; $self->{docs_dir} = $o{docs_dir}; $self->{app} = $o{app} }
sub default_port ($self) { return 8087 }
sub docs_dir     ($self) { return $self->{docs_dir} // $ENV{HEARTH_API_DOCS} // '/var/lib/hearth/api/docs' }

sub verbs ($self) {
    return (
        $self->SUPER::verbs,
        { name => 'tokens', args => '<email> [--json]', summary => "the account's personal API tokens: id, name, scope, created, last used, expires (never the token itself)", code => 'cmd_tokens', root => 1, read => 1 },
        { name => 'tokens', args => 'revoke <email> <id>', summary => 'a personal token stops working now (the id from the list)', code => 'cmd_tokens', root => 1 },
        { name => 'docs', args => '[--to <dir>]', summary => 'write the reference (llms.txt, a page per ability, the skill; the full set and, under user/, the one without the admin abilities) from the abilities, where the daemon serves it behind the token', code => 'cmd_docs', root => 1 },
    );
}

sub dbh ($self) {
    return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load);
}
sub identity ($self) { return $self->{identity} //= Hearth::Identity::Store->new(dbh => $self->dbh) }
# the application, for its abilities (the reference is written from them); a fake in tests
sub app ($self) { return $self->{app} //= do { require Hearth::API::App; Hearth::API::App->new } }

# The daemon reads the login feature's settings too -- the sign-in throttle (max_failures, max_failures_account), the session's life
# (session_days), whether administrators need the second factor (admin_second_factor) and the grace to enrol one
# (second_factor_grace_days) -- so a change to that block restarts it at apply, as a change to its own block does
# (Hearth::Daemon::config_view keeps only enabled/host/server of the other features).
use constant LOGIN_SETTINGS => [qw(max_failures max_failures_account session_days admin_second_factor second_factor_grace_days)];
sub config_view ($self) {
    my $v = $self->SUPER::config_view;
    my $cfg = eval { $self->config->load } // {};
    my $l = ref $cfg->{features} eq 'HASH' ? $cfg->{features}{login} : undef;
    $v->{login_settings} = { map { $_ => $l->{$_} } grep { exists $l->{$_} } @{ LOGIN_SETTINGS() } } if ref $l eq 'HASH';
    # the billing feature's whole block: the daemon answers billing's abilities and its webhook with it (mode, app, catalog)
    my $b = ref $cfg->{features} eq 'HASH' ? $cfg->{features}{billing} : undef;
    $v->{billing_settings} = $b if ref $b eq 'HASH';
    return $v;
}

# the site: api.<base_domain>, a reverse proxy to the daemon with no auth_request (the daemon checks the token);
# bodies up to 64 MB for the uploads the relay carries. A request limit per client address, kept by nginx itself
# (the web feature's limit, docs/web.md "Rate limits"): 20 a second with a burst of 60 on the site, and on the
# sign-in path 5 a second with a burst of 10 on top -- guessing a password is the one thing worth hammering; a
# client over its rate is answered 429 as JSON before the daemon sees the call (docs/api.md "Limits"). Behind the
# edges the address is the client's own (the PROXY protocol).
# The recipient suggestions' path (mail-recipients, a call a keystroke) gets a location of its own: 10 a second with a burst
# of 30 per address, and no access log -- the query is what the person is typing, never written down (docs/api.md
# "Recipient suggestions"); the daemon keeps 10 a second per account itself.
use constant LIMIT => { zone => 'hearth_api', rate => '20r/s', burst => 60, paths => { '/api/v1/auth/login' => { zone => 'hearth_api_login', rate => '5r/s', burst => 10 },
                                                                      '/api/v1/mail/recipients' => { zone => 'hearth_api_recipients', rate => '10r/s', burst => 30, log => 'off' } } };
# ... and developer.<base_domain>, the address the reference had before Hearth: every path answers a 301 to the reference's
# front page at https://api.<bd>/ (keep_path 0: an old link's path means nothing here), so old links keep working; one more
# site record, with its A record and its name on the certificate like any site's, and it yields to a site of the config on
# the same name (docs/api.md "The reference")
sub http_sites ($self) {
    my $bd = $self->config->load->{base_domain} // 'localhost';
    return ({ name => 'api', host => 'api', proxy => $self->listen, metrics => $self->listen, extra => "    client_max_body_size 64m;\n", limit => LIMIT, $self->balance_kv },
            { name => 'developer', host => 'developer', redirect => "https://api.$bd/", keep_path => 0, yield => 1 });
}

# Before the unit starts: the service account (Hearth::Daemon), the directory the reference lives in,
# the OAuth client, the reference itself. No database yet, or an identity schema without the OAuth
# tables: reconcile tries again, after the units.
sub prepare ($self) {
    my @changed = $self->SUPER::prepare;
    push @changed, $self->ensure_docs_dir;
    push @changed, eval { $self->register_client };
    push @changed, eval { $self->write_docs };
    return @changed;
}
sub reconcile ($self) {
    my @changed = $self->ensure_docs_dir;
    my @reg = eval { $self->register_client };
    $self->say_err('api: could not register the OAuth client hearth-api: ' . errmsg($@)) if $@;
    push @changed, @reg;
    my @docs = eval { $self->write_docs };
    die 'api: could not write the reference: ' . errmsg($@) . "\n" if $@;
    push @changed, @docs;
    return (@changed, $self->SUPER::reconcile);
}

# /var/lib/hearth/api/docs, readable by everyone (the daemon runs as hearth-api; the files hold nothing private)
sub ensure_docs_dir ($self) {
    my $dir = $self->docs_dir;
    return () if -d $dir;
    return ("would make $dir") if $self->dry_run;
    make_path($dir, { mode => 0755 });
    my ($parent) = $dir =~ m{^(.*)/[^/]+$};
    chmod 0755, $dir, (defined $parent && length $parent ? $parent : ());
    return ("made $dir (the API reference, served by the daemon)");
}

# the OAuth client the sign-in tokens belong to (identity.oauth_clients): made once the identity schema has the
# OAuth tables, never overwritten. The client never does the code flow itself -- its secret is random and kept
# by nobody.
sub register_client ($self) {
    my $id = $self->identity;
    return () unless $id->oauth_table_ok && !$id->oauth_client(OAUTH_CLIENT);
    return ('would register the OAuth client hearth-api (sign-in tokens)') if $self->dry_run;
    $id->set_oauth_client(client_id => OAUTH_CLIENT, name => 'Hearth API', secret => random_token(48), redirect_uri => 'https://api.' . ($self->config->load->{base_domain} // 'localhost') . '/');
    return ('registered the OAuth client hearth-api with the login service (sign-in tokens)');
}

# the reference, from the abilities the app registers (Hearth::API::Reference): a file is written when it
# differs, a page whose ability is gone is removed -- so every apply keeps what the daemon serves in step with
# the code. Returns one line when something changed, nothing otherwise.
sub write_docs ($self, $dir = undef) {
    $dir //= $self->docs_dir;
    my @all = @{ $self->app->abilities };
    # two sets from one writer: everything (the administrator's view), and under user/ the same files from the records
    # without the admin abilities (everyone else's) -- the daemon picks the set by the token's account
    my $files = $self->reference(\@all)->files;
    my $user = $self->reference([ grep { $_->{who} ne 'admin' } @all ])->files;
    $files->{"user/$_"} = $user->{$_} for keys %$user;
    my (@wrote, @removed);
    for my $name (sort keys %$files) {
        my $path = "$dir/$name";
        next if -f $path && slurp($path) eq $files->{$name};
        push @wrote, $name;
        next if $self->dry_run;
        my ($sub) = $path =~ m{^(.*)/[^/]+$};
        make_path($sub, { mode => 0755 }) unless -d $sub;
        spew_atomic($path, $files->{$name}, 0644);
    }
    if (-d $dir) {
        for my $old (map { (glob("$dir/*.$_"), glob("$dir/user/*.$_")) } qw(md json txt)) {
            my ($name) = $old =~ m{((?:user/)?[^/]+)$};
            next if exists $files->{$name};
            push @removed, $name;
            unlink $old unless $self->dry_run;
        }
    }
    return () unless @wrote || @removed;
    my $n = keys %$files;
    return (($self->dry_run ? 'would write' : 'wrote') . " the API reference in $dir ($n files, " . scalar(@wrote) . ' changed'
            . (@removed ? ', ' . scalar(@removed) . ' stale removed' : '') . ')');
}

# the writer for a list of records, with what the realm's config says of hearth-cli's apt source and the certificates
# (Hearth::API::Reference: getting-started's install block, the skill)
sub reference ($self, $abilities) {
    require Hearth::API::Reference;
    require Hearth::API::Abilities;
    my $cfg = $self->config->load;
    my $certs = ref $cfg->{features}{certificates} eq 'HASH' ? $cfg->{features}{certificates} : {};
    return Hearth::API::Reference->new(abilities => $abilities, all => $self->app->abilities, base_domain => $cfg->{base_domain} // 'example.com',
                                       apt_source => Hearth::API::Abilities::apt_source($cfg), apt_key_url => Hearth::API::Abilities::apt_key_url($cfg),
                                       own_ca => (($certs->{manager} // 'internal') eq 'letsencrypt' ? 0 : 1));
}

sub check ($self) {
    my $r = $self->SUPER::check;
    push @{ $r->{problems} }, "api needs the $_ feature on this node (sudo hearth enable $_)" for grep { !$self->config->is_enabled($_) } qw(identity web);
    my $f = $self->fcfg;
    push @{ $r->{problems} }, 'features.api.token_seconds must be a whole number of seconds' if defined $f->{token_seconds} && (ref $f->{token_seconds} || $f->{token_seconds} !~ /^[1-9]\d*$/);
    push @{ $r->{problems} }, 'features.api.apt_source is one apt line: deb [signed-by=<keyring>] <url> <suite> <component>' if defined $f->{apt_source} && (ref $f->{apt_source} || $f->{apt_source} !~ /^\s*deb\s+(?:\[[^\]]*\]\s+)?\S+:\/\/\S+\s+\S+/);
    push @{ $r->{problems} }, 'features.api.apt_key_url is an http(s) URL' if defined $f->{apt_key_url} && (ref $f->{apt_key_url} || $f->{apt_key_url} !~ m{^https?://\S+$});
    push @{ $r->{notes} }, 'no apt source for hearth-cli is known here: set features.api.apt_source so the account page and getting-started can say where it comes from' if !defined $f->{apt_source} && !defined eval { require Hearth::API::Abilities; Hearth::API::Abilities::node_apt_source() };
    push @{ $r->{notes} }, 'the reference is not written yet (sudo hearth api docs)' unless -f $self->docs_dir . '/llms.txt';
    # the mail abilities (Hearth::API::Mail): where the mail server is, and the names its certificate must carry
    my $name_ok = sub ($v) { return Hearth::Util::valid_hostname($v) || Hearth::Util::valid_ipv4($v) };
    push @{ $r->{problems} }, "features.api.mail_host '$f->{mail_host}' is not an IPv4 address or a host name" if defined $f->{mail_host} && (ref $f->{mail_host} || !$name_ok->($f->{mail_host}));
    push @{ $r->{problems} }, "features.api.$_ '$f->{$_}' is not a host name" for grep { defined $f->{$_} && (ref $f->{$_} || !Hearth::Util::valid_hostname($f->{$_})) } qw(mail_name smtp_name);
    push @{ $r->{problems} }, "features.api.$_ must be a whole number" for grep { defined $f->{$_} && (ref $f->{$_} || $f->{$_} !~ /^[1-9]\d*$/) } qw(mail_raw_max_mb mail_raw_mcp_max_kb);
    # the second factor's app keys are sealed under the realm's login secret (docs/login.md "The second factor"): without it here
    # no step-up can be checked on this node
    push @{ $r->{notes} }, 'no login secret here (' . Hearth::Daemon::secrets_dir() . '/login.secret): the second factor and the admin step-up cannot be checked on this node until hearth export | import brings it' unless -f Hearth::Daemon::secrets_dir() . '/login.secret';
    # the client the sign-in tokens need: asked only where the database can be reached from here (status runs unprivileged)
    my $cfg = eval { $self->config->load };
    push @{ $r->{notes} }, 'no mail server is known here: the fleet overview names no mail node, so the mail abilities answer 503 until one appears there or features.api.mail_host names one (the mail pool\'s vip)' if $cfg && !$self->mail_settings($cfg);
    if ($cfg && ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} } && Hearth::DB::Client::secret_readable($cfg) && $self->config->is_enabled('identity')) {
        my $ok = eval { $self->identity->oauth_table_ok };
        push @{ $r->{problems} }, 'the OAuth client hearth-api is not registered: no sign-in token can be made (sudo hearth apply)' if $ok && !eval { $self->identity->oauth_client(OAUTH_CLIENT) };
    }
    return $r;
}

# forget: the reference files are made again on the next apply; the tokens are the database's
sub data ($self) { return ({ what => 'the API reference pages', path => $self->docs_dir }) }

sub status_text ($self) {
    my $t = $self->SUPER::status_text;
    my $n = eval { scalar @{ $self->app->abilities } };
    $t .= "; $n abilities" if defined $n;
    my $m = eval { $self->mail_settings($self->config->load) };
    return $m ? "$t; mail via $m->{host}" : $t;
}
# where the mail abilities find the mail server (Hearth::API::Mail::settings), with this feature's own values as the module holds
# them and the fleet overview as this node reads it for when the config names none
sub mail_settings ($self, $cfg) {
    require Hearth::API::Mail;
    return Hearth::API::Mail::settings({ %$cfg, features => { %{ $cfg->{features} // {} }, api => $self->fcfg } }, overview => sub { $self->fleet_overview($cfg) });
}
# the fleet overview (Hearth::Fleet::Overview::load): the row in the realm's database when this node has a database block
# whose secret this user can read, else the file a master keeps here; {} when there is none to be had
sub fleet_overview ($self, $cfg) {
    require Hearth::Fleet::Overview;
    my $store = (ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} } && Hearth::DB::Client::secret_readable($cfg))
        ? eval { require Hearth::Fleet::Store; Hearth::Fleet::Store->new(dbh => $self->dbh) } : undef;
    my $ov = eval { scalar Hearth::Fleet::Overview::load(store => $store, path => Hearth::Fleet::Overview::file()) };
    return ref $ov eq 'HASH' ? $ov : {};
}

sub _stamp ($t) { return defined $t && length "$t" ? substr("$t", 0, 16) : '' }

sub cmd_tokens ($self, @args) {
    $self->getopts(\@args);
    my $usage = "usage: hearth api tokens <email> [--json]\n       hearth api tokens revoke <email> <id>\n";
    my $sub = (@args && $args[0] eq 'revoke') ? shift @args : 'list';
    my $email = shift @args;
    die $usage unless defined $email && $email =~ /@/;
    my $a = $self->identity->find($email) or die "no account $email\n";
    if ($sub eq 'revoke') {
        my $id = shift @args;
        die $usage if !defined $id || @args || $id !~ /^[0-9a-f]{8,64}$/;
        return $self->say("would revoke the token $id of $email") // 0 if $self->dry_run;
        $self->identity->revoke_personal_token($a->{account_id}, $id) or die "no personal token $id of $email\n";
        $self->say("revoked: the token $id of $email no longer works");
        return 0;
    }
    die $usage if @args;
    my @rows = @{ $self->identity->personal_tokens_of($a->{account_id}) // [] };
    if ($self->opt('json')) { $self->json([ map { my %r = %$_; $r{$_} = defined $r{$_} ? "$r{$_}" : undef for qw(created_at last_used_at expires_at); \%r } @rows ]); return 0 }
    return $self->say("$email has no personal tokens") // 0 unless @rows;
    $self->say(table([ 'ID', 'NAME', 'SCOPE', 'CREATED', 'LAST USED', 'EXPIRES' ],
                     map { [ $_->{id}, $_->{name} // '', $_->{scope} // 'write', _stamp($_->{created_at}), _stamp($_->{last_used_at}) || 'never', _stamp($_->{expires_at}) || 'never' ] } @rows));
    return 0;
}

sub cmd_docs ($self, @args) {
    my $o = $self->getopts(\@args, 'to=s');
    die "usage: hearth api docs [--to <dir>]\n" if @args;
    my $dir = $o->{to} // $self->docs_dir;
    if (defined $o->{to}) { make_path($dir, { mode => 0755 }) unless -d $dir || $self->dry_run }
    else { $self->ensure_docs_dir }
    my @c = $self->write_docs($dir);
    $self->say(@c ? @c : 'the API reference in ' . $dir . ' is current (' . scalar(@{ $self->app->abilities }) . ' abilities)');
    return 0;
}

1;
