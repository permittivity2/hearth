package Hearth::Mail;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path remove_tree);
use POSIX ();
use File::Find ();
use IO::Socket::INET;
use IO::Select;
use Hearth::Identity::Invites ();
use Hearth::Util qw(run_cmd table slurp spew_atomic read_secret write_secret valid_hostname errmsg bool bytes_text DEFAULT_QUOTA);
use Hearth::DNS::Records ();
use Hearth;
use Hearth::DB::Client;
use Hearth::DB::Schema;
use Hearth::Daemon ();
use Hearth::Exporters ();
use Hearth::Storage ();
use Hearth::VIP ();

# Feature module `mail`: Postfix + Dovecot for base_domain, generated from the
# config and the identity schema -- every active account is a mailbox, its
# password is the account password (Dovecot checks identity.credentials, our
# SHA512-CRYPT hashes), mail lands in /var/mail/vhosts/<domain>/<user>.
#
#   features:
#     mail:
#       enabled: true
#       hostname: mail                 # the MX host under base_domain (mail.<base_domain>)
#       domains: [other.example]       # more mail domains (accounts with those emails)
#       mailbox_root: /var/mail/vhosts
#       submission: true               # port 587 (TLS required, then AUTH); default true
#       quota: 100G                    # every mailbox's limit (500M, 2G, 1T; 0: unlimited; 100 GB unless set); hearth mail quota <email> <size> overrides one
#       block_link: off                # off | header | body | both: a click-to-block link in inbound mail to an alias
#                                      # (a List-Unsubscribe header, a footer in the text parts, or both; Hearth::Mail::BlockLink)
#       block_link_url: https://login.<base_domain>   # where the link points when the login runs on another node
#       reply_identity: true           # a reply to mail that came to a masked address goes out from that address (the same
#                                      # milter; on whenever it runs -- block_link or calendar_links on -- unless set false)
#       calendar_links: {url: https://calendar.<base_domain>, ttl_days: 30, excerpt_chars: 16000}   # off unless set (true takes the
#                                      # defaults): "Add this to your calendar" in the inbound mail of accounts that switched it on
#                                      # (docs/calendar.md, "Mail links"); runs in the same milter, with block_link off too
#       storage: auto                  # local | shared | auto: is mailbox_root shared storage (several mail nodes)? auto looks
#                                      # at the filesystem (Hearth::Storage); shared changes what Dovecot writes (below)
#       vip: 203.0.113.140             # the mail pool's floating address (Hearth::VIP): IMAP, LMTP delivery and SASL there
#       fts: true                      # full-text search with Dovecot's own index (fts-xapian): IMAP SEARCH BODY/TEXT is answered
#                                      # from the index, not by reading every message (docs/mail.md, "Full-text search"); false = none
#       fts_index: auto                # shared | local | auto: where the mailbox indexes (and so the Xapian index) live; auto =
#                                      # beside the mail (<mailbox_root>/.indexes) while the mail is on shared storage, so the pool
#                                      # shares them and the backup carries them; local keeps /var/lib/dovecot/indexes on this node
#       fts_lowmemory: 200             # MB Xapian may hold before it commits to disk while indexing (the mail nodes are small)
#       fts_maxthreads: 2              # indexing threads (0 = the hardware's)
#
# TLS: a self-signed certificate for mail.<base_domain> is made on enable so
# STARTTLS/IMAPS work from day one; the certificates feature will replace it.
# The DNS feature publishes MX, A and SPF for the mail domains (dns_records).
#
# Postfix:  inbound 25 (STARTTLS may), submission 587 (TLS, SASL via Dovecot),
#           virtual mailboxes looked up in identity.accounts (pgsql), LMTP to Dovecot.
# Dovecot:  IMAP 143 (STARTTLS) / 993, LMTP on a postfix socket, SQL passdb/userdb
#           against identity, maildir under mailbox_root.

sub secrets_dir   { return $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }
sub password_file { return secrets_dir() . '/mail.password' }
sub tls_dir       ($self) { return $self->{tls_dir} // $ENV{HEARTH_TLS_DIR} // '/etc/hearth/tls' }
sub postfix_dir   ($self) { return $self->{postfix_dir} // $ENV{HEARTH_POSTFIX_DIR} // '/etc/postfix' }
sub dovecot_dir   ($self) { return $self->{dovecot_dir} // $ENV{HEARTH_DOVECOT_DIR} // '/etc/dovecot' }
sub postfix_queue ($self) { return $self->{postfix_queue} // $ENV{HEARTH_POSTFIX_QUEUE} // '/var/spool/postfix' }
sub grants_state_file ($self) { return $self->{grants_state} // $ENV{HEARTH_MAIL_GRANTS_STATE} // '/var/lib/hearth/mail-grants.sql' }
sub runner        ($self) { return $self->{runner} // \&run_cmd }

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner db tls_dir postfix_dir dovecot_dir postfix_queue probe connect migrate dns now dns_probe resolver resolv_conf oauth_tables dkim_dir followed_file dkim_archive_dir domains_rows) }

sub verbs ($self) {
    return (
        { name => 'status', summary => 'are postfix and dovecot answering, how many mailboxes exist, what is queued', code => 'cmd_status', root => 1, read => 1 },
        { name => 'test', args => '<email>', summary => 'send a message to an account here and watch it land in the mailbox', code => 'cmd_test', root => 1 },
        { name => 'queue', summary => 'the postfix queue', code => 'cmd_queue', root => 1, read => 1 },
        { name => 'quota', args => '<email> [<size>|default]', summary => 'a mailbox\'s limit and use; set one (500M, 2G, 1T, 0 = unlimited) or go back to the default', code => 'cmd_quota', root => 1 },
        { name => 'usage', args => '[--json]', summary => 'what every mailbox holds against its limit: asks Dovecot and records it in the realm\'s database (on the node that holds the mail vip; what hearth-mail-usage.timer runs every 10 minutes), then lists it', code => 'cmd_usage', root => 1 },
        { name => 'dkim', summary => 'the DKIM keys: which selector signs, what is published and visible, a rotation under way', code => 'cmd_dkim', root => 1, read => 1 },
        { name => 'dkim', args => 'rotate [--selector NAME]', summary => 'a new key: with the dns feature here it signs at once and the old one stays published for dkim_retire_days (7); otherwise publish the printed records, then activate', code => 'cmd_dkim', root => 1 },
        { name => 'dkim', args => 'activate [--force]', summary => 'sign with the new key once its record is visible in DNS', code => 'cmd_dkim', root => 1 },
        { name => 'dkim', args => 'retire', summary => 'drop the old key now instead of after dkim_retire_days', code => 'cmd_dkim', root => 1 },
        { name => 'dkim', args => 'import <domain> <selector> [--sign] [--force]', summary => 'a key another system signed with (PEM on stdin), so mail keeps matching the record DNS already publishes; --sign uses it at once', code => 'cmd_dkim', root => 1 },
        { name => 'index', args => '[--account <email>] [--all] [--status] | optimize', summary => 'full-text search: build or refresh the Dovecot index for one account or all (the sweep), or show how far it is; only on the node that holds the mail vip; `index optimize` compacts the indexes (what hearth-mail-fts-optimize.timer runs weekly)', code => 'cmd_index', root => 1 },
        { name => 'blocklink', args => 'purge', summary => 'drop click-to-block links older than 90 days and reply-identity records older than 400 (what hearth-mail-blocklink-purge.timer runs)', code => 'cmd_blocklink', root => 1 },
    );
}

# ---- the realm database (quotas live there) --------------------------------------------

sub dbh ($self) { return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load) }
# is the mail schema (mail.quotas) in place? Rendered config must not reference it before it is.
sub quota_table_ok ($self) {
    return $self->{quota_table_ok} if defined $self->{quota_table_ok};
    my ($ok) = eval { $self->dbh->selectrow_array("SELECT to_regclass('mail.quotas') IS NOT NULL") };
    return $self->{quota_table_ok} = ($ok ? 1 : 0);
}
# the account's standing (identity 015, docs/invites.md) where the mail role may read it: a banned account takes no
# mail, whathappened@<base_domain> reaches the administrators, a limited or banned sender is asked about (send_check).
# Asked of the database once per run; until the role holds the grants the maps stay as they were (a query the role may
# not run would refuse every message with a temporary error).
sub standing_ready ($self) {
    return $self->{standing_ready} if defined $self->{standing_ready};
    my ($ok) = eval { $self->dbh->selectrow_array(<<'SQL') };
SELECT has_column_privilege('mail', 'identity.accounts', 'standing', 'SELECT')
   AND has_column_privilege('mail', 'identity.account_roles', 'role', 'SELECT')
   AND has_function_privilege('mail', 'identity.send_check(text)', 'EXECUTE')
SQL
    return $self->{standing_ready} = $ok ? 1 : 0;
}
# is identity 015 in the database (the column and the function): the grants above are made once it is
sub standing_table_ok ($self) { my ($ok) = eval { $self->dbh->selectrow_array("SELECT to_regprocedure('identity.send_check(text)') IS NOT NULL") }; return $ok ? 1 : 0 }
sub _not_banned ($self, $p = '') { return $self->standing_ready ? " AND ${p}standing <> 'banned'" : '' }
# the lock (identity 030, docs/login.md "Locking an account"): a locked account's password opens no mailbox and no submission --
# once the mail role may read accounts.locked_at (granted below when the column is there); mail TO it is still delivered (the
# userdb and the delivery lookups do not ask it)
sub lock_table_ok ($self) { my ($ok) = eval { $self->dbh->selectrow_array("SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'accounts' AND column_name = 'locked_at'") }; return $ok ? 1 : 0 }
sub lock_ready ($self) {
    return $self->{lock_ready} if defined $self->{lock_ready};
    my ($ok) = eval { $self->dbh->selectrow_array("SELECT has_column_privilege('mail', 'identity.accounts', 'locked_at', 'SELECT')") };
    return $self->{lock_ready} = $ok ? 1 : 0;
}
sub _not_locked ($self, $p = '') { return $self->lock_ready ? " AND ${p}locked_at IS NULL" : '' }
# app passwords (identity 031, docs/login.md "App passwords"): IMAP and submission take an app password of scope mail
# before the main password, and the main password only while the account's requirement is off or in its grace -- once the
# mail role may run the three functions (granted below when they are there). Until then the passdb is the one it was.
sub app_pw_table_ok ($self) { my ($ok) = eval { $self->dbh->selectrow_array("SELECT to_regprocedure('identity.app_password_lookup(text,text,text,text)') IS NOT NULL") }; return $ok ? 1 : 0 }
sub app_pw_ready ($self) {
    return $self->{app_pw_ready} if defined $self->{app_pw_ready};
    my ($ok) = eval { $self->dbh->selectrow_array(<<'SQL') };
SELECT has_function_privilege('mail', 'identity.app_password_lookup(text,text,text,text)', 'EXECUTE')
   AND has_function_privilege('mail', 'identity.main_password_allowed(bigint)', 'EXECUTE')
   AND has_function_privilege('mail', 'identity.app_password_main_used(text,text,text)', 'EXECUTE')
SQL
    return $self->{app_pw_ready} = $ok ? 1 : 0;
}
sub _main_allowed ($self, $p = '') { return $self->app_pw_ready ? " AND identity.main_password_allowed(${p}account_id)" : '' }
# The lock and the app-password rule reach Dovecot only when the mail role holds the grants AND the configuration was rendered
# after them. Either missing, the lock is silently not enforced on IMAP and submission (and an app password silently refused,
# the main password never refused) -- so the doctor says so (the review of 2026-12-31, L22). Nothing to say before identity
# 030/031 are in the database, or where the database cannot be asked.
sub passdb_enforcement_problems ($self) {
    return () unless eval { $self->dbh };
    my @p;
    my $how = 'sudo hearth apply on a mail node that reaches the database as a superuser grants it (then hearth apply here renders the passdb again)';
    push @p, "the account lock is not enforced for IMAP and submission: the mail role may not read identity.accounts.locked_at -- $how" if $self->lock_table_ok && !$self->lock_ready;
    push @p, "app passwords are not enforced for IMAP and submission (the main password is never refused there, an app password never taken): the mail role may not run identity.app_password_lookup -- $how" if $self->app_pw_table_ok && !$self->app_pw_ready;
    # the rendered configuration must carry the clause and the passdb Dovecot reads (as root; a run that cannot read the files says nothing of them)
    if (defined(my $text = $self->rendered_passdb_text)) {
        push @p, "Dovecot's configuration was rendered before the lock's grant: its password query does not ask identity.accounts.locked_at -- sudo hearth apply" if $self->lock_ready && $text !~ /locked_at IS NULL/;
        push @p, "Dovecot's configuration was rendered before the app passwords' grants: no app-password passdb -- sudo hearth apply" if $self->app_pw_ready && $text !~ /app_password_lookup/;
    }
    return @p;
}
# what Dovecot reads of the passdb here: 2.4 has the queries inline in conf.d/90-hearth.conf, 2.3 in hearth-sql*.conf.ext;
# undef when none is there (before the first apply) or they cannot be read
sub rendered_passdb_text ($self) {
    my @have = grep { -f $_ && -r _ } ($self->dovecot_dir . '/conf.d/90-hearth.conf', $self->dovecot_dir . '/hearth-sql.conf.ext', $self->dovecot_app_ext_path);
    return undef unless @have;
    return join "\n", map { eval { slurp($_) } // '' } @have;
}
# the two queries beside the main one, in each Dovecot's variables: the app password's (the first four characters of what
# was typed find the one row; Dovecot checks the hash) and the grace's note (run only after the main password checked: one
# security notice a day while the grace runs; it opens nothing by itself -- skip = unauthenticated, nopassword)
sub app_pw_query ($self, $is24) {
    my ($u, $pfx, $ip) = $is24 ? ('%{user}', '%{password | substr(0, 4)}', '%{remote_ip}') : ('%u', '%4w', '%r');
    return "SELECT username AS user, password FROM identity.app_password_lookup('$u', '$pfx', 'mail', '$ip')";
}
sub app_pw_grace_query ($self, $is24) {
    my ($u, $ip) = $is24 ? ('%{user}', '%{remote_ip}') : ('%u', '%r');
    return "SELECT '$u' AS user, NULL AS password, 'Y' AS nopassword FROM identity.app_password_main_used('$u', 'mail', '$ip')";
}
sub dovecot_app_ext_path   ($self) { return $self->dovecot_dir . '/hearth-sql-app.conf.ext' }
sub dovecot_grace_ext_path ($self) { return $self->dovecot_dir . '/hearth-sql-grace.conf.ext' }
sub whathappened ($self) { return 'whathappened@' . lc $self->base_domain }
# apply the mail schema's pending migrations when the database is reachable
sub ensure_schema ($self) {
    my @done = eval { ($self->{migrate} // sub { Hearth::DB::Schema->new(dbh => $self->dbh, cfg => $self->config->load)->apply('mail') })->() };
    delete $self->{quota_table_ok} if @done;
    return @done ? ('mail schema migrated to ' . sprintf('%03d', $done[-1]{version})) : ();
}
# the limits as the realm's database holds them (Hearth::Quotas: mail.quotas, mail.usage, mail.settings), on this module's handle
sub quotas ($self) { require Hearth::Quotas; return $self->{quotas} //= Hearth::Quotas->new(dbh => $self->dbh) }
# the effective default (features.mail.quota) recorded in mail.settings, so a login node can show it beside the rows (every
# mail node writes the same value; a node whose config differs from the pool's rewrites it at each apply -- the doctor's business)
sub record_default_quota ($self) {
    return () unless $self->quota_table_ok;
    my $r = eval { $self->quotas->record_default('mail', $self->quota_mb) };
    return $r ? ('recorded the default mailbox quota (' . _size_text($self->quota_mb) . ") in the realm's database") : ();
}

# ---- the config ----------------------------------------------------------------

sub base_domain ($self) { return lc $self->config->load->{base_domain} }
sub mail_host ($self) { my $h = lc($self->fcfg->{hostname} // 'mail'); return $h =~ /\./ ? $h : "$h." . $self->base_domain }

# the certificate mail serves: the certificates feature's node certificate when
# that feature has one, else the self-signed one made on enable
sub tls_files ($self) {
    my $tls = $self->tls_dir;
    my $cli = $self->cli;
    return ("$tls/node-fullchain.crt", "$tls/node.key", 'certificates') if $cli && $cli->config->is_enabled('certificates') && -f "$tls/node-fullchain.crt" && -f "$tls/node.key";
    return ("$tls/mail.crt", "$tls/mail.key", 'self-signed');
}
# the certificates of the other domains, under scope suite of the certificates feature (docs/certificates.md "Bundles for the whole realm"):
# the node certificate is the realm bundle (suite) -- base_domain and *.base_domain -- and a mail domain of another domain has its
# own bundle, which Postfix (tls_server_sni_maps) and Dovecot (local_name) serve to a client that asks for mail.<domain>.
# [ { host, domain, bundle, crt, key, postfix } ] -- none under scope node, or while no bundle holds the name yet
sub certs_suite ($self) {
    my $cli = $self->cli or return undef;
    return undef unless $cli->config->is_enabled('certificates');
    my $m = eval { $cli->module('certificates') } or return undef;
    return $m->can('suite_scope') && $m->suite_scope ? $m : undef;
}
sub sni_certs ($self) {
    my $certs = $self->certs_suite or return ();
    my $bd = $self->base_domain;
    my @e;
    for my $d (grep { $_ ne $bd } $self->domains) {
        my $f = $certs->files_for("mail.$d") or next;
        next if $f->{bundle} eq 'suite';
        push @e, { host => "mail.$d", domain => $d, bundle => $f->{bundle}, crt => $f->{crt}, key => $f->{key}, postfix => $f->{postfix} };
    }
    return @e;
}
sub sni_file ($self) { return $self->postfix_dir . '/hearth-sni' }
# Postfix's map: one line per name, the file holding the key and then the chain (the certificates feature writes postfix.pem)
sub postfix_sni_text ($self) {
    return "# Managed by hearth (mail feature, certificates scope suite) -- do not edit.\n# tls_server_sni_maps: the certificate Postfix shows a client that asks for this name.\n"
         . join('', map { "$_->{host} $_->{postfix}\n" } $self->sni_certs);
}
# Dovecot's: a local_name block per name with its own certificate (2.4 and 2.3 spell the settings differently)
sub dovecot_sni_block ($self, $is24) {
    return join '', map { my $e = $_; $is24
        ? "local_name $e->{host} {\n  ssl_server_cert_file = $e->{crt}\n  ssl_server_key_file = $e->{key}\n}\n"
        : "local_name $e->{host} {\n  ssl_cert = <$e->{crt}\n  ssl_key = <$e->{key}\n}\n" } $self->sni_certs;
}
# the names the certificate must cover (for the certificates feature)
sub tls_names ($self) { return ($self->mail_host, 'imap.' . $self->base_domain, 'smtp.' . $self->base_domain) }
# the firewall feature: smtp in, submission when on, imap and imaps; the edge listeners only from the edges;
# with a vip, LMTP and SASL only from the vip's network (the other mail nodes' postfix)
sub firewall_ports ($self) {
    my %e = $self->edge_ports;
    my $net = $self->vip_net;
    return ((map { { port => $_, proto => 'tcp' } } (25, ($self->submission ? (587) : ()), 143, 993)),
            (map { { port => $e{$_}, proto => 'tcp', from => [ map { /\// ? $_ : "$_/32" } $self->edges ] } } sort { $a <=> $b } keys %e),
            (defined $net ? (map { { port => $_, proto => 'tcp', from => [$net] } } lmtp_port(), sasl_port()) : ()));
}

# Behind an edge (fleet.edges): a second listener per port that speaks the PROXY protocol -- the client's
# address rides in front of the bytes, so Postfix's and Dovecot's logs, rspamd and the sign-in checks see
# the client, not the edge. Only the edges may claim an address that way (haproxy_trusted_networks, and
# the firewall opens these ports to the edges alone). `hearth status --json` tells the edge the ports.
my %EDGE_PORT = (25 => 10025, 587 => 10587, 143 => 10143, 993 => 10993);
sub edges ($self) { return $self->config->edges }
# the addresses Postfix relays for without a sign-in (mynetworks): loopback, plus features.mail.relay_from -- the realm's own
# nodes, so the login trio's invitation, recovery and confirmation mails to an outside address go out through the mail vip
# (a recipient in the realm's domains was always accepted; an outside one answered "Relay access denied"). An address or
# a CIDR each; the edges' PROXY listener judges the real client, so nothing here opens the door to the internet.
sub relay_from ($self) { my $v = $self->fcfg->{relay_from}; return grep { defined && length } (ref $v eq 'ARRAY' ? @$v : defined $v ? ($v) : ()) }
sub relay_from_problem ($v) {
    return "relay_from: '$v' is not an IPv4/IPv6 address or network (a.b.c.d, a.b.c.d/nn, [x::y], [x::y]/nn)"
        unless $v =~ m{^\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?$} || $v =~ m{^\[[0-9A-Fa-f:.]+\](?:/\d{1,3})?$};
    return undef;
}
sub mynetworks ($self) { return join ' ', '127.0.0.0/8', '[::1]/128', grep { !relay_from_problem($_) } $self->relay_from }
sub edge_ports ($self) {
    return () unless $self->edges;
    return map { $_ => $EDGE_PORT{$_} } (25, ($self->submission ? (587) : ()), 143, 993);
}
sub status_extra ($self) { my %e = $self->edge_ports; return { (%e ? (edge_ports => \%e) : ()) } }

# XOAUTH2: Roundcube (and any client the login service issued a token to) signs in to IMAP and
# submission with the token; Dovecot asks the login service whether it is live (passdb oauth2,
# introspection as a bearer). On when the login feature runs here, or features.mail.oauth_url says where
# it runs, or the login's tables are in the identity schema (it runs elsewhere in the realm: login.<base_domain>);
# features.mail.oauth: false turns it off.
sub oauth_url ($self) {
    my $u = $self->fcfg->{oauth_url};
    return $u =~ s{/+$}{}r if defined $u && length $u;
    if ($self->config->is_enabled('login')) {
        my $f = $self->config->load->{features}{login};
        return ((ref $f eq 'HASH' ? $f->{listen} : undef) // 'http://127.0.0.1:8081') =~ s{/+$}{}r;
    }
    # the login elsewhere in the realm (a mail pool behind a web pool): the node that runs it made the OAuth tables in
    # the identity schema, so Dovecot asks the realm's login at its public name -- https when this node has certificates
    return ($self->config->is_enabled('certificates') ? 'https' : 'http') . '://login.' . $self->base_domain if $self->login_tables;
    return undef;
}
# are the login's OAuth tables in the identity schema (1/0; a test sets {oauth_tables}); asked once per run
sub login_tables ($self) {
    return $self->{oauth_tables} if exists $self->{oauth_tables};
    require Hearth::Identity::Store;
    my $ok = eval { Hearth::Identity::Store->new(dbh => $self->dbh)->oauth_table_ok };
    return $self->{oauth_tables} = $ok ? 1 : 0;
}
sub oauth_on ($self) { return 0 if exists $self->fcfg->{oauth} && !bool($self->fcfg->{oauth}); return defined $self->oauth_url ? 1 : 0 }
# the 2.3 settings file (passdb oauth2 reads its settings from a file of their own)
sub dovecot_oauth2_ext ($self) {
    return "# Managed by hearth (mail feature) -- do not edit. Dovecot 2.3 oauth2 passdb: is this token live? Ask the login service.\n"
         . "introspection_mode = auth\nintrospection_url = " . $self->oauth_url . "/oauth/introspect\nusername_attribute = username\nactive_attribute = active\nactive_value = true\n";
}
# the certificates feature (re)issued the node certificate: point at it and reload
sub tls_changed ($self) {
    my @c = $self->prepare;                               # re-render (nothing changes when the paths are the same)
    $self->{postfix_changed} = 1; $self->{dovecot_reload} = 1;
    push @c, $self->reconcile;
    return @c;
}
# the mail domains: base_domain, features.mail.domains, and the domains table's mail rows (Hearth::Domains::Source: a domain
# added through the domains API is a mail domain here without a config edit; one being removed is not, so its mail is
# refused at RCPT from then on)
# ... less the tombstones (a domain removing or removed through the domains API: identity 023), the config's own too -- the
# base domain never
sub domains ($self) {
    my $d = $self->fcfg->{domains} // [];
    my %seen;
    my @l = grep { !$seen{$_}++ } ($self->base_domain, map { lc } (ref $d eq 'ARRAY' ? @$d : ($d)), $self->table_domains);
    require Hearth::Domains::Source;
    return Hearth::Domains::Source::subtract(\@l, [ $self->tombstoned_domains ], $self->base_domain);
}
sub tombstoned_domains ($self) { require Hearth::Domains::Source; return Hearth::Domains::Source::out_of_mail(Hearth::Domains::Source::for_module($self)) }
sub config_domains ($self) { my $d = $self->fcfg->{domains} // []; my %seen; return grep { !$seen{$_}++ } ($self->base_domain, map { lc } (ref $d eq 'ARRAY' ? @$d : ($d))) }
sub table_domains ($self) { require Hearth::Domains::Source; return Hearth::Domains::Source::mail(Hearth::Domains::Source::for_module($self)) }
sub mailbox_root ($self) { return $self->fcfg->{mailbox_root} // '/var/mail/vhosts' }

# ---- several mail nodes (docs/mail.md, "Several mail nodes") -------------------------------------
# The mailbox root may be shared storage (features.mail.storage: local | shared | auto, Hearth::Storage):
# Dovecot then keeps its indexes on this node and writes for a network filesystem, and the units refuse to
# start without the mount. The mailbox side of a pool is active/passive behind features.mail.vip
# (Hearth::VIP): Postfix on every mail node delivers over LMTP and asks SASL at the vip, so IMAP, delivery
# and authentication fail over together; Postfix itself accepts and signs on every node. Neither set: one
# node, today's sockets, nothing changes.
sub storage_mode   ($self) { return Hearth::Storage::mode($self) }
sub storage_shared ($self) { return $self->{storage_shared} //= (Hearth::Storage::shared($self, $self->mailbox_root) ? 1 : 0) }
sub index_root { return $ENV{HEARTH_DOVECOT_INDEXES} // '/var/lib/dovecot/indexes' }
# remembered while the root is shared: a shared root that turns up on the root filesystem is a missing
# mount, never a reason to render for local storage (prod's 2026-09-25 bug: one node mounted as root,
# mail silently unreadable)
sub storage_state_file ($self) { return $self->{storage_state} // $ENV{HEARTH_MAIL_STORAGE_STATE} // '/var/lib/hearth/mail-storage' }
sub storage_was_shared ($self) { my $f = $self->storage_state_file; return (-f $f && slurp($f) =~ /^shared/) ? 1 : 0 }
sub storage_lost ($self) { return ($self->storage_mode eq 'auto' && !$self->storage_shared && $self->storage_was_shared) ? 1 : 0 }
sub storage_text ($self) { return $self->storage_shared ? 'shared (' . (Hearth::Storage::fstype($self->mailbox_root) // 'storage: shared') . ')' : 'local' }
sub vip      ($self) { return Hearth::VIP::of($self) }
sub vip_held ($self) { return Hearth::VIP::held($self) ? 1 : 0 }
sub lmtp_port { return 24 }
sub sasl_port { return 12345 }
# the network the vip lives in, read off this node's own interfaces: where LMTP and SASL may come from
sub interface_nets ($self) {
    my ($rc, $out) = $self->runner->('ip', '-4', '-o', 'addr', 'show', 'scope', 'global');
    return () if $rc != 0;
    return map { m{inet (\d+\.\d+\.\d+\.\d+/\d+)} ? $1 : () } split /\n/, $out // '';
}
sub vip_net ($self) {
    my $vip = $self->vip // return undef;
    $self->{vip_net} = _net_containing($vip, $self->interface_nets) unless exists $self->{vip_net};
    return $self->{vip_net};
}
sub _ip_int ($ip) { my @o = split /\./, $ip; return (($o[0] << 24) | ($o[1] << 16) | ($o[2] << 8) | $o[3]) }
sub _net_containing ($ip, @cidrs) {
    for my $c (@cidrs) {
        my ($a, $bits) = $c =~ m{^(\d+\.\d+\.\d+\.\d+)/(\d+)$} or next;
        next if $bits > 32;
        my $mask = $bits == 0 ? 0 : (0xFFFFFFFF << (32 - $bits)) & 0xFFFFFFFF;
        next unless (_ip_int($ip) & $mask) == (_ip_int($a) & $mask);
        my $n = _ip_int($a) & $mask;
        return join('.', ($n >> 24) & 255, ($n >> 16) & 255, ($n >> 8) & 255, $n & 255) . "/$bits";
    }
    return undef;
}
# LMTP and SASL for Postfix: the sockets in Postfix's queue on one node; with a vip, inet listeners on every
# address (the vip is on this node only while it holds it, so the vip itself is never bound). 2.3 and 2.4
# spell these the same.
sub postfix_endpoints_block ($self) {
    my $queue = $self->postfix_queue;
    my $vip = $self->vip;
    return "service lmtp {\n  unix_listener $queue/private/dovecot-lmtp {\n    mode = 0600\n    user = postfix\n    group = postfix\n  }\n}\nservice auth {\n  unix_listener $queue/private/auth {\n    mode = 0660\n    user = postfix\n    group = postfix\n  }\n}" unless defined $vip;
    return "# the mailbox endpoint is the pool's vip ($vip): every mail node's postfix delivers and asks SASL there\n"
         . "service lmtp {\n  inet_listener lmtp {\n    port = " . lmtp_port() . "\n  }\n}\nservice auth {\n  inet_listener sasl {\n    port = " . sasl_port() . "\n  }\n}";
}
# Dovecot on shared storage (doc.dovecot.org, "NFS"): the indexes stay on this node (2.4 mail_index_path,
# 2.3 INDEX= in mail_location), nothing is mmapped, every write is fsynced, locks are fcntl (the default,
# written out because it must stay so: lockd carries them to the other nodes). Not mail_nfs_index or
# mail_nfs_storage: the 2.4 documentation says to leave them off. Appended to a line, so nothing is
# rendered -- not even a blank line -- when the storage is local.
sub shared_storage_block ($self, $is24) {
    return '' unless $self->storage_shared;
    my $idx = $self->fts_shared_index ? $self->mailbox_root . '/.indexes' : index_root();
    my $where = $self->fts_shared_index ? "beside the mail (fts_index: the pool shares them, the backup carries them)" : "stay on this node";
    return "\n# shared storage (features.mail.storage): the maildirs are the same on every node of the pool, so the indexes\n# $where, nothing is mmapped, every write is fsynced, locks are fcntl\n"
         . ($is24 ? "mail_index_path = $idx/%{user|domain}/%{user|username}\n" : '')
         . "mmap_disable = yes\nmail_fsync = always\nlock_method = fcntl";
}
sub shared_index_23 ($self) { return $self->storage_shared ? ':INDEX=' . index_root() . '/%d/%n' : '' }

sub submission ($self) { return !exists $self->fcfg->{submission} || bool($self->fcfg->{submission}) }
sub dkim ($self) { return !exists $self->fcfg->{dkim} || bool($self->fcfg->{dkim}) }
sub dkim_selector ($self) { return lc($self->fcfg->{dkim_selector} // 'hearth1') }
# a rotation under way: the key that will sign once its record is visible (external DNS only),
# and the key that signed before, published a while longer for mail still in transit
sub dkim_next     ($self) { my $n = $self->fcfg->{dkim_next}; return defined $n && length $n ? lc $n : undef }
sub dkim_retiring ($self) { my $r = $self->fcfg->{dkim_retiring}; return ref $r eq 'HASH' && defined $r->{selector} && length $r->{selector} ? { selector => lc $r->{selector}, since => ($r->{since} // 0) + 0 } : undef }
sub dkim_retire_days ($self) { return $self->fcfg->{dkim_retire_days} // 7 }
sub dkim_selectors ($self) { my %s; return grep { !$s{$_}++ } grep { defined } $self->dkim_selector, $self->dkim_next, ($self->dkim_retiring // {})->{selector} }
sub now ($self) { return $self->{now} ? $self->{now}->() : time }
sub dkim_dir ($self) { return $self->{dkim_dir} // $ENV{HEARTH_DKIM_DIR} // '/etc/hearth/dkim' }
sub opendkim_conf_path ($self) { return $self->{opendkim_conf} // $ENV{HEARTH_OPENDKIM_CONF} // '/etc/opendkim.conf' }
sub dmarc_policy ($self) { return lc($self->fcfg->{dmarc_policy} // 'none') }
# the click-to-block link (Hearth::Mail::BlockLink): off (default) | header | body | both
sub block_link     ($self) { return lc($self->fcfg->{block_link} // 'off') }
sub block_link_on  ($self) { return $self->block_link =~ /^(header|body|both)$/ ? 1 : 0 }
sub block_link_url ($self) { my $u = $self->fcfg->{block_link_url} // ('https://login.' . $self->base_domain); $u =~ s{/+$}{}; return $u }
# the calendar's mail links (the same milter, docs/calendar.md "Mail links"): undef while off, else { url, ttl_days, excerpt_chars }
sub calendar_links ($self) { require Hearth::Mail::BlockLink; return Hearth::Mail::BlockLink::calendar_settings($self->fcfg, lc($self->base_domain)) }
# the milter runs for either the block link or the calendar links
sub milter_on ($self) { return ($self->block_link_on || $self->calendar_links) ? 1 : 0 }
# the reply identity (Hearth::Mail::BlockLink, docs/mail.md "Reply from the alias"): on whenever the milter runs, unless
# features.mail.reply_identity is false; it puts the milter first on the submission service, before opendkim
sub reply_identity ($self) { return ($self->milter_on && !(exists $self->fcfg->{reply_identity} && !bool($self->fcfg->{reply_identity}))) ? 1 : 0 }
sub blocklink_unit  { return 'hearth-mail-blocklink.service' }
sub blocklink_timer { return 'hearth-mail-blocklink-purge.timer' }
sub blocklink_port  { return 8893 }
sub blocklink_user  { return 'hearth-mail' }
# the milter's unit and the purge timer run only while the link is on; the usage timer always (every node of a pool
# runs it, the vip holder alone asks Dovecot)
sub usage_timer { return 'hearth-mail-usage.timer' }
sub units ($self) { return ($self->milter_on ? (blocklink_unit(), blocklink_timer()) : (), $self->fts ? (fts_timer()) : (), usage_timer()) }
# the default mailbox quota in MB (0: unlimited); features.mail.quota like 500M, 2G, 1T, 0 -- 100 GB unless set (Hearth::Util DEFAULT_QUOTA)
sub quota_mb ($self) {
    my $q = $self->fcfg->{quota} // DEFAULT_QUOTA;
    return 0 if $q =~ /^(0|unlimited|none)$/i;
    return _parse_size($q) // _parse_size(DEFAULT_QUOTA);
}
sub _parse_size ($s) { return Hearth::Util::parse_size($s) }
sub _size_text ($mb) { return Hearth::Util::size_text($mb) }

sub check ($self) {
    my (@problems, @notes);
    push @problems, grep { defined } map { relay_from_problem($_) } $self->relay_from;
    push @problems, $self->passdb_enforcement_problems;
    my $q = $self->fcfg->{quota} // DEFAULT_QUOTA;
    push @problems, "quota must be like 500M, 2G, 1T or 0 (got '$q')" unless $q =~ /^(0|unlimited|none)$/i || defined _parse_size($q);
    push @problems, "hostname '" . $self->mail_host . "' is not a host name" unless valid_hostname($self->mail_host);
    push @problems, "mail domain '$_' is not a domain name" for grep { !valid_hostname($_) } $self->domains;
    push @problems, 'mailbox_root must be an absolute path' unless $self->mailbox_root =~ m{^/};
    if ($self->dkim && $> == 0) {   # a key opendkim cannot read signs nothing: outbound mail leaves unsigned
        push @problems, "opendkim cannot read the DKIM key $_ (it must be root:opendkim 0640; hearth apply puts it right)" for $self->dkim_keys_unreadable;
    }
    # several mail nodes: the storage setting, the vip, and that they agree
    push @problems, "storage must be local, shared or auto (got '" . $self->storage_mode . "')" unless $self->storage_mode =~ /^(local|shared|auto)$/;
    my $vraw = $self->fcfg->{vip};
    push @problems, "vip '$vraw' is not an IPv4 address" if defined $vraw && length $vraw && !defined $self->vip;
    if (defined(my $vip = $self->vip)) {
        push @problems, 'a vip needs shared storage (the mailboxes must be the same on every node): mount it at ' . $self->mailbox_root . ' (storage: auto sees a network filesystem) or set storage: shared' unless $self->storage_shared;
        push @problems, "the vip $vip is in none of this node's networks (ip -4 addr): LMTP and SASL from the other mail nodes could not be let in" unless defined $self->vip_net;
        push @notes, "this node does not hold the vip $vip: the node that does serves IMAP and delivery and backs the mailboxes up" unless $self->vip_held;
    }
    if (!$self->storage_shared && $self->storage_lost) {      # a shared root that is not mounted is Storage::check's problem below
        push @problems, $self->mailbox_root . ' was on shared storage at the last apply and is on the root filesystem now: the mount is missing (storage: local goes back on purpose)';
    }
    my %sc = Hearth::Storage::check($self, $self->mailbox_root, 'vmail');
    push @problems, @{ $sc{problems} // [] }; push @notes, @{ $sc{notes} // [] };
    my @strays = $self->maildir_strays;
    my $some = sub (@p) { join(', ', @p[0 .. ($#p > 4 ? 4 : $#p)]) . (@p > 5 ? ' and ' . (@p - 5) . ' more' : '') };
    if (my @junk = map { $_->{path} } grep { $_->{kind} eq 'junk' } @strays) {        # a symlink (or a fifo, a socket) in a mailbox root: Dovecot takes it for a folder
        push @problems, 'not a folder, in a mailbox root: ' . $some->(@junk)
            . " -- Dovecot takes every dot entry of a mailbox root for a folder and follows a symlink there: one that leads nowhere or to a file fails every quota count and doveadm index of that mailbox (stat(.dovecot.sieve/tmp): Not a directory); move it out or remove it (.dovecot.sieve is another system's sieve link: Hearth runs none), and copy maildirs in with rsync --exclude='.dovecot.s*'";
    }
    if (my @files = map { $_->{path} } grep { $_->{kind} eq 'file' } @strays) {       # a plain file there: Dovecot skips it, so nothing fails -- a note
        push @notes, 'stray files in a mailbox root: ' . $some->(@files)
            . " -- Dovecot skips a plain file there, nothing fails; remove them when convenient (a .nfs* name is the NFS client's leftover of a file deleted while still open: one younger than a day is not named here)";
    }
    if ((my %e = $self->edge_ports) && !$self->config->is_enabled('firewall')) {
        push @problems, 'fleet.edges is set but the firewall feature is off: the edge listeners (' . join(', ', sort { $a <=> $b } values %e)
            . ') would take the PROXY protocol, and so a client address, from anyone who reaches them -- hearth enable firewall opens them to the edges only';
    }
    push @problems, "dkim_selector '" . $self->dkim_selector . "' must be letters, digits and dashes" unless $self->dkim_selector =~ /^[a-z0-9][a-z0-9-]*$/;
    push @problems, "dkim_next '" . $self->dkim_next . "' must be letters, digits and dashes" if defined $self->dkim_next && $self->dkim_next !~ /^[a-z0-9][a-z0-9-]*$/;
    push @problems, "dkim_retiring.selector '" . $self->dkim_retiring->{selector} . "' must be letters, digits and dashes" if $self->dkim_retiring && $self->dkim_retiring->{selector} !~ /^[a-z0-9][a-z0-9-]*$/;
    push @problems, "dkim_retire_days must be a whole number of days (got '" . $self->dkim_retire_days . "')" unless $self->dkim_retire_days =~ /^\d+$/;
    push @notes, 'a new DKIM key (' . $self->dkim_next . ') is waiting: publish its record (hearth mail dkim shows it), then hearth mail dkim activate' if $self->dkim && defined $self->dkim_next;
    push @problems, "fts_index must be auto, shared or local (got '" . $self->fts_index_mode . "')" unless $self->fts_index_mode =~ /^(auto|shared|local)$/;
    push @problems, "fts_lowmemory must be a whole number of MB (got '" . $self->fts_lowmemory . "')" unless $self->fts_lowmemory =~ /^\d+$/;
    push @problems, "fts_maxthreads must be 0 or a number of threads (got '" . $self->fts_maxthreads . "')" unless $self->fts_maxthreads =~ /^\d+$/;
    if (bool($self->fcfg->{fts} // 1) && !$self->dovecot_is_24) { push @notes, 'features.mail.fts needs Dovecot 2.4 (this node runs ' . $self->dovecot_version . '): no full-text index' }
    if ($self->fts) {
        if (!-e fts_module()) { push @problems, 'fts is on but the Dovecot plugin is missing (' . fts_module() . '): sudo hearth apply installs dovecot-fts-xapian' }
        my $sf = $self->fts_state_file;
        my $st = -f $sf ? slurp($sf) : '';
        if ($st =~ /^failed\s+(\d+)\s+(.*)/m) { push @problems, "the last full-text sweep failed (" . scalar(localtime $1) . "): $2 -- hearth mail index --all" }
        elsif ($st !~ /^done\b/m) { push @notes, 'full-text search is on but the sweep has not run here: the node that holds the mail vip runs sudo hearth mail index --all once' if $self->vip_held }
    }
    # a mailbox over its limit cannot take or move mail (Dovecot refuses the copy; a webmail client's words hide the cause): the
    # doctor names it, from the usage the vip holder records (docs/mail.md, "Quotas") -- nothing to say without the table
    if (my $q = eval { $self->quotas }) {
        if (eval { $q->usage_ok('mail') }) {
            my @over = eval { $q->over_quota('mail', $self->quota_mb) };
            if (@over) {
                push @problems, scalar(@over) . ' mailbox' . (@over == 1 ? ' is' : 'es are') . ' over quota and cannot take or move mail: '
                    . join(', ', map { "$_->{email} (" . bytes_text($_->{bytes}) . ' of ' . _size_text($_->{limit_mb}) . ')' } @over)
                    . ' -- hearth mail quota <email> <size> raises one, features.mail.quota everyone';
            }
            elsif (!keys %{ (eval { $q->usages('mail') }) // {} } && $self->vip_held && ($self->mailbox_count // 0) > 0) {
                push @notes, 'what the mailboxes hold is not recorded yet (sudo hearth mail usage; hearth-mail-usage.timer runs it every 10 minutes)';
            }
        }
    }
    push @problems, "dmarc_policy must be none, quarantine or reject (got '" . $self->dmarc_policy . "')" unless $self->dmarc_policy =~ /^(none|quarantine|reject)$/;
    push @problems, "block_link must be off, header, body or both (got '" . $self->block_link . "')" unless $self->block_link =~ /^(off|header|body|both)$/;
    push @problems, "block_link_url must be an http(s) URL (got '" . $self->block_link_url . "')" unless $self->block_link_url =~ m{^https?://[A-Za-z0-9.\[\]:_-]+(?::\d+)?(?:/\S*)?$};
    if ($self->block_link_on && !defined $self->fcfg->{block_link_url} && $self->cli && !eval { $self->cli->config->is_enabled('login') }) {
        push @notes, 'block_link points at ' . $self->block_link_url . ' but the login feature is not enabled here: set block_link_url to the node that runs it';
    }
    push @notes, 'reply_identity is set but the milter does not run here (block_link and calendar_links are off): replies keep their From' if exists $self->fcfg->{reply_identity} && bool($self->fcfg->{reply_identity}) && !$self->milter_on;
    if (my $cl = $self->calendar_links) {
        push @problems, "calendar_links.url must be an http(s) URL (got '$cl->{url}')" unless $cl->{url} =~ m{^https?://[A-Za-z0-9.\[\]:_-]+(?::\d+)?(?:/\S*)?$};
        push @notes, 'calendar_links is on: it records a link only for accounts that switched it on in the calendar (the calendar feature somewhere in the realm migrates the tables)';
    }
    my $cfg = eval { $self->config->load };
    push @notes, 'mail needs the database (hearth enable db)' unless $cfg && ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    if (my $dbm = eval { $self->db_module }) { push @problems, $dbm->role_doctor('mail', file => password_file()) }   # a database elsewhere: does the role open it?
    push @notes, 'TLS uses a self-signed certificate until the certificates feature replaces it (sudo hearth enable certificates)' if ($self->tls_files)[2] eq 'self-signed' && -f ($self->tls_files)[0];
    # daemons that run but do not answer are a problem a unit check misses
    if ($self->_active('postfix.service')) { my $b = $self->banner(25); push @problems, 'postfix is running but smtp (25) does not answer' unless defined $b && $b =~ /^220/ }
    if ($self->_active('dovecot.service')) {
        my $b = $self->banner(143); push @problems, 'dovecot is running but imap (143) does not answer' unless defined $b && $b =~ /^\* OK/;
        if (defined $self->vip) {                       # the pool's endpoints, probed on this node like everything else (the vip is the edge's business)
            my $l = $self->banner(lmtp_port()); push @problems, 'dovecot is running but lmtp (' . lmtp_port() . ') does not answer' unless defined $l && $l =~ /^220/;
            push @problems, 'dovecot is running but the sasl listener (' . sasl_port() . ') does not answer' unless $self->port_open(sasl_port());
        }
    }
    if ($self->milter_on && $self->_active(blocklink_unit())) { push @problems, 'the block-link milter is running but does not answer on 127.0.0.1:' . blocklink_port() . ' (hearth logs mail)' unless $self->port_open(blocklink_port()) }
    return Hearth::Exporters::merge_check($self, { problems => \@problems, notes => \@notes });
}

# what the dns feature publishes for us: MX + A for the mail host, SPF for every domain -- and the same
# MX and SPF under a wildcard, for every account's own domain (ann.example.com): one record for them all,
# nothing per account. The wildcard never shadows a name that has records of its own (login, mail, ...):
# that is how DNS works, and t/10-dns.t and the CI prove it. No wildcard DMARC: _dmarc.ann.example.com
# hits the wildcard TXT, which is no DMARC record, so verifiers fall back to _dmarc.example.com -- the
# policy of the domain, which is what we want (the fleet this was written for publishes the same shape).
sub dns_records ($self) {
    my $mx = $self->mail_host;
    my @r;
    for my $zone ($self->domains) {
        for my $name ('@', '*') {
            push @r, { zone => $zone, name => $name, type => 'MX', content => "10 $mx" };
            push @r, { zone => $zone, name => $name, type => 'TXT', content => '"v=spf1 mx -all"' };
        }
    }
    my %seen;
    for my $h (grep { !$seen{$_}++ } $self->tls_names) {                  # mail., imap., smtp. -- the names the certificate carries
        # content undef = public_ip; a mail host of another name (hostname: mx.other.example) travels under its parent domain, and the
        # dns node files it by name under a zone it serves (Hearth::DNS::Records::home)
        push @r, { zone => Hearth::DNS::Records::home($h, $self->base_domain), name => $h, type => 'A', content => undef };
    }
    for my $zone ($self->domains) {
        push @r, { zone => $zone, name => '_dmarc', type => 'TXT', content => '"v=DMARC1; p=' . $self->dmarc_policy . "; rua=mailto:postmaster\@$zone\"" };
        if ($self->dkim) {                                                     # the signing key, and any rotating in or out
            for my $sel ($self->dkim_selectors) {
                my $p = $self->dkim_public_key($zone, $sel) or next;
                push @r, { zone => $zone, name => "$sel._domainkey", type => 'TXT', content => _txt_chunks("v=DKIM1; k=rsa; p=$p") };
            }
        }
    }
    return @r;
}
# a TXT record longer than 255 bytes is several quoted strings
sub _txt_chunks ($s) { return join ' ', map { "\"$_\"" } ($s =~ /(.{1,255})/g) }

# the base64 body of the domain's DKIM public key (the signing selector's unless given), or undef before the key exists
sub dkim_public_key ($self, $zone, $sel = undef) {
    my $f = $self->dkim_dir . "/$zone/" . ($sel // $self->dkim_selector) . '.public';
    return undef unless -f $f;
    my $pem = slurp($f);
    $pem =~ s/-----(BEGIN|END) PUBLIC KEY-----//g;
    $pem =~ s/\s+//g;
    return length $pem ? $pem : undef;
}

sub opendkim_conf ($self) {
    my $dir = $self->dkim_dir;
    return <<"EOT";
# Managed by hearth (mail feature) -- do not edit; change features.mail and run `hearth apply`.
Syslog                  yes
SyslogSuccess           yes
UMask                   007
Canonicalization        relaxed/simple
Mode                    sv
SubDomains              no
OversignHeaders         From
UserID                  opendkim
Socket                  inet:8891\@127.0.0.1
PidFile                 /run/opendkim/opendkim.pid
TrustAnchorFile         /usr/share/dns/root.key
KeyTable                $dir/KeyTable
SigningTable            refile:$dir/SigningTable
InternalHosts           $dir/TrustedHosts
ExternalIgnoreList      $dir/TrustedHosts
EOT
}
sub dkim_tables ($self) {
    my ($dir, $sel) = ($self->dkim_dir, $self->dkim_selector);
    my (@key, @sign);
    for my $zone ($self->domains) {
        for my $s ($self->dkim_selectors) {                                       # every key on disk is known to opendkim (a verifier may ask), one signs
            next if $s ne $sel && !-f "$dir/$zone/$s.private";
            push @key, "$s._domainkey.$zone $zone:$s:$dir/$zone/$s.private";
        }
        # mail from an account's own domain (shop@ann.example.com) is signed with the domain's key, d=example.com:
        # relaxed alignment (DMARC's default) counts that as aligned, and the own domains have no key of their own
        push @sign, "*\@$zone $sel._domainkey.$zone", "*\@*.$zone $sel._domainkey.$zone";
    }
    return (join("\n", @key) . "\n", join("\n", @sign) . "\n", "127.0.0.1\n::1\nlocalhost\n");
}
# ---- rendered files --------------------------------------------------------------

sub pgsql_cf ($self, $pw, $query) {
    my $s = Hearth::DB::Client::settings($self->config->load);
    return "# Managed by hearth (mail feature) -- do not edit.\nhosts = $s->{host}:$s->{port}\nuser = mail\npassword = $pw\ndbname = $s->{name}\nquery = $query\n";
}
sub mailbox_query ($self = undef) { "SELECT 1 FROM identity.accounts WHERE lower(email) = lower('%s') AND status = 'active'" . ($self ? $self->_not_banned : '') }

# Every account's own domain (docs/mail.md): ann@example.com owns ann.example.com, and any address at
# it is hers -- the masked addresses she hands out. In SQL the domain is the address with the @ made a
# dot (Hearth::Util::own_domain is the same rule in Perl); only accounts under a mail domain have one,
# since Postfix must not take mail for a domain it never serves. The three maps below share the rule:
# the domain map accepts the domain, the alias map routes everything at it to the account unless an
# exact row says otherwise, the sender map lets the account send from it. No row per account: the rule
# is the data, so a new account has its domain the moment it exists.
sub own_domains_in ($self) { return 'IN (' . join(', ', map { "'$_'" } $self->domains) . ')' }     # domains are checked host names: nothing to quote
sub _own_domain_arm ($self, $key) { return "replace(lower(email), '\@', '.') = $key AND split_part(lower(email), '\@', 2) " . $self->own_domains_in }
# virtual_mailbox_domains, next to the mail domains themselves: is this an account's own domain?
sub domain_query ($self) { return "SELECT 1 FROM identity.accounts WHERE status = 'active' AND " . $self->_own_domain_arm("lower('%s')") }
# An alias delivers to its account's address, or forwards outside. Postfix looks the full address up
# first and the domain's catch-all (@domain) only when that finds nothing, so an account's own address
# maps to itself here: without that row a catch-all would take the account's mail. The last arm is the
# account's own domain as an implicit catch-all -- Postfix asks for '@ann.example.com' once the full
# address found nothing -- unless an explicit catch-all row for that domain exists (two answers would
# deliver twice).
# A banned account (identity 015) is in none of the arms, so its address, its own domain and its aliases are unknown
# here and refused at RCPT; whathappened@<base_domain> is every administrator's (the last arm).
sub alias_query ($self) {
    my ($nb, $nba) = ($self->_not_banned, $self->_not_banned('a.'));
    my $q = "SELECT coalesce(l.forward_to, a.email) FROM identity.aliases l JOIN identity.accounts a ON a.account_id = l.account_id WHERE lower(l.address) = lower('%s') AND l.enabled AND a.status = 'active'$nba"
  . " UNION SELECT email FROM identity.accounts WHERE lower(email) = lower('%s') AND status = 'active'$nb"
  . " UNION SELECT email FROM identity.accounts WHERE status = 'active'$nb AND " . $self->_own_domain_arm("substr(lower('%s'), 2)") . " AND left('%s', 1) = '\@'"
  . " AND NOT EXISTS (SELECT 1 FROM identity.aliases x WHERE lower(x.address) = lower('%s') AND x.enabled)";
    # whathappened@<base_domain> and the role addresses (postmaster, abuse, hostmaster, ...: Hearth::Identity::Invites::
    # routed_names) reach every administrator -- unless an account or an alias row holds the address already
    if ($self->standing_ready) {
        my $bd = lc $self->base_domain;
        my $in = join(', ', map { "'$_\@$bd'" } Hearth::Identity::Invites::routed_names());
        $q .= " UNION SELECT a.email FROM identity.accounts a WHERE lower('%s') IN ($in) AND a.status = 'active'$nba"
            . " AND EXISTS (SELECT 1 FROM identity.account_roles r WHERE r.account_id = a.account_id AND r.role = 'admin')"
            . " AND NOT EXISTS (SELECT 1 FROM identity.accounts y WHERE lower(y.email) = lower('%s'))"
            . " AND NOT EXISTS (SELECT 1 FROM identity.aliases x WHERE lower(x.address) = lower('%s'))";
    }
    return $q;
}
# smtpd_sender_login_maps: who may send from an address (submission, reject_authenticated_sender_login_mismatch).
# The account itself, the account an alias belongs to (an exact one, or a catch-all when Postfix falls back to
# '@domain'), and the account whose own domain the address is under. The login name Dovecot hands Postfix
# is the account's address.
sub sender_query ($self) {
    "SELECT email FROM identity.accounts WHERE lower(email) = lower('%s') AND status = 'active'"
  . " UNION SELECT a.email FROM identity.aliases l JOIN identity.accounts a ON a.account_id = l.account_id WHERE lower(l.address) = lower('%s') AND a.status = 'active'"
  . " UNION SELECT email FROM identity.accounts WHERE status = 'active' AND " . $self->_own_domain_arm("substr(lower('%s'), 2)") . " AND left('%s', 1) = '\@'"
}
# A paused alias is refused at RCPT time, whatever else would take the address: a check_recipient_access
# map in front of the permits. (An alias absent from the alias map is merely unknown -- 550 by itself, but
# with a catch-all at the domain the catch-all would deliver it; and an alias that maps to itself is a
# listed recipient Postfix accepts and bounces afterwards: backscatter.)
# ...and a banned account's own address and the addresses at its own domain are refused here by name (the same words:
# two rows of different words would be one broken answer)
sub blocked_query ($self = undef) {
    my $q = "SELECT 'REJECT 5.1.1 This address is not accepting mail' FROM identity.aliases WHERE lower(address) = lower('%s') AND NOT enabled";
    $q .= " UNION SELECT 'REJECT 5.1.1 This address is not accepting mail' FROM identity.accounts WHERE standing = 'banned' AND status = 'active'"
        . " AND (lower(email) = lower('%s') OR replace(lower(email), '\@', '.') = split_part(lower('%s'), '\@', 2))" if $self && $self->standing_ready;
    $q .= ' UNION ' . nobody_query() . ' UNION ' . removed_query() if $self && $self->domains_ready;
    return $q;
}
sub removed_cf ($self) { return $self->postfix_dir . '/hearth-removed.cf' }
# A domain removed from the realm (identity 023's tombstone: removing or removed, a config domain too): no mail domain any
# more, and the sender is told so in a sentence of its own instead of "Relay access denied". The base domain never.
sub removed_query () {
    return "SELECT 'REJECT 5.1.2 ' || d.domain || ' was removed from this realm: nobody receives mail at it here' FROM identity.domains d"
         . " WHERE d.domain = split_part(lower('%s'), '\@', 2) AND NOT d.base AND d.state IN ('removing', 'removed')";
}
# A domain of the realm that belongs to no user (docs/domains.md "Assigning"): no catch-all, so nobody receives its mail --
# and the sender is told so in a sentence of its own instead of "User unknown". An account or an alias row at the exact
# address still decides for itself (an alias row, paused or not, answers with the arm above or the alias map); the base
# domain and a domain being removed are not asked here. A catch-all at the domain (an import's forward outside, say) is an
# owner in all but name: the domain is left alone.
sub nobody_query () {
    return "SELECT 'REJECT 5.1.1 Nobody receives mail at ' || d.domain || ' here: the domain has no owner in this realm' FROM identity.domains d"
         . " WHERE d.domain = split_part(lower('%s'), '\@', 2) AND d.account_id IS NULL AND NOT d.base AND d.state IN ('added', 'glue-pending', 'active') AND 'mail' = ANY(d.serves)"
         . " AND NOT EXISTS (SELECT 1 FROM identity.accounts a WHERE lower(a.email) = lower('%s') AND a.status = 'active')"
         . " AND NOT EXISTS (SELECT 1 FROM identity.aliases x WHERE lower(x.address) = lower('%s') OR (lower(x.address) = '\@' || d.domain AND x.enabled))";
}
# may the mail role read the domains table (identity 022 and its grant): until then the map stays as it was (a query
# the role may not run would refuse every message with a temporary error). Asked once per run.
sub domains_ready ($self) {
    return $self->{domains_ready} if defined $self->{domains_ready};
    my ($ok) = eval { $self->dbh->selectrow_array(<<'SQL') };
SELECT has_column_privilege('mail', 'identity.domains', 'serves', 'SELECT')
   AND has_column_privilege('mail', 'identity.domains', 'account_id', 'SELECT')
SQL
    return $self->{domains_ready} = $ok ? 1 : 0;
}
# is identity 022 in the database (the domains table with its serves column): the grant is made once it is
sub domains_table_ok ($self) {
    my ($ok) = eval { $self->dbh->selectrow_array("SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'domains' AND column_name = 'serves'") };
    return $ok ? 1 : 0;
}
# the submission's question about the sender (check_sasl_access): DUNNO, or REJECT for a banned account and for a limited
# one past its daily recipients (identity.send_check counts them). Asked without proxymap: it counts, and a table of a
# service's own restrictions is not one proxymap would open.
sub standing_query { "SELECT identity.send_check('%s')" }
sub standing_cf ($self) { return $self->postfix_dir . '/hearth-standing.cf' }
# what the submission services check per recipient: whathappened@<base_domain> always goes (a banned account may write to
# it), then the sender's standing, then the usual. A main.cf parameter of its own that the services name, since the value
# holds spaces and braces a master.cf -o cannot carry.
sub submission_recipient_restrictions ($self) {
    return 'permit_sasl_authenticated,reject' unless $self->standing_ready;
    return 'check_recipient_access inline:{' . $self->whathappened . '=OK}, check_sasl_access pgsql:' . $self->standing_cf . ', permit_sasl_authenticated, reject';
}

# Dovecot's configuration language changed between 2.3 (Debian 12, Ubuntu 24.04)
# and 2.4 (Debian 13, Ubuntu 26.04): certify, don't pin -- render for the one installed.
# Only an answer from the installed dovecot is remembered: asked before the package is on the box (a check or the
# package list during the first apply), the guess of 2.4 must not stick, or a 2.3 box gets the 2.4 config rendered
# a moment later (the 0.85.0 CI run: "Unknown setting: sql_driver").
sub dovecot_version ($self) {
    return $self->{dovecot_version} if defined $self->{dovecot_version};
    my ($rc, $out) = $self->runner->('dovecot', '--version');
    return $self->{dovecot_version} = $1 if $rc == 0 && $out =~ /^(\d+\.\d+)/;
    return '2.4';
}
sub dovecot_is_24 ($self) { return ($self->dovecot_version // 2.4) >= 2.4 ? 1 : 0 }

# Dovecot's userdb query: uid, gid and home for an active account -- and its quota
# once the mail schema is in place (the account's own row, else features.mail.quota)
sub userdb_sql ($self, $is24) {
    my $root = $self->mailbox_root;
    my $u = $is24 ? '%{user}' : '%u';
    my $def = $self->quota_mb;
    my ($quota, $join) = ('', '');
    if ($self->quota_table_ok) {
        $quota = $is24 ? ", coalesce(q.quota_mb::text || 'M', '" . ($def ? "${def}M" : '0') . "') AS quota_storage_size"
                       : ", '*:storage=' || coalesce(q.quota_mb::text, '$def') || 'M' AS quota_rule";
        $join = ' LEFT JOIN mail.quotas q USING (account_id)';
    }
    return "SELECT 'vmail' AS uid, 'vmail' AS gid, '$root/' || split_part(lower(a.email), '\@', 2) || '/' || split_part(lower(a.email), '\@', 1) AS home$quota"
         . " FROM identity.accounts a$join WHERE lower(a.email) = lower('$u') AND a.status = 'active'";
}
# the userdb's iteration: every active account, so `doveadm ... -A` (quota get, the usage record) and `doveadm user '*'`
# walk the mailboxes without a list from anywhere else
sub userdb_iterate_sql { return "SELECT lower(email) AS user FROM identity.accounts WHERE status = 'active'" }
sub quota_size_24 ($self) { my $d = $self->quota_mb; return $d ? "${d}M" : '0' }

# 2.3: the SQL part lives in its own file (hearth-sql.conf.ext), as 2.3 wants it
sub dovecot_sql_ext ($self, $pw) {
    my $s = Hearth::DB::Client::settings($self->config->load);
    my $root = $self->mailbox_root;
    my $userdb = $self->userdb_sql(0);
    my $iterate = userdb_iterate_sql();
    return <<"EOT";
# Managed by hearth (mail feature) -- do not edit. Dovecot 2.3 SQL passdb/userdb against the identity schema.
driver = pgsql
connect = host=$s->{host} port=$s->{port} dbname=$s->{name} user=mail password=$pw
default_pass_scheme = SHA512-CRYPT
password_query = SELECT lower(a.email) AS user, CASE WHEN c.secret_hash LIKE '_argon2%%' THEN '{' || upper(split_part(c.secret_hash, chr(36), 2)) || '}' || c.secret_hash ELSE c.secret_hash END AS password FROM identity.accounts a JOIN identity.credentials c ON c.account_id = a.account_id AND c.kind = 'password' WHERE lower(a.email) = lower('%u') AND a.status = 'active'@{[ $self->_not_banned('a.') . $self->_not_locked('a.') . $self->_main_allowed('a.') ]}
user_query = $userdb
iterate_query = $iterate
EOT
}

# 2.3: the app passwords' passdb and the grace's note, each in a file of its own (a 2.3 sql passdb reads its query from its args)
sub dovecot_sql_ext_extra ($self, $pw, $which) {
    my $s = Hearth::DB::Client::settings($self->config->load);
    my $q = $which eq 'app' ? $self->app_pw_query(0) : $self->app_pw_grace_query(0);
    return <<"EOT";
# Managed by hearth (mail feature) -- do not edit. Dovecot 2.3 SQL passdb: @{[ $which eq 'app' ? 'app passwords (identity 031)' : 'the app passwords\' grace: a notice when the main password was used' ]}.
driver = pgsql
connect = host=$s->{host} port=$s->{port} dbname=$s->{name} user=mail password=$pw
default_pass_scheme = SHA512-CRYPT
password_query = $q
EOT
}
# 2.3's passdb blocks: the app passwords first, the main password, the grace's note -- or the main one alone before identity 031
sub dovecot_passdbs_23 ($self, $ext) {
    my $mech = $self->oauth_on ? "  mechanisms = plain login\n" : '';
    return "passdb {\n  driver = sql\n  args = $ext\n$mech}\n" unless $self->app_pw_ready;
    return "passdb {\n  driver = sql\n  args = " . $self->dovecot_app_ext_path . "\n${mech}  result_success = return-ok\n  result_failure = continue\n  result_internalfail = continue\n}\n"
         . "passdb {\n  driver = sql\n  args = $ext\n${mech}  result_success = continue-ok\n  result_failure = return-fail\n}\n"
         . "passdb {\n  driver = sql\n  args = " . $self->dovecot_grace_ext_path . "\n${mech}  skip = unauthenticated\n  result_success = return-ok\n  result_failure = return-ok\n  result_internalfail = return-ok\n}\n";
}
sub dovecot_conf_23 ($self) {
    my $root = $self->mailbox_root;
    my $tls = $self->tls_dir;
    my ($crt, $key) = $self->tls_files;
    my $queue = $self->postfix_queue;
    my $ext = $self->dovecot_dir . '/hearth-sql.conf.ext';
    my $qdef = $self->quota_mb;
    return <<"EOT" . $self->dovecot_extras(0);
# Managed by hearth (mail feature) -- do not edit; change features.mail and run `hearth apply`.
# Accounts are the mailboxes: passwords and users come from the identity schema (Dovecot 2.3 syntax).
${\ $self->dovecot_passdbs_23($ext) }@{[ $self->oauth_on ? "passdb {\n  driver = oauth2\n  mechanisms = xoauth2 oauthbearer\n  args = " . $self->dovecot_dir . "/hearth-oauth2.conf.ext\n}\n" : '' ]}userdb {
  driver = sql
  args = $ext
}
mail_location = maildir:$root/%d/%n${\ $self->shared_index_23 }
mail_home = $root/%d/%n
mail_uid = vmail
mail_gid = vmail${\ $self->shared_storage_block(0) }
first_valid_uid = 100
mail_plugins = \$mail_plugins quota
protocol imap {
  mail_plugins = \$mail_plugins imap_quota
}
plugin {
  quota = maildir:User quota
  quota_rule = *:storage=${qdef}M
}
ssl = yes
ssl_cert = <$crt
ssl_key = <$key
${\ $self->dovecot_sni_block(0) }auth_mechanisms = plain login@{[ $self->oauth_on ? ' xoauth2 oauthbearer' : '' ]}
${\ $self->postfix_endpoints_block }
${\ $self->imap_login_block }
protocol lmtp {
  auth_username_format = %Lu
}
EOT
}

# imap and imaps, plus the edge's listeners when the fleet has edges (Dovecot 2.3 and 2.4 spell these the same)
sub imap_login_block ($self) {
    my %e = $self->edge_ports;
    my $edge = !%e ? '' : <<"EOT";
  inet_listener imap_edge {
    port = $e{143}
    haproxy = yes
  }
  inet_listener imaps_edge {
    port = $e{993}
    ssl = yes
    haproxy = yes
  }
EOT
    my $trusted = %e ? "haproxy_trusted_networks = " . join(' ', $self->edges) . "\n" : '';
    return "service imap-login {\n  inet_listener imap {\n    port = 143\n  }\n  inet_listener imaps {\n    port = 993\n  }\n$edge}\n$trusted";
}

# ---- full-text search (docs/mail.md, "Full-text search") ----------------------------------------
# Dovecot's own index, not a second copy of the mail in a database: the stock fts-xapian plugin
# (dovecot-fts-xapian, loaded beside quota) keeps a Xapian index per mailbox next to Dovecot's other
# indexes; fts_autoindex indexes at delivery, fts_search_add_missing makes a search index what is missing
# first, so IMAP SEARCH BODY/TEXT -- the search page's mail source, Roundcube's search -- stops reading
# every message. Trash and Junk are left out. Dovecot 2.4 only (Ubuntu 26.04 and Debian 13 ship it).
# Where the index lives: mail_index_path is one path for every index of a mailbox. On shared storage the
# mailbox side is active/passive behind the vip (one node reads and writes at a time), so the indexes may
# sit beside the mail -- <mailbox_root>/.indexes/<domain>/<user>, a dot directory next to the domain
# directories, never inside a maildir (maildir++ would show .indexes as a folder) -- and a failover finds
# them where the old holder left them, and the backup of the mail carries them. fts_index: local keeps them
# on this node (a failover then rebuilds lazily, one slow first search per folder).
sub fts ($self) { return (!exists $self->fcfg->{fts} || bool($self->fcfg->{fts})) && $self->dovecot_is_24 ? 1 : 0 }
# rendered only once the plugin is on disk: another feature's re-render (antispam's) can run before this feature's
# packages are installed, and Dovecot refuses a config naming a plugin it does not have
sub fts_active ($self) { return $self->fts && -e fts_module() ? 1 : 0 }
sub fts_index_mode ($self) { return lc($self->fcfg->{fts_index} // 'auto') }
sub fts_shared_index ($self) {
    return 0 unless $self->fts && $self->storage_shared;
    my $m = $self->fts_index_mode;
    return $m eq 'local' ? 0 : 1;
}
sub fts_timer  { return 'hearth-mail-fts-optimize.timer' }
sub fts_module { return ($ENV{HEARTH_DOVECOT_MODULES} // '/usr/lib/dovecot/modules') . '/lib21_fts_xapian_plugin.so' }
sub fts_state_file ($self) { return $self->{fts_state} // $ENV{HEARTH_MAIL_FTS_STATE} // '/var/lib/hearth/mail-fts-sweep' }
sub fts_lowmemory ($self) { return $self->fcfg->{fts_lowmemory} // 200 }
sub fts_maxthreads ($self) { return $self->fcfg->{fts_maxthreads} // 2 }
# the Xapian index directory of one mailbox's INBOX tree: mail_index_path/xapian-indexes (per mailbox below it)
sub fts_dir ($self, $email) {
    my ($u, $d) = split /@/, lc $email;
    return $self->fts_shared_index ? $self->mailbox_root . "/.indexes/$d/$u"
         : $self->storage_shared    ? index_root() . "/$d/$u"
         :                            $self->mailbox_root . "/$d/$u";
}
sub fts_block ($self) {
    return '' unless $self->fts_active;
    my ($lm, $mt) = ($self->fts_lowmemory, $self->fts_maxthreads);
    return <<"EOT";
# full-text search (features.mail.fts): the fts-xapian plugin (in mail_plugins above), indexed at delivery, a search indexes what is missing
fts_driver = xapian
fts_autoindex = yes
fts_search_add_missing = yes
fts xapian {
  partial = 3
  verbose = 0
  lowmemory = $lm
  maxthreads = $mt
}
language en {
  default = yes
}
namespace inbox {
  mailbox Trash {
    fts_autoindex = no
  }
  mailbox Junk {
    fts_autoindex = no
  }
}
EOT
}

# 2.4: the app passwords' passdb before the main one, the grace's note after it (named blocks with driver = sql: their
# settings are sql_query and the like); nothing before identity 031's grants
sub app_pw_passdb_24 ($self) {
    return '' unless $self->app_pw_ready;
    return "# app passwords (identity 031): an app password of scope mail opens IMAP and submission; tried first\n"
         . "passdb hearth_app {\n  driver = sql\n  default_password_scheme = SHA512-CRYPT\n  sql_query = " . $self->app_pw_query(1) . "\n"
         . "  result_success = return-ok\n  result_failure = continue\n  result_internalfail = continue\n  mechanisms_filter = plain login\n}\n";
}
sub app_pw_grace_passdb_24 ($self) {
    return '' unless $self->app_pw_ready;
    return "# the main password checked while the account's app-password requirement is in its grace: a notice (one a day), nothing more\n"
         . "passdb hearth_grace {\n  driver = sql\n  sql_query = " . $self->app_pw_grace_query(1) . "\n  skip = unauthenticated\n"
         . "  result_success = return-ok\n  result_failure = return-ok\n  result_internalfail = return-ok\n  mechanisms_filter = plain login\n}\n";
}
sub dovecot_conf ($self, $pw) {
    return $self->dovecot_conf_23 unless $self->dovecot_is_24;
    my $s = Hearth::DB::Client::settings($self->config->load);
    my $root = $self->mailbox_root;
    my $tls = $self->tls_dir;
    my ($crt, $key) = $self->tls_files;
    my $queue = $self->postfix_queue;
    my $userdb = $self->userdb_sql(1);
    my $qsize = $self->quota_size_24;
    return <<"EOT" . $self->dovecot_extras(1);
# Managed by hearth (mail feature) -- do not edit; change features.mail and run `hearth apply`.
# Accounts are the mailboxes: passwords and users come from the identity schema.
sql_driver = pgsql
pgsql $s->{host} {
  parameters {
    port = $s->{port}
    dbname = $s->{name}
    user = mail
    password = $pw
  }
}
${\ $self->app_pw_passdb_24 }passdb sql {
  default_password_scheme = SHA512-CRYPT
  query = SELECT lower(a.email) AS user, CASE WHEN c.secret_hash LIKE '_argon2%%' THEN '{' || upper(split_part(c.secret_hash, chr(36), 2)) || '}' || c.secret_hash ELSE c.secret_hash END AS password FROM identity.accounts a JOIN identity.credentials c ON c.account_id = a.account_id AND c.kind = 'password' WHERE lower(a.email) = lower('%{user}') AND a.status = 'active'@{[ $self->_not_banned('a.') . $self->_not_locked('a.') . $self->_main_allowed('a.') ]}
  result_success = @{[ $self->app_pw_ready ? 'continue-ok' : 'return-ok' ]}
  result_failure = return-fail
@{[ $self->oauth_on ? "  mechanisms_filter = plain login\n}\n# XOAUTH2: is the token live? Ask the login service\noauth2 {\n  introspection_url = " . $self->oauth_url . "/oauth/introspect\n  introspection_mode = auth\n  username_attribute = username\n  active_attribute = active\n  active_value = true\n}\npassdb oauth2 {\n  mechanisms_filter = xoauth2 oauthbearer\n" : '' ]}}
${\ $self->app_pw_grace_passdb_24 }userdb sql {
  query = $userdb
  iterate_query = ${\ userdb_iterate_sql() }
}
mail_driver = maildir
mail_home = $root/%{user|domain}/%{user|username}
mail_path = $root/%{user|domain}/%{user|username}
mail_inbox_path = $root/%{user|domain}/%{user|username}${\ $self->shared_storage_block(1) }
# quotas: features.mail.quota for everyone, mail.quotas (hearth mail quota) for one account
mail_plugins {
  quota = yes
@{[ $self->fts_active ? "  fts = yes\n  fts_xapian = yes\n" : '' ]}}
protocol imap {
  mail_plugins {
    imap_quota = yes
  }
}
quota_storage_size = $qsize
quota "User quota" {
}
${\ $self->fts_block }# The distribution's 20-lmtp.conf strips the domain for LMTP lookups
# (%{user | username | lower}); our accounts are full addresses.
protocol lmtp {
  auth_username_format = %{user | lower}
}
mail_uid = vmail
mail_gid = vmail
first_valid_uid = 100
ssl = yes
ssl_server_cert_file = $crt
ssl_server_key_file = $key
${\ $self->dovecot_sni_block(1) }auth_mechanisms = plain login@{[ $self->oauth_on ? ' xoauth2 oauthbearer' : '' ]}
${\ $self->postfix_endpoints_block }
${\ $self->imap_login_block }
EOT
}

# main.cf settings, in postconf's key = value form
sub postfix_settings ($self) {
    my $bd = $self->base_domain;
    my $tls = $self->tls_dir;
    my ($crt, $key) = $self->tls_files;
    my $vip = $self->vip;
    my %s = (
        myhostname => $self->mail_host, mydomain => $bd, myorigin => $bd,
        inet_interfaces => 'all', inet_protocols => 'all', smtp_address_preference => 'ipv4',
        mydestination => '', local_recipient_maps => '', mynetworks => $self->mynetworks,
        # the mail domains, and every account's own domain under them (hearth-domain.cf asks the database)
        virtual_mailbox_domains => join(', ', $self->domains, 'proxy:pgsql:' . $self->postfix_dir . '/hearth-domain.cf'),
        virtual_mailbox_maps => 'proxy:pgsql:' . $self->postfix_dir . '/hearth-mailbox.cf',
        virtual_alias_maps => 'proxy:pgsql:' . $self->postfix_dir . '/hearth-alias.cf',
        smtpd_sender_login_maps => 'proxy:pgsql:' . $self->postfix_dir . '/hearth-sender.cf',
        # delivery and SASL: Dovecot's sockets in the queue, or the mail pool's vip (every mail node's postfix goes there)
        virtual_transport => (defined $vip ? "lmtp:inet:$vip:" . lmtp_port() : 'lmtp:unix:private/dovecot-lmtp'),
        smtpd_sasl_type => 'dovecot', smtpd_sasl_path => (defined $vip ? "inet:$vip:" . sasl_port() : 'private/auth'), smtpd_sasl_auth_enable => 'no',
        smtpd_tls_auth_only => 'yes', smtpd_sasl_security_options => 'noanonymous',
        smtpd_tls_cert_file => $crt, smtpd_tls_key_file => $key,
        ($self->certs_suite || -f $self->sni_file ? (tls_server_sni_maps => ($self->sni_certs ? 'texthash:' . $self->sni_file : '')) : ()),     # scope suite: the other domains' certificates
        smtpd_tls_security_level => 'may', smtp_tls_security_level => 'may',
        smtpd_tls_protocols => '>=TLSv1.2', smtpd_tls_mandatory_protocols => '>=TLSv1.2',
        smtpd_helo_required => 'yes', disable_vrfy_command => 'yes',
        smtpd_client_auth_rate_limit => '30',        # AUTH attempts per client per minute (anvil; mynetworks exempt): brute force gets slow
        # a domain removed from the realm (identity 023) is no mail domain any more, so the relay check would answer "Relay
        # access denied" before the recipient checks are asked: its own sentence comes first (hearth-removed.cf)
        smtpd_relay_restrictions => ($self->domains_ready ? 'check_recipient_access proxy:pgsql:' . $self->removed_cf . ', ' : '') . 'permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination',
        smtpd_recipient_restrictions => 'check_recipient_access proxy:pgsql:' . $self->postfix_dir . '/hearth-blocked.cf, permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination, reject_invalid_hostname',
        message_size_limit => '52428800',
    );
    # the submission services' recipient checks (submission_params names it): the sender's standing, docs/invites.md
    $s{hearth_submission_recipient_restrictions} = $self->submission_recipient_restrictions if $self->standing_ready;
    # milters: opendkim signs (inbound and locally submitted mail); other features
    # add theirs for mail arriving over SMTP (antispam: rspamd); the block-link milter
    # comes last, so opendkim's and rspamd's verification of inbound mail see the body
    # before it changes it (the milter itself puts no link into authenticated submissions; the
    # submission service has its own order, submission_milters)
    my @milters = $self->inbound_milters;
    if (@milters) {
        $s{smtpd_milters} = join(' ', @milters);
        $s{non_smtpd_milters} = join(' ', $self->dkim_milters);
        $s{milter_default_action} = 'accept';
        $s{milter_protocol} = '6';
    }
    else { $s{smtpd_milters} = ''; $s{non_smtpd_milters} = '' }
    return \%s;
}
sub dkim_milters ($self) { return $self->dkim ? ('inet:127.0.0.1:8891') : () }
sub blocklink_milter { return 'inet:127.0.0.1:' . blocklink_port() }
# inbound (port 25, the edge listener): opendkim, the helpers (rspamd), the block-link milter last
sub inbound_milters ($self) { return ($self->dkim_milters, (map { $_->postfix_milters } $self->helper_modules('postfix_milters')), ($self->milter_on ? (blocklink_milter()) : ())) }
# submission (587 and the edge's): with the reply identity on, the block-link milter FIRST, so that opendkim signs the From
# it may have rewritten (Postfix hands each milter the message as the one before it left it); the helpers after, as inbound.
# undef when the reply identity is off: the service then takes main.cf's list, as before.
sub submission_milters ($self) {
    return undef unless $self->reply_identity;
    return join(',', blocklink_milter(), $self->dkim_milters, (map { $_->postfix_milters } $self->helper_modules('postfix_milters')));
}

# the enabled feature modules (other than mail) that have a given hook:
# postfix_milters() adds milters, dovecot_conf_extra($is24) adds Dovecot config
sub helper_modules ($self, $hook) {
    my $cli = $self->cli or return ();
    my @m;
    for my $n (grep { $_ ne $self->name } $cli->features->names) {
        my $m = eval { $cli->features->get($n) } or next;
        next unless $m->{module} && $cli->config->is_enabled($n);
        my $mod = eval { $cli->module($n) } or next;
        push @m, $mod if $mod->can($hook);
    }
    return @m;
}
sub dovecot_extras ($self, $is24) {
    return $self->dovecot_metrics($is24) . join '', map { "# -- from the " . $_->name . " feature\n" . $_->dovecot_conf_extra($is24) } $self->helper_modules('dovecot_conf_extra');
}

# Dovecot's own numbers for the metrics node (docs/metrics-exposed.md): the stats process answers
# /metrics (OpenMetrics) on this port, and counts what is named here -- sign-ins that worked and failed,
# IMAP commands by name, deliveries. Nothing is counted without a metric block. 2.3 lists group_by on one
# line, 2.4 as a block. Only while metrics are wanted here; the firewall opens the port to the metrics node.
sub dovecot_metrics_port { return 9166 }

# The postfix exporter's stock unit reads Postfix's lines from the journal, where it does not find them
# (seen live: postfix_up 1, every counter 0 after a delivery -- the fleet this was written for met the same).
# Where rsyslog writes /var/log/mail.log the exporter reads that instead; the unit's adm group may. A node
# without the file keeps the stock unit. Only while metrics are wanted here.
sub postfix_exporter_unit { return 'prometheus-postfix-exporter.service' }
sub mail_log { return $ENV{HEARTH_MAIL_LOG} // '/var/log/mail.log' }
sub postfix_exporter_dropin ($self) {
    return Hearth::Exporters::remove_dropin($self, postfix_exporter_unit()) unless -f mail_log();
    return Hearth::Exporters::dropin($self, postfix_exporter_unit(), "[Service]\nExecStart=\nExecStart=/usr/bin/prometheus-postfix-exporter --postfix.logfile_path=" . mail_log() . " \$ARGS\n");
}
sub dovecot_metrics ($self, $is24) {
    return '' unless Hearth::Exporters::on($self);
    my $port = dovecot_metrics_port();
    my $by_cmd = $is24 ? "  group_by cmd_name {\n    method discrete {\n    }\n  }\n" : "  group_by = cmd_name\n";
    return "# -- metrics (fleet.metrics scrapes :$port/metrics)\nservice stats {\n  inet_listener http {\n    port = $port\n  }\n}\n"
         . "metric auth_success {\n  filter = (event=auth_request_finished AND success=yes)\n}\n"
         . "metric auth_failure {\n  filter = (event=auth_request_finished AND NOT success=yes)\n}\n"
         . "metric imap_command {\n  filter = event=imap_command_finished\n$by_cmd}\n"
         . "metric mail_delivery {\n  filter = event=mail_delivery_finished\n}\n";
}

# another feature changed what mail must render (a milter, Dovecot config): re-render and reload what changed
sub rerender ($self) {
    my @c = $self->prepare;
    push @c, $self->reconcile;
    return @c;
}

# master.cf: the submission service, as postconf -M/-P see it. An account may send only from its own
# addresses (smtpd_sender_login_maps, main.cf): its address, its aliases, anything at its own domain.
# With $self (the feature), the service gets its own milter order when the reply identity is on (submission_milters).
sub submission_params ($self = undef) {
    my $milters = $self ? $self->submission_milters : undef;
    return (
        syslog_name => 'postfix/submission', smtpd_tls_security_level => 'encrypt', smtpd_sasl_auth_enable => 'yes',
        smtpd_tls_auth_only => 'yes', smtpd_reject_unlisted_recipient => 'no',
        smtpd_sender_restrictions => 'reject_authenticated_sender_login_mismatch',
        smtpd_relay_restrictions => 'permit_sasl_authenticated,reject',
        smtpd_recipient_restrictions => (($self && $self->standing_ready) ? '$hearth_submission_recipient_restrictions' : 'permit_sasl_authenticated,reject'),
        (defined $milters ? (smtpd_milters => $milters) : ()),
    );
}
# a service parameter hearth sets only sometimes: when it is not wanted any more, prepare removes it from master.cf
my @OPTIONAL_PARAMS = qw(smtpd_milters);
# every smtpd service hearth adds to master.cf: name => [ the -M line, { -P params } ]; the ones not
# wanted any more (submission off, edges gone) are removed
sub master_services ($self) {
    my %s;
    $s{'submission/inet'} = [ 'submission inet n - y - - smtpd', { $self->submission_params } ] if $self->submission;
    my %e = $self->edge_ports;
    $s{"$e{25}/inet"} = [ "$e{25} inet n - y - - smtpd", { syslog_name => 'postfix/edge', smtpd_upstream_proxy_protocol => 'haproxy' } ] if $e{25};
    $s{"$e{587}/inet"} = [ "$e{587} inet n - y - - smtpd", { $self->submission_params, syslog_name => 'postfix/edge-submission', smtpd_upstream_proxy_protocol => 'haproxy' } ] if $e{587};
    return %s;
}
sub _known_services { return ('submission/inet', map { "$_/inet" } sort values %EDGE_PORT) }

# ---- prepare: users, role, TLS, files -----------------------------------------------

sub db_module ($self) { return $self->{db} // $self->cli->module('db') }

sub prepare ($self) {
    my @changed;
    my $cfg = $self->config->load;
    die "mail: no database configured yet (hearth enable db provisions one)\n" unless ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    my $root = $self->mailbox_root;
    # shared storage that is not there: refuse before anything is written (Hearth never mounts, it checks)
    if (my $p = Hearth::Storage::mount_problem($self, $root)) { die "$p\n" }
    elsif ($self->storage_lost) {
        die "$root was on shared storage at the last apply and is on the root filesystem now -- the mount is missing (set storage: local to go back on purpose)\n";
    }
    # the mailbox owner
    push @changed, $self->_ensure_vmail;
    unless (-d $root) {
        unless ($self->dry_run) { make_path($root); my ($u, $g) = ((getpwnam('vmail'))[2], (getgrnam('vmail'))[2]); chown $u, $g, $root if defined $u && $> == 0; chmod 0770, $root }
        push @changed, "created $root";
    }
    push @changed, $self->_prepare_storage($root);
    # the mail role: reads accounts and credentials, nothing else
    my $pwf = password_file();
    my ($pw, $new_pw);
    if (-f $pwf) { $pw = read_secret($pwf) } else { $pw = _random(32); write_secret($pwf, $pw) unless $self->dry_run; push @changed, "wrote $pwf"; $new_pw = 1 }
    # on the realm's database wherever it is (Hearth::DB, "for other modules"; docs/db.md "Roles of the features on a
    # shared database"): the role with this node's password (the same on every mail node: export | import), the
    # mail schema as the realm's role, the grants as the superuser when this node reaches one
    my $db = $self->db_module;
    push @changed, $db->ensure_role('mail', password => $pw, new => $new_pw, file => $pwf);
    my ($su, $why) = $db->superuser_access;
    if ($su) {
        my $s = Hearth::DB::Client::settings($cfg);
        push @changed, $self->ensure_schema unless $self->dry_run;
        my $grants = "GRANT USAGE ON SCHEMA identity TO mail;\nGRANT SELECT (account_id, email, display_name, status) ON identity.accounts TO mail;\nGRANT SELECT (account_id, kind, secret_hash) ON identity.credentials TO mail;\nGRANT SELECT (alias_id, address, account_id, forward_to, enabled) ON identity.aliases TO mail;\n"
                  . ($self->quota_table_ok ? "GRANT USAGE ON SCHEMA mail TO mail;\nGRANT SELECT ON mail.quotas TO mail;\n" : '')
                  . ($self->standing_table_ok ? "GRANT SELECT (standing) ON identity.accounts TO mail;\nGRANT SELECT (account_id, role) ON identity.account_roles TO mail;\nGRANT EXECUTE ON FUNCTION identity.send_check(text) TO mail;\n" : '')
                  . ($self->domains_table_ok ? "GRANT SELECT (domain, account_id, state, base, serves) ON identity.domains TO mail;\n" : '')
                  . ($self->lock_table_ok ? "GRANT SELECT (locked_at) ON identity.accounts TO mail;\n" : '')
                  . ($self->app_pw_table_ok ? "GRANT EXECUTE ON FUNCTION identity.app_password_lookup(text, text, text, text) TO mail;\nGRANT EXECUTE ON FUNCTION identity.main_password_allowed(bigint) TO mail;\nGRANT EXECUTE ON FUNCTION identity.app_password_main_used(text, text, text) TO mail;\n" : '');
        $db->superuser_sql($grants, $s->{name}) unless $self->dry_run;
        delete @$self{qw(lock_ready app_pw_ready)};      # asked again: the passdb's query names the column once the grant is there
        # a grant that changed must reach Postfix's and Dovecot's open database connections:
        # their long-lived lookup processes kept failing after a new column was granted (seen
        # live as 451 "temporary lookup failure" until a reload)
        my $gf = $self->grants_state_file;
        my $had = -f $gf;
        if (!$had || slurp($gf) ne $grants) {
            unless ($self->dry_run) { make_path((split m{/(?=[^/]+$)}, $gf)[0]); spew_atomic($gf, $grants, 0600) }
            push @changed, 'database grants for the mail role ' . ($had ? 'changed' : 'recorded') . ' (postfix and dovecot reload to pick them up)';
            $self->{postfix_changed} = 1; $self->{dovecot_reload} = 1;
        }
    }
    else {
        push @changed, $self->ensure_schema unless $self->dry_run;
        push @changed, "remote database: the mail role's grants (SELECT on identity.accounts, identity.credentials, identity.aliases, mail.quotas) must be in place already (the node that made the role granted them); not checked from here: $why";
    }
    push @changed, $self->record_default_quota unless $self->dry_run;
    push @changed, $self->_prepare_blocklink_user if $self->milter_on;
    # a certificate from day one (self-signed until the certificates feature)
    my $tls = $self->tls_dir;
    if (!-f "$tls/mail.crt" || !-f "$tls/mail.key") {
        unless ($self->dry_run) {
            make_path($tls);
            my $host = $self->mail_host;
            $self->_run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '3650', '-subj', "/CN=$host",
                        '-addext', "subjectAltName=DNS:$host,DNS:imap." . $self->base_domain . ",DNS:smtp." . $self->base_domain,
                        '-keyout', "$tls/mail.key", '-out', "$tls/mail.crt");
            chmod 0600, "$tls/mail.key"; chmod 0644, "$tls/mail.crt";
        }
        push @changed, "made a self-signed certificate for " . $self->mail_host . " ($tls/mail.crt)";
    }
    # DKIM: a key per mail domain, signed on the way in by the opendkim milter -- for the signing
    # selector and one rotating in; the one rotating out goes once its days are up
    if ($self->dkim) {
        my $dir = $self->dkim_dir;
        push @changed, $self->unarchive_dkim($self->domains);       # a restored domain: its own keys back before any is made
        for my $sel (grep { defined } $self->dkim_selector, $self->dkim_next) {
            push @changed, map { $self->_make_dkim_key($_, $sel) } $self->domains;
        }
        push @changed, $self->_retire_dkim_if_due;
        push @changed, $self->_dkim_key_perms;
        my ($kt, $st, $th) = $self->dkim_tables;
        for my $f ([ 'KeyTable', $kt ], [ 'SigningTable', $st ], [ 'TrustedHosts', $th ]) {
            if ($self->_write_if_changed("$dir/$f->[0]", $f->[1], 0644, 'opendkim')) { push @changed, "wrote $dir/$f->[0]"; $self->{opendkim_changed} = 1 }
        }
        if ($self->_write_if_changed($self->opendkim_conf_path, $self->opendkim_conf, 0644, 'opendkim')) { push @changed, 'wrote ' . $self->opendkim_conf_path; $self->{opendkim_changed} = 1 }
    }
    # dovecot (2.3 keeps the SQL part in its own file; 2.4 has it inline)
    my $dconf = $self->dovecot_dir . '/conf.d/90-hearth.conf';
    if ($self->_write_if_changed($dconf, $self->dovecot_conf($pw), 0640, 'dovecot')) { push @changed, "wrote $dconf (dovecot " . $self->dovecot_version . ")"; $self->{dovecot_changed} = 1 }
    my $ext = $self->dovecot_dir . '/hearth-sql.conf.ext';
    if (!$self->dovecot_is_24) {
        if ($self->_write_if_changed($ext, $self->dovecot_sql_ext($pw), 0640, 'dovecot')) { push @changed, "wrote $ext"; $self->{dovecot_changed} = 1 }
        for my $x ([ app => $self->dovecot_app_ext_path ], [ grace => $self->dovecot_grace_ext_path ]) {
            if ($self->app_pw_ready) { if ($self->_write_if_changed($x->[1], $self->dovecot_sql_ext_extra($pw, $x->[0]), 0640, 'dovecot')) { push @changed, "wrote $x->[1]"; $self->{dovecot_changed} = 1 } }
            elsif (-e $x->[1]) { unlink $x->[1] unless $self->dry_run; push @changed, "removed $x->[1]"; $self->{dovecot_changed} = 1 }
        }
        my $oext = $self->dovecot_dir . '/hearth-oauth2.conf.ext';
        if ($self->oauth_on) { if ($self->_write_if_changed($oext, $self->dovecot_oauth2_ext, 0640, 'dovecot')) { push @changed, "wrote $oext"; $self->{dovecot_changed} = 1 } }
        elsif (-e $oext) { unlink $oext unless $self->dry_run; push @changed, "removed $oext (XOAUTH2 off)"; $self->{dovecot_changed} = 1 }
    }
    else {
        for my $old ($ext, $self->dovecot_app_ext_path, $self->dovecot_grace_ext_path) {
            next unless -e $old;
            unlink $old unless $self->dry_run; push @changed, "removed $old (2.3 leftover)"; $self->{dovecot_changed} = 1;
        }
    }
    my $auth = $self->dovecot_dir . '/conf.d/10-auth.conf';
    if (-f $auth && slurp($auth) =~ /^!include auth-system\.conf\.ext/m) {
        unless ($self->dry_run) { my $t = slurp($auth); $t =~ s/^!include auth-system\.conf\.ext/#!include auth-system.conf.ext   # hearth: accounts come from the identity schema, not the system/m; spew_atomic($auth, $t) }
        push @changed, 'turned off dovecot\'s system-user login';
        $self->{dovecot_changed} = 1;
    }
    if ($self->{dovecot_changed} && !$self->dry_run) {
        my ($rc, $out, $err) = $self->runner->('doveconf', '-n');
        die "dovecot rejects the configuration: " . errmsg($err || $out) . "\n" if $rc != 0;
    }
    push @changed, $self->postfix_exporter_dropin;
    # postfix
    my $mcf = $self->postfix_dir . '/hearth-mailbox.cf';
    if ($self->_write_if_changed($mcf, $self->pgsql_cf($pw, $self->mailbox_query), 0640, 'postfix')) { push @changed, "wrote $mcf"; $self->{postfix_changed} = 1 }
    my $acf = $self->postfix_dir . '/hearth-alias.cf';
    if ($self->_write_if_changed($acf, $self->pgsql_cf($pw, $self->alias_query), 0640, 'postfix')) { push @changed, "wrote $acf"; $self->{postfix_changed} = 1 }
    my $bcf = $self->postfix_dir . '/hearth-blocked.cf';
    if ($self->_write_if_changed($bcf, $self->pgsql_cf($pw, $self->blocked_query), 0640, 'postfix')) { push @changed, "wrote $bcf"; $self->{postfix_changed} = 1 }
    if ($self->domains_ready) {
        my $rcf = $self->removed_cf;
        if ($self->_write_if_changed($rcf, $self->pgsql_cf($pw, removed_query()), 0640, 'postfix')) { push @changed, "wrote $rcf"; $self->{postfix_changed} = 1 }
    }
    if ($self->standing_ready) {
        my $tcf = $self->standing_cf;
        if ($self->_write_if_changed($tcf, $self->pgsql_cf($pw, standing_query()), 0640, 'postfix')) { push @changed, "wrote $tcf"; $self->{postfix_changed} = 1 }
    }
    my $dcf = $self->postfix_dir . '/hearth-domain.cf';
    if ($self->_write_if_changed($dcf, $self->pgsql_cf($pw, $self->domain_query), 0640, 'postfix')) { push @changed, "wrote $dcf"; $self->{postfix_changed} = 1 }
    my $scf = $self->postfix_dir . '/hearth-sender.cf';
    if ($self->_write_if_changed($scf, $self->pgsql_cf($pw, $self->sender_query), 0640, 'postfix')) { push @changed, "wrote $scf"; $self->{postfix_changed} = 1 }
    if ($self->certs_suite || -f $self->sni_file) {     # the other domains' certificates (scope suite); an empty map when none is installed yet
        my $sni = $self->sni_file;
        if ($self->_write_if_changed($sni, $self->postfix_sni_text, 0644, 'postfix')) { push @changed, "wrote $sni (" . scalar($self->sni_certs) . ' certificate' . ($self->sni_certs == 1 ? '' : 's') . ' by name)'; $self->{postfix_changed} = 1 }
    }
    my $set = $self->postfix_settings;
    my @diff;
    for my $k (sort keys %$set) {
        my ($rc, $out) = $self->runner->('postconf', '-h', $k);
        my $cur = $rc == 0 ? ($out =~ s/\s+$//r) : undef;
        push @diff, $k if !defined $cur || $cur ne $set->{$k};
    }
    if (@diff) {
        $self->_run('postconf', '-e', map { "$_ = $set->{$_}" } @diff) unless $self->dry_run;
        push @changed, 'postfix: set ' . join(', ', @diff);
        $self->{postfix_changed} = 1;
        $self->{postfix_restart} = 1 if grep { /^inet_(interfaces|protocols)$/ } @diff;   # a reload ignores these
    }
    my %want = $self->master_services;
    for my $name (_known_services()) {
        my ($svc) = $name =~ m{^([^/]+)/};
        my ($mrc, $mout) = $self->runner->('postconf', '-M', $name);
        my $have = $mrc == 0 && $mout =~ /^\Q$svc\E\s/m;
        my $what = $name eq 'submission/inet' ? 'submission service on 587 (TLS, then AUTH)' : "edge listener on $svc (PROXY protocol" . ($svc eq ($EDGE_PORT{587} // '') ? ', TLS, then AUTH' : '') . ')';
        if (my $w = $want{$name}) {
            my ($line, $p) = @$w;
            my @need;
            push @need, 'service' unless $have;
            for my $k (sort keys %$p) {
                my ($prc, $pout) = $have ? $self->runner->('postconf', '-P', "$name/$k") : (1, '');
                push @need, $k if $prc != 0 || ($pout =~ /=\s*(.*)$/ ? $1 ne $p->{$k} : 1);
            }
            my @drop = grep { !exists $p->{$_} && $have && ($self->runner->('postconf', '-P', "$name/$_"))[0] == 0 } @OPTIONAL_PARAMS;
            next unless @need || @drop;
            unless ($self->dry_run) {
                $self->_run('postconf', '-M', "$name=$line") unless $have;
                $self->_run('postconf', '-P', map { "$name/$_=$p->{$_}" } sort keys %$p) if @need;
                $self->_run('postconf', '-PX', map { "$name/$_" } @drop) if @drop;
            }
            push @changed, "postfix: $what" . (@drop ? ' (' . join(', ', @drop) . ' back to main.cf\'s)' : '');
            $self->{postfix_changed} = 1;
        }
        elsif ($have) {
            $self->_run('postconf', '-MX', $name) unless $self->dry_run;
            push @changed, $name eq 'submission/inet' ? 'postfix: submission service removed' : "postfix: edge listener on $svc removed";
            $self->{postfix_changed} = 1;
        }
    }
    $self->_save_followed unless $self->dry_run;
    return @changed;
}

# ---- following the domains table (docs/domains.md "The table is the source") ------------------------------------------
# hearth-fleet-requests.timer calls follow_domains() every minute on every node with a database block (Hearth::Fleet's
# requests_run): when the mail domains differ from the ones this node last rendered -- a domain added, assigned to nobody
# or being removed through the domains API -- the mail files are rendered again and the services reloaded, as `hearth
# apply` would. A domain being removed has its DKIM keys moved out of the signing tables into dkim_archive_dir. Nothing
# changed: one query and nothing else.
sub followed_file ($self) { return $self->{followed_file} // $ENV{HEARTH_MAIL_FOLLOWED} // '/var/lib/hearth/mail-domains-followed' }
sub dkim_archive_dir ($self) { return $self->{dkim_archive_dir} // $ENV{HEARTH_DKIM_ARCHIVE} // '/var/lib/hearth/dkim-archive' }
sub _followed_text ($self) { return join("\n", $self->domains) . "\n" }
sub _save_followed ($self) { my $f = $self->followed_file; eval { make_path((split m{/(?=[^/]+$)}, $f)[0]); spew_atomic($f, $self->_followed_text, 0644) } }
sub follow_domains ($self) {
    require Hearth::Domains::Source;
    my @rows = Hearth::Domains::Source::for_module($self);
    my @changed = $self->archive_dkim(Hearth::Domains::Source::out_of_mail(@rows));
    my $f = $self->followed_file;
    my $had = -f $f ? (eval { slurp($f) } // '') : undef;
    return @changed if defined $had && $had eq $self->_followed_text;
    return (@changed, 'would render the mail files again: the mail domains changed') if $self->dry_run;
    my %old = map { $_ => 1 } grep { length } split /\n/, $had // '';
    my %new = map { $_ => 1 } $self->domains;
    my @diff = ((map { "$_ in" } sort grep { !$old{$_} } keys %new), (map { "$_ out" } sort grep { !$new{$_} } keys %old));
    push @changed, 'the mail domains changed' . (defined $had && @diff ? ' (' . join(', ', @diff) . ')' : '') . ': rendered again';
    push @changed, $self->prepare, $self->reconcile;
    return @changed;
}
# a domain's DKIM keys out of /etc/hearth/dkim into the archive (a removal; docs/domains.md "Removing"): the signing tables
# are rendered without it at the same run. A config domain too once its tombstone says so (identity 023): it is no mail
# domain any more, whatever the config says. Never the base domain, never a domain this node still signs for.
sub archive_dkim ($self, @domains) {
    my %signing = map { $_ => 1 } $self->domains;
    my $bd = lc $self->base_domain;
    my @changed;
    for my $d (grep { $_ ne $bd && !$signing{$_} && Hearth::Util::valid_domain($_) } @domains) {
        my $from = $self->dkim_dir . "/$d";
        next unless -d $from;
        my $to = $self->dkim_archive_dir . "/$d-" . POSIX::strftime('%Y%m%d%H%M%S', gmtime);
        unless ($self->dry_run) { make_path($self->dkim_archive_dir); chmod 0700, $self->dkim_archive_dir; rename $from, $to or do { push @changed, "could not archive the DKIM keys of $d: $!"; next } }
        push @changed, "archived the DKIM keys of $d (being removed) in $to";
    }
    return @changed;
}
# a removal undone (hearth domains restore): a mail domain again with no keys here but an archive of them -- the newest
# archive goes back, so the domain signs with the key its zone published before (never a new key over an archived one)
sub unarchive_dkim ($self, @domains) {
    my $dir = $self->dkim_dir;
    my $arch = $self->dkim_archive_dir;
    return () unless -d $arch;
    my @changed;
    for my $d (grep { Hearth::Util::valid_domain($_) } @domains) {
        next if -d "$dir/$d";
        my ($newest) = reverse sort grep { -d } glob("$arch/$d-[0-9]*");
        next unless $newest;
        unless ($self->dry_run) { make_path($dir); rename $newest, "$dir/$d" or do { push @changed, "could not bring the DKIM keys of $d back from $newest: $!"; next } }
        push @changed, "brought the DKIM keys of $d back from $newest (the removal was undone)";
        $self->{opendkim_changed} = 1;
    }
    return @changed;
}

# vmail owns every maildir. On a pool the maildirs are one filesystem seen from several nodes, and a
# file's owner is a number, so vmail gets the same uid everywhere (Hearth::Storage::pinned_uid, 5000)
# when that uid is still free here; otherwise whatever useradd picks, as before, and the doctor's
# Storage::check says when the owner on disk is not this node's vmail. (prod's 2026-09-25 bug: one
# node mounted as another uid, mail silently unreadable.)
sub _ensure_vmail ($self) {
    my @changed;
    my $uid = Hearth::Storage::pinned_uid('vmail');
    unless (getgrnam('vmail')) {
        my @gid = (defined $uid && !defined getgrgid($uid)) ? ('--gid', $uid) : ();
        $self->_run('groupadd', '--system', @gid, 'vmail') unless $self->dry_run;
        push @changed, 'created group vmail' . (@gid ? " (gid $uid)" : '');
    }
    unless (getpwnam('vmail')) {
        my @u = (defined $uid && !defined getpwuid($uid)) ? ('--uid', $uid) : ();
        $self->_run('useradd', '--system', @u, '--gid', 'vmail', '--home-dir', $self->mailbox_root, '--no-create-home', '--shell', '/usr/sbin/nologin', '--comment', 'Hearth mailboxes', 'vmail') unless $self->dry_run;
        push @changed, 'created user vmail' . (@u ? " (uid $uid, the same on every node of a pool)" : '');
    }
    return @changed;
}

# Shared storage: Dovecot's indexes get a home on this node, dovecot and postfix refuse to start without
# the mount (Hearth::Storage::requires_mounts), and the fact is remembered so a missing mount is never
# mistaken for local storage. Local: the drop-ins go, the memory goes.
sub _prepare_storage ($self, $root) {
    my @changed;
    my $shared = $self->storage_shared;
    if ($shared) {
        my $idx = index_root();
        unless (-d $idx) {
            unless ($self->dry_run) { make_path($idx); my ($u, $g) = ((getpwnam('vmail'))[2], (getgrnam('vmail'))[2]); chown $u, $g, $idx if defined $u && $> == 0; chmod 0750, $idx }
            push @changed, "created $idx (dovecot's indexes stay on this node)";
        }
    }
    if ($self->fts_shared_index) {
        my $idx = "$root/.indexes";
        # an unprivileged container's root cannot see into a share it does not own (the NAS directory belongs to vmail,
        # group-writable only): vmail looks and makes it
        my ($have) = $self->runner->('runuser', '-u', 'vmail', '--', 'test', '-d', $idx);
        if ($have != 0 && !-d $idx) {
            unless ($self->dry_run) { eval { make_path($idx, { error => \my $e }); die if $e && @$e; chmod 0700, $idx; 1 } or $self->_run('runuser', '-u', 'vmail', '--', 'mkdir', '-p', '-m', '0700', '--', $idx) }
            push @changed, "created $idx (the full-text and mailbox indexes live beside the mail, shared by the pool)";
        }
    }
    push @changed, map { Hearth::Storage::requires_mounts($_, $root, $shared) } qw(dovecot.service postfix.service) unless $self->dry_run;
    my $sf = $self->storage_state_file;
    if ($shared && !$self->storage_was_shared) {
        unless ($self->dry_run) { make_path((split m{/(?=[^/]+$)}, $sf)[0]); spew_atomic($sf, "shared\n", 0644) }
        push @changed, "mailbox storage is " . $self->storage_text . ': dovecot keeps its indexes under ' . index_root() . ', writes for a network filesystem';
    }
    elsif (!$shared && -f $sf) {                        # only reachable with storage: local (auto with the memory dies above)
        unlink $sf unless $self->dry_run;
        push @changed, 'mailbox storage is local again (storage: local)';
    }
    return @changed;
}

# The block-link milter runs as hearth-mail (group hearth) and connects to the database as the
# realm role, so the group must be able to read the password -- what Hearth::Daemon::prepare
# does for the login and the apps, done here for a daemon that is the mail feature's own.
sub _prepare_blocklink_user ($self) {
    return Hearth::Daemon::ensure_service_user($self, user => blocklink_user(), comment => 'Hearth mail block-link milter');
}

# Every private key under the DKIM directory readable by opendkim (root:opendkim 0640): a key written before the
# opendkim group existed -- `hearth import` on a fresh clone, 2026-12-22: all 62 keys root:root on the mail vip holder,
# a third of the realm's outbound mail unsigned for a day -- is put right on the next apply. Returns the change, or nothing.
sub _dkim_key_perms ($self) {
    my $gid = (getgrnam('opendkim'))[2];
    return () unless defined $gid && $> == 0;
    my @fixed;
    for my $priv (glob($self->dkim_dir . '/*/*.private')) {
        my @st = stat $priv or next;
        next if $st[5] == $gid && ($st[2] & 0777) == 0640;
        next if $self->dry_run;
        chown 0, $gid, $priv; chmod 0640, $priv;
        push @fixed, $priv;
    }
    return @fixed ? ('made ' . scalar(@fixed) . ' DKIM key' . (@fixed == 1 ? '' : 's') . ' readable by opendkim (root:opendkim 0640)') : ();
}
# the key files the KeyTable names that opendkim cannot read: it would sign nothing with them (the doctor)
sub dkim_keys_unreadable ($self) {
    my $gid = (getgrnam('opendkim'))[2];
    return () unless defined $gid;
    my ($kt) = $self->dkim_tables;
    my @bad;
    for my $line (split /\n/, $kt // '') {
        my ($path) = $line =~ /:([^:\s]+)$/ or next;
        my @st = stat $path or next;
        push @bad, $path unless $st[4] == 0 && $st[5] == $gid && ($st[2] & 0040);
    }
    return @bad;
}

# A key this node does not have on disk: the realm's (mail.dkim_keys, schema mail 007) when another mail node made it already,
# else a new one -- recorded there for the others, so a pool signs a new domain with ONE key (docs/mail.md "DKIM in a
# pool"). Two nodes making the same key at once: the first row wins and the other node writes the winner's key over its
# own. A key on disk is never replaced from the database; without the table (a realm before mail 007, no database here)
# the key is made here alone, as before.
sub _make_dkim_key ($self, $zone, $sel) {
    my $dir  = $self->dkim_dir;
    my $priv = "$dir/$zone/$sel.private";
    my $pub  = "$dir/$zone/$sel.public";
    return () if -f $priv && -f $pub;
    my $shared = $self->dkim_shared;
    my $took;
    unless ($self->dry_run) {
        make_path("$dir/$zone");
        my $row = $shared ? $self->_shared_dkim_key($zone, $sel) : undef;
        if ($row) { $self->_write_dkim_pair($zone, $sel, $row); $took = 1 }
        else {
            $self->_run('openssl', 'genrsa', '-out', $priv, '2048');
            $self->_run('openssl', 'rsa', '-in', $priv, '-pubout', '-out', $pub);
            if ($shared) {
                my ($p, $q) = (eval { slurp($priv) }, eval { slurp($pub) });
                if (defined $p && defined $q && length $p && length $q) {
                    my $who = eval { $self->cli->node->hostname } // '';
                    eval { $self->dbh->do('INSERT INTO mail.dkim_keys (domain, selector, private_pem, public_pem, made_by) VALUES (?, ?, ?, ?, ?) ON CONFLICT (domain, selector) DO NOTHING', undef, $zone, $sel, $p, $q, $who) };
                    my $won = $self->_shared_dkim_key($zone, $sel);
                    if ($won && $won->{private_pem} ne $p) { $self->_write_dkim_pair($zone, $sel, $won); $took = 1 }
                }
            }
        }
        my $gid = (getgrnam('opendkim'))[2];
        chown 0, $gid, $priv if defined $gid && $> == 0;
        chmod 0640, $priv; chmod 0644, $pub;
    }
    $self->{dns_changed} = 1;
    return ($took ? "took the realm's DKIM key for $zone (selector $sel) from the database" : "made a DKIM key for $zone (selector $sel)" . ($shared && !$self->dry_run ? ' and recorded it for the other mail nodes' : ''));
}
# is mail.dkim_keys there (asked once per run)
sub dkim_shared ($self) {
    return $self->{dkim_shared} if defined $self->{dkim_shared};
    my $cfg = eval { $self->config->load } // {};
    return $self->{dkim_shared} = 0 unless $self->{connect} || (ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} } && eval { Hearth::DB::Client::secret_readable($cfg) });
    my ($ok) = eval { $self->dbh->selectrow_array("SELECT to_regclass('mail.dkim_keys') IS NOT NULL") };
    return $self->{dkim_shared} = $ok ? 1 : 0;
}
sub _shared_dkim_key ($self, $zone, $sel) { return scalar eval { $self->dbh->selectrow_hashref('SELECT private_pem, public_pem FROM mail.dkim_keys WHERE domain = ? AND selector = ?', undef, $zone, $sel) } }
sub _write_dkim_pair ($self, $zone, $sel, $row) {
    my $dir = $self->dkim_dir;
    spew_atomic("$dir/$zone/$sel.private", $row->{private_pem}, 0640);
    spew_atomic("$dir/$zone/$sel.public", $row->{public_pem}, 0644);
}

# the key rotating out goes when its dkim_retire_days are up (mail signed with it has long been delivered)
sub _retire_dkim_if_due ($self) {
    my $r = $self->dkim_retiring or return ();
    return () if $self->now - $r->{since} < $self->dkim_retire_days * 86400;
    return $self->retire_dkim($r->{selector}, 'its ' . $self->dkim_retire_days . ' days are up');
}

sub retire_dkim ($self, $sel, $why) {
    die "mail: $sel is the signing key; it cannot be retired\n" if $sel eq $self->dkim_selector;
    unless ($self->dry_run) {
        my $dir = $self->dkim_dir;
        for my $zone ($self->domains) { unlink "$dir/$zone/$sel.private", "$dir/$zone/$sel.public" }
        $self->config->update_feature('mail', sub ($f) { delete $f->{dkim_retiring} });
        $self->{fcfg} = $self->config->feature('mail');
    }
    $self->{dns_changed} = 1;
    return ("retired DKIM key $sel ($why): its record leaves DNS");
}

sub _write_if_changed ($self, $path, $text, $mode, $group) {
    return 0 if -f $path && slurp($path) eq $text;
    unless ($self->dry_run) {
        make_path((split m{/(?=[^/]+$)}, $path)[0]);
        spew_atomic($path, $text, $mode);
        my $gid = (getgrnam($group))[2];
        chown 0, $gid, $path if defined $gid && $> == 0;
    }
    return 1;
}

# ---- forget: hearth's files go; the mailboxes, the DKIM keys, the role's password stay ----------
# (opendkim.conf and postfix's main.cf are the packages' conffiles: purging the packages takes them)

sub forget ($self) {
    my @changed;
    my $dkim = $self->dkim_dir;
    for my $f ((map { $self->postfix_dir . "/hearth-$_.cf" } qw(mailbox alias blocked domain sender)), $self->sni_file,
               $self->dovecot_dir . '/conf.d/90-hearth.conf', $self->dovecot_dir . '/hearth-sql.conf.ext', $self->dovecot_app_ext_path, $self->dovecot_grace_ext_path,
               (map { "$dkim/$_" } qw(KeyTable SigningTable TrustedHosts)), $self->grants_state_file, $self->storage_state_file) {
        next unless -e $f;
        unlink $f unless $self->dry_run;
        push @changed, "removed $f";
    }
    my $auth = $self->dovecot_dir . '/conf.d/10-auth.conf';
    if (-f $auth && (my $t = slurp($auth)) =~ /^#!include auth-system\.conf\.ext   # hearth: /m) {
        unless ($self->dry_run) { $t =~ s/^#(!include auth-system\.conf\.ext)   # hearth: [^\n]*/$1/m; spew_atomic($auth, $t) }
        push @changed, "dovecot's system-user login back on ($auth)";
    }
    push @changed, Hearth::Exporters::remove_dropin($self, postfix_exporter_unit());
    push @changed, map { Hearth::Storage::requires_mounts($_, $self->mailbox_root, 0) } qw(dovecot.service postfix.service) unless $self->dry_run;
    require Hearth::Mail::Usage;
    push @changed, 'removed ' . Hearth::Mail::Usage::file() if !$self->dry_run && Hearth::Mail::Usage::remove();
    return @changed;
}

sub data ($self) {
    my @d;
    push @d, { what => 'the mailboxes', path => $self->mailbox_root } if -d $self->mailbox_root;
    push @d, { what => "dovecot's indexes for shared storage (rebuilt from the maildirs)", path => index_root() } if -d index_root();
    push @d, { what => 'the DKIM keys (the public halves are in DNS)', path => $self->dkim_dir } if -d $self->dkim_dir;
    push @d, { what => "the mail role's password", path => password_file() } if -f password_file();
    push @d, { what => 'the mail schema (quotas, what the mailboxes hold, block links) and the mail role', db => 1 };
    return @d;
}

# ---- reconcile: reload what changed, then make sure both answer -----------------------------

sub reconcile ($self) {
    my @changed;
    unless ($self->dry_run) {
        if ($self->{opendkim_changed} && $self->_active('opendkim.service')) { $self->_run('systemctl', '--no-ask-password', 'restart', '--', 'opendkim.service'); push @changed, 'restarted opendkim' }
        if ($self->{dovecot_changed} && $self->_active('dovecot.service')) { $self->_run('systemctl', '--no-ask-password', 'restart', '--', 'dovecot.service'); push @changed, 'restarted dovecot' }
        elsif ($self->{dovecot_reload} && $self->_active('dovecot.service')) { $self->_run('systemctl', '--no-ask-password', 'reload', '--', 'dovecot.service'); push @changed, 'reloaded dovecot' }
        if ($self->{postfix_changed} && $self->_active('postfix.service')) {
            my $verb = $self->{postfix_restart} ? 'restart' : 'reload';
            $self->_run('systemctl', '--no-ask-password', $verb, '--', 'postfix.service');
            push @changed, $verb eq 'restart' ? 'restarted postfix (listening addresses changed)' : 'reloaded postfix';
        }
        push @changed, $self->_reconcile_blocklink;
        unless ($self->fts) {
            for my $u (grep { $self->_active($_) } fts_timer()) {
                $self->_run('systemctl', '--no-ask-password', 'disable', '--now', '--', $u);
                push @changed, "stopped $u (fts is off)";
            }
        }
    }
    return @changed;
}

# the block-link milter: one from an older hearthd is restarted (it says which version it runs in
# its runtime directory); turned off in the config, its unit and the purge timer are stopped --
# they left units(), so the apply step no longer knows them
sub _reconcile_blocklink ($self) {
    my @changed;
    if ($self->milter_on) {
        return () unless $self->_active(blocklink_unit());
        my $vf = $self->blocklink_version_file;
        my $v = -f $vf ? (slurp($vf) =~ s/\s+$//r) : undef;
        if (defined $v && $v ne $Hearth::VERSION) {
            $self->_run('systemctl', '--no-ask-password', 'restart', '--', blocklink_unit());
            push @changed, 'restarted ' . blocklink_unit() . " (ran $v, now $Hearth::VERSION)";
        }
    }
    else {
        for my $u (grep { $self->_active($_) } blocklink_unit(), blocklink_timer()) {
            $self->_run('systemctl', '--no-ask-password', 'disable', '--now', '--', $u);
            push @changed, "stopped $u (block_link is off)";
        }
    }
    return @changed;
}
sub blocklink_version_file ($self) { return $self->{blocklink_version_file} // $ENV{HEARTH_BLOCKLINK_RUN} // '/run/hearth-mail-blocklink/version' }

sub _active ($self, $unit) { my ($rc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', $unit); return $rc == 0 }

# a banner from a TCP port: "220 ..." for SMTP, "* OK" for IMAP; an implicit-TLS
# port (993) says nothing until the client speaks, so a connection that stays
# open counts as answering ('' -- defined, empty)
sub banner ($self, $port) {
    return $self->{probe}->($port) if $self->{probe};
    my $sock = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Proto => 'tcp', Timeout => 3) or return undef;
    return '' unless IO::Select->new($sock)->can_read($port == 993 || $port == 465 ? 1 : 3);
    $sock->recv(my $buf, 512);
    close $sock;
    return $buf =~ s/\s+$//r;
}

# does something accept a connection on the port? (a milter says nothing until the MTA speaks)
sub port_open ($self, $port) {
    return defined $self->{probe}->($port) ? 1 : 0 if $self->{probe};
    my $sock = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Proto => 'tcp', Timeout => 3) or return 0;
    close $sock;
    return 1;
}

# ---- quotas -------------------------------------------------------------------------------

sub cmd_quota ($self, @args) {
    my ($email, $size) = @args;
    die "usage: hearth mail quota <email> [<size>|default]   (a size like 500M, 2G or 1T; 0 for unlimited)\n" if !defined $email || @args > 2 || $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    my $dbh = $self->dbh;
    my ($id) = $dbh->selectrow_array('SELECT account_id FROM identity.accounts WHERE lower(email) = lower(?)', undef, $email);
    die "no account $email\n" unless defined $id;
    die "the mail schema is not in place yet (sudo hearth apply)\n" unless $self->quota_table_ok;
    if (defined $size) {
        if ($size eq 'default') {
            $dbh->do('DELETE FROM mail.quotas WHERE account_id = ?', undef, $id);
            $self->say("$email: back to the default quota (" . _size_text($self->quota_mb) . ')');
        }
        else {
            my $mb = $size =~ /^(0|unlimited|none)$/i ? 0 : _parse_size($size);
            die "size must be like 500M, 2G, 1T or 0 (unlimited), got '$size'\n" unless defined $mb;
            $dbh->do('INSERT INTO mail.quotas (account_id, quota_mb) VALUES (?, ?) ON CONFLICT (account_id) DO UPDATE SET quota_mb = EXCLUDED.quota_mb, updated_at = now()', undef, $id, $mb);
            $self->say("$email: quota " . _size_text($mb));
        }
    }
    my ($own) = $dbh->selectrow_array('SELECT quota_mb FROM mail.quotas WHERE account_id = ?', undef, $id);
    my $limit = $own // $self->quota_mb;
    my ($rc, $out) = $self->runner->('doveadm', 'quota', 'get', '-u', lc $email);
    my ($used_kb) = $rc == 0 && $out =~ /^User quota\s+STORAGE\s+(\d+)/m ? $1 : undef;
    my ($messages) = $rc == 0 && $out =~ /^User quota\s+MESSAGE\s+(\d+)/m ? $1 : 0;
    # Dovecot answered: the account's usage row is refreshed too, so the admin page and the doctor see this mailbox as it is now
    eval { $self->quotas->set_usage('mail', $id, $used_kb * 1024, $messages) if defined $used_kb && !$self->dry_run && $self->quotas->usage_ok('mail') };
    $self->say(sprintf('%s: limit %s (%s)%s%s', $email, _size_text($limit), defined $own ? 'set for this account' : 'the default',
                       defined $used_kb ? ', used ' . ($used_kb < 1024 ? "$used_kb KB" : _size_text(int($used_kb / 1024 + 0.5))) : '',
                       Hearth::Quotas::over($limit, defined $used_kb ? $used_kb * 1024 : undef) ? ' -- OVER THE QUOTA: it cannot take or move mail' : ''));
    return 0;
}

# ---- what every mailbox holds: the record the admin page, the doctor and mail.prom read (Hearth::Mail::Usage) ---------
# hearth mail usage [--json]: on the vip holder (a pool of one always is), `doveadm -f tab quota get -A` -- every account the
# userdb iterates -- and one row per mailbox into mail.usage; elsewhere in a pool nothing is asked (the rows are the holder's)
# and the list is what the database holds. --quiet (the timer) says one line, and only when something is wrong; --json is for machines.
sub cmd_usage ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth mail usage [--json]\n" if @args;
    require Hearth::Mail::Usage;
    my $q = $self->quotas;
    die "the mail schema is not in place yet (sudo hearth apply)\n" unless $self->quota_table_ok && $q->usage_ok('mail');
    my $holder = $self->vip_held;
    my ($asked, $problem);
    if ($holder && !$self->dry_run) {
        my ($rc, $out, $err) = $self->runner->('doveadm', '-f', 'tab', 'quota', 'get', '-A');
        if ($rc == 0) {
            my $seen = Hearth::Mail::Usage::parse($out);
            my %id = map { $_->[1] => $_->[0] } @{ $self->dbh->selectall_arrayref("SELECT account_id, lower(email) FROM identity.accounts WHERE status = 'active'") };
            $asked = 0;
            for my $u (sort keys %$seen) { next unless defined $id{$u}; $q->set_usage('mail', $id{$u}, $seen->{$u}{bytes}, $seen->{$u}{messages}); $asked++ }
        }
        else { $problem = 'doveadm quota get -A failed: ' . errmsg($err || $out) }
    }
    # the list, from the database: every active account, its use, its limit
    my $default = $self->quota_mb;
    my $own = $q->quotas('mail');
    my $use = $q->usages('mail');
    my $accounts = $self->dbh->selectall_arrayref("SELECT account_id, lower(email) FROM identity.accounts WHERE status = 'active' ORDER BY 2");
    my @rows = map { my ($id, $email) = @$_; my $limit = $q->limit_mb($own->{$id}, $default);
                     { account_id => $id, email => $email, bytes => $use->{$id}{bytes}, messages => $use->{$id}{items}, age => $use->{$id}{age}, limit_mb => $limit,
                       own => (defined $own->{$id} ? JSON::PP::true : JSON::PP::false), over => (Hearth::Quotas::over($limit, $use->{$id}{bytes}) ? JSON::PP::true : JSON::PP::false) } } @$accounts;
    my $wrote = $holder && !$self->dry_run ? Hearth::Mail::Usage::write([ grep { defined $_->{bytes} } @rows ], $default) : 0;
    my $over = grep { $_->{over} } @rows;
    if ($self->opt('json')) { $self->json({ holder => ($holder ? JSON::PP::true : JSON::PP::false), asked => $asked, default_mb => $default, over => $over, mailboxes => \@rows, (defined $problem ? (problem => $problem) : ()) }); return $problem ? 1 : 0 }
    $self->say(table([ 'ACCOUNT', 'USED', 'MESSAGES', 'LIMIT', 'STATUS' ],
                     map { [ $_->{email}, bytes_text($_->{bytes}), (defined $_->{messages} ? $_->{messages} : '?'), _size_text($_->{limit_mb}) . ($_->{own} ? ' (own)' : ''),
                             $_->{over} ? 'OVER QUOTA' : !defined $_->{bytes} ? 'not recorded' : ($_->{age} // 0) > 1800 ? 'recorded ' . int($_->{age} / 60) . ' min ago' : 'ok' ] } @rows));
    my $summary = $self->dry_run ? 'mail: would ask Dovecot what ' . scalar(@rows) . ' mailboxes hold'
                : defined $asked ? "mail: recorded what $asked mailbox" . ($asked == 1 ? ' holds' : 'es hold') . ($wrote ? ', wrote ' . Hearth::Mail::Usage::file() : '')
                : $holder ? "mail: $problem" : 'mail: this node does not hold the mail vip ' . $self->vip . '; the node that does records the usage';
    $summary .= "; $over over quota" if $over;
    $self->say($summary);
    print { $self->{cli}{out} } "$summary\n" if $self->opt('quiet') && !$self->opt('json') && ($problem || $over);     # --quiet: the timer's journal gets only trouble
    return $problem ? 1 : 0;
}

# ---- what mail holds for an account outside the database: its Maildir ------------------
# <mailbox_root>/<domain>/<local>, both parts lowercased; undef for anything that is not one address -- a slash, a second @,
# or a part beginning with a dot (. and .. would lead out of the store, .indexes is the store's own directory)
sub mailbox_dir ($self, $email) {
    my ($local, $domain) = lc($email) =~ /^([^@\/.][^@\/]*)@([^@\/.][^@\/]*)$/ or return undef;
    return $self->mailbox_root . "/$domain/$local";
}
# the backup feature archives the mailboxes -- on a pool, from the node that holds the vip alone: the
# maildirs are one filesystem, and a pool of one holds everything (Hearth::VIP::held)
sub backup_paths ($self) { return $self->vip_held ? ($self->mailbox_root) : () }

# ---- hearth account deprovision --purge, and the admin page's mail.purge-account: the account's maildir and its index --------
# What the mail store holds for an account is named by its address (Dovecot's %d/%n), so the identity row need not be there
# any more: %o{account_id} is accepted for the callers that have only that left and is not needed. On a pool the store is a
# share root cannot read (vmail's 2770 root, Dovecot's 2700 domain directories, root squashed by the server), so every look
# and the removal go through vmail (Hearth::Storage::dir_exists / dir_kb / remove_dir: runuser when we are root and vmail
# exists, in-process otherwise; a test passes as_root/owner in %o). The index -- Dovecot's mailbox indexes and the Xapian
# full-text index -- lives inside the maildir on local storage and goes with it; beside the mail (<root>/.indexes/<d>/<u>,
# fts_index shared) or under /var/lib/dovecot/indexes/<d>/<u> on this node (fts_index local) it is a second object. The
# removal refuses any path that is not exactly <root>/<domain>/<local> (or the index's two-level path under its root):
# the store, a domain directory or anything a stray address could spell is never removed.
sub mail_user { return 'vmail' }
sub account_objects ($self, $email, %o) {
    my $dir = $self->mailbox_dir($email) or return ();
    my @objects;
    if (Hearth::Storage::dir_exists($self, mail_user(), $dir, %o)) {
        my $kb = Hearth::Storage::dir_kb($self, mail_user(), $dir, %o);
        push @objects, { what => 'mailbox', path => $dir, detail => sprintf('%s (%s)', $dir, defined $kb ? sprintf('%d MB', int($kb / 1024 + 0.5)) : 'size unknown') };
    }
    my $idx = $self->fts_dir($email);
    if ($idx ne $dir && Hearth::Storage::dir_exists($self, mail_user(), $idx, %o)) {
        push @objects, { what => 'mailbox index', path => $idx, detail => "$idx (Dovecot's indexes and the full-text index of the mailbox" . ($self->fts_shared_index ? '' : ', on this node') . ')' };
    }
    return @objects;
}
sub account_purge ($self, $email, %o) {
    my $dir = $self->mailbox_dir($email) or return ();
    my @gone;
    for my $obj ($self->account_objects($email, %o)) {
        my $p = $obj->{path};
        my $under = $obj->{what} eq 'mailbox' ? $self->mailbox_root : $self->fts_shared_index ? $self->mailbox_root . '/.indexes' : index_root();
        die "refusing to remove $p: not an account's directory under $under\n" unless $p =~ m{^\Q$under\E/[^/.][^/]*/[^/.][^/]*$};
        Hearth::Storage::remove_dir($self, mail_user(), $p, %o);
        push @gone, "removed the $obj->{what} $obj->{detail}";
    }
    return @gone;
}

# how many mailboxes the store holds: the directories two levels under the root (<domain>/<user>, dot entries left out). On a
# share root cannot read, asked of vmail through find (as maildir_strays does); undef when nobody could look.
sub mailbox_count_cmd ($root) { return ('runuser', '-u', 'vmail', '--', 'sh', '-c', 'cd / && exec find "$@"', 'find', $root, '-mindepth', '1', '-maxdepth', '2', '-name', '.*', '-prune', '-o', '-mindepth', '2', '-maxdepth', '2', '-type', 'd', '-print') }
sub mailbox_count ($self, %o) {
    my $root = $self->mailbox_root;
    my ($n, $denied) = (0, 0);
    if (opendir my $dh, $root) {
        for my $dom (grep { !/^\./ && -d "$root/$_" } readdir $dh) {
            opendir my $uh, "$root/$dom" or do { $denied++; next };
            $n += grep { !/^\./ && -d "$root/$dom/$_" } readdir $uh;
            closedir $uh;
        }
        closedir $dh;
    }
    else { return 0 unless -d $root || Hearth::Storage::as_owner_ok(mail_user(), as_root => $o{as_root}, owner => $o{vmail}); $denied++ }
    return $n unless $denied;
    return undef unless Hearth::Storage::as_owner_ok(mail_user(), as_root => $o{as_root}, owner => $o{vmail});   # the tests say so themselves
    my ($rc, $out) = $self->runner->(mailbox_count_cmd($root));
    return undef unless $rc == 0;
    return scalar grep { length } split /\n/, $out // '';
}

# Dovecot's maildir++ layout takes every dot entry in a mailbox root (<root>/<domain>/<user>/.Sent) for a folder. It reads
# the entry's type from the directory: a plain file is skipped, a symlink is followed -- and one that leads nowhere or to a
# file breaks the mailbox: stat(.dovecot.sieve/tmp) fails "Not a directory" on every quota count and every doveadm index of
# it. Old prod's maildirs carried `.dovecot.sieve` (a symlink to the active sieve script) and `.dovecot.svbin` (its compiled
# form, a plain file) in three mailbox roots, and an rsync brought them along (Hearth runs no sieve): Dovecot complained
# about the symlink 376 times and about the file never. A shared store also grows `.nfs<hex>` files: the NFS client's
# bookkeeping of a file deleted while a process still held it open, gone when it is closed -- a live one is normal and
# must not be named (the doctor would flap with every index rotation); one older than a day is a leftover.
# maildir_strays: every dot entry of a mailbox root that is no folder, up to $limit, as { path, kind, type, mtime } --
# kind 'junk' (a symlink, a fifo, a socket: Dovecot fails on it) or 'file' (a plain file: Dovecot skips it); maildir_junk
# and maildir_stray_files are the paths of each kind. The mailbox roots are walked as this process can -- a share an
# unprivileged container's root cannot read (the domain directories are vmail's 2700) is walked as vmail through find when
# we are root and vmail exists, and left alone otherwise. Never dies.
# the find as vmail, from / -- find goes back to its first directory when it is done and exits 1 when vmail may not enter it
# (root's home under a timer, the operator's by hand), which had every stray entry of a shared store ignored (gap 29);
# -xtype d drops a symlink to a directory (a folder), -printf gives the type letter and the mtime with the path
sub maildir_junk_cmd ($root) { return ('runuser', '-u', 'vmail', '--', 'sh', '-c', 'cd / && exec find "$@"', 'find', $root, '-mindepth', '3', '-maxdepth', '3', '-name', '.*', '!', '-type', 'd', '!', '-xtype', 'd', '-printf', '%y %T@ %p\n') }

sub maildir_strays ($self, $limit = 200, %o) {
    my $root = $self->mailbox_root;
    my $now = $o{now} // time;
    my (@strays, %seen);
    my $add = sub ($path, $type, $mtime) {
        return if $seen{$path}++;
        my $kind = $type eq 'f' ? 'file' : 'junk';
        return if $kind eq 'file' && $path =~ m{/\.nfs[0-9a-fA-F]+$} && $now - $mtime < 86400;   # NFS's own bookkeeping, still live
        push @strays, { path => $path, kind => $kind, type => $type, mtime => $mtime };
    };
    my $denied = 0;
    my @domains;
    # on a shared store root may not even open the root (the server squashes it): that is "denied" too, and the find as vmail
    # below is the only look there is -- returning nothing here hid every stray entry of a shared store (0.88.0-0.88.2)
    if (opendir my $dh, $root) { @domains = sort grep { !/^\./ && -d "$root/$_" } readdir $dh; closedir $dh } else { $denied++ }
    DOMAIN: for my $dom (@domains) {
        opendir my $uh, "$root/$dom" or do { $denied++; next };
        for my $user (sort grep { !/^\./ && -d "$root/$dom/$_" } readdir $uh) {
            opendir my $mh, "$root/$dom/$user" or do { $denied++; next };
            for my $e (sort grep { /^\./ && $_ ne '.' && $_ ne '..' } readdir $mh) {
                my $p = "$root/$dom/$user/$e";
                next if -d $p;                              # a folder (a symlink to one serves as one)
                my @st = lstat $p or next;
                $add->($p, (-l _ ? 'l' : -f _ ? 'f' : 'o'), $st[9]);
                last DOMAIN if @strays >= $limit;
            }
            closedir $mh;
        }
        closedir $uh;
    }
    my $as_root = $o{as_root} // ($> == 0 ? 1 : 0); my $vmail = $o{vmail} // (getpwnam('vmail') ? 1 : 0);   # the tests say so themselves
    if ($denied && $as_root && $vmail && @strays < $limit) {     # a share this root cannot read: vmail can
        my ($rc, $out) = $self->runner->(maildir_junk_cmd($root));
        if ($rc == 0) {
            for my $line (grep { length } split /\n/, $out // '') {
                my ($t, $m, $p) = split / /, $line, 3;
                next unless defined $p && length $p;
                $add->($p, $t, int($m // 0));
                last if @strays >= $limit;
            }
        }
    }
    return @strays;
}
sub maildir_junk        ($self, $limit = 200, %o) { return map { $_->{path} } grep { $_->{kind} eq 'junk' } $self->maildir_strays($limit, %o) }
sub maildir_stray_files ($self, $limit = 200, %o) { return map { $_->{path} } grep { $_->{kind} eq 'file' } $self->maildir_strays($limit, %o) }

sub status_text ($self) {
    my $smtp = $self->banner(25);
    my $imap = $self->banner(143);
    my @p;
    push @p, defined $smtp && $smtp =~ /^220/ ? 'smtp' : 'smtp NOT answering';
    push @p, defined $imap && $imap =~ /^\* OK/ ? 'imap' : 'imap NOT answering';
    my $n = $self->mailbox_count;
    return join(', ', @p) . (defined $n ? ", $n mailbox" . ($n == 1 ? '' : 'es') : '');
}

# ---- verbs ---------------------------------------------------------------------------

# ---- DKIM rotation ---------------------------------------------------------------------------------
# A new key under a new selector. The old record must stay published for a while (mail signed with
# it may still be in transit) and the new one must be visible before it signs. When the dns feature
# runs here the records are live the moment hearth writes them (a verifier never asked for the new
# name before, so nothing is cached), so the new key signs at once; with DNS elsewhere, rotate makes
# the key and prints the records, activate switches once they are visible. The retiring key goes
# dkim_retire_days later, from the next apply.

sub next_selector ($cur) { return $cur =~ /^(.*?)(\d+)$/ ? $1 . ($2 + 1) : "${cur}2" }
sub dns_local ($self) {
    return ($self->{dns} ? 1 : 0) if exists $self->{dns};
    my $cli = $self->cli or return 0;
    return (eval { $cli->config->is_enabled('dns') && $cli->features->exists('dns') }) ? 1 : 0;
}
sub dns_module ($self) { return $self->{dns} if exists $self->{dns}; return $self->dns_local ? eval { $self->cli->module('dns') } : undef }
sub resolv_conf ($self) { return $self->{resolv_conf} // $ENV{HEARTH_RESOLV_CONF} // '/etc/resolv.conf' }
sub resolver ($self) {
    return $self->{resolver} if exists $self->{resolver};
    my ($ns) = (eval { slurp($self->resolv_conf) } // '') =~ /^\s*nameserver\s+(\S+)/m;
    return $ns;
}
# Is the selector's record out there with this key? With the dns feature here, this node's own pdns
# is asked (what it serves is what the world gets); otherwise the node's resolver. Returns
# ($seen, $where): $seen 1 or 0, undef when nobody could be asked; $where 'here' or 'resolver'.
sub dkim_visible ($self, $zone, $sel) {
    my $p = $self->dkim_public_key($zone, $sel) or return (undef, undef);
    my $name = "$sel._domainkey.$zone";
    my ($r, $where);
    if (my $dns = $self->dns_module) {
        $r = $dns->can('answer_here') ? $dns->answer_here($name, 'TXT') : undef;
        $where = 'here';
    }
    else {
        my $server = $self->resolver or return (undef, 'resolver');
        $r = eval { $self->{dns_probe} ? $self->{dns_probe}->($server, $name, 'TXT') : do { require Hearth::DNS::Probe; Hearth::DNS::Probe::query($server, $name, 'TXT') } };
        $where = 'resolver';
    }
    return (undef, $where) unless $r;
    for my $a (@{ $r->{answers} // [] }) {
        next unless ($a->{type} // '') eq 'TXT';
        my $txt = join '', ($a->{data} // '') =~ /"([^"]*)"/g;
        return (1, $where) if index($txt, "p=$p") >= 0;
    }
    return (0, $where);
}
sub _visible_text ($seen, $where) {
    return '' unless defined $seen;
    return $where eq 'here' ? ($seen ? ', served here' : ', NOT served here yet (sudo hearth apply)') : ($seen ? ', visible in DNS' : ', NOT visible in DNS');
}
sub _date ($t) { my @l = localtime $t; return sprintf '%04d-%02d-%02d', $l[5] + 1900, $l[4] + 1, $l[3] }
sub _switch_dkim ($self, $new) {
    my $cur = $self->dkim_selector;
    my $now = $self->now;
    $self->config->update_feature('mail', sub ($f) { $f->{dkim_selector} = $new; $f->{dkim_retiring} = { selector => $cur, since => $now }; delete $f->{dkim_next} });
    $self->{fcfg} = $self->config->feature('mail');
    $self->{dns_changed} = 1;
    return $cur;
}
# `hearth mail dkim import <domain> <selector>`: a key another system signed with, PEM on stdin, so that
# mail keeps matching the record DNS already publishes the day it moves here. With --sign it becomes the
# signing key at once (the previous one retires as after a rotation); without, it waits as dkim_next.
sub dkim_import ($self, @args) {
    my $o = $self->getopts(\@args, 'sign', 'force');
    my ($zone, $sel) = @args;
    die "usage: hearth mail dkim import <domain> <selector> [--sign] [--force] < key.pem\n" if @args != 2 || !defined $zone || !defined $sel;
    $zone = lc $zone; $sel = lc $sel;
    die "usage: hearth mail dkim import: the selector '$sel' must be letters, digits and dashes\n" unless $sel =~ /^[a-z0-9][a-z0-9-]*$/;
    die "mail: $zone is not a mail domain here (features.mail.domains: " . join(', ', $self->domains) . ")\n" unless grep { $_ eq $zone } $self->domains;
    my $pem = do { local $/; <STDIN> } // '';
    die "mail: no key on stdin (pipe the PEM private key in)\n" unless $pem =~ /-----BEGIN (?:RSA )?PRIVATE KEY-----/;
    my $dir  = $self->dkim_dir;
    my $priv = "$dir/$zone/$sel.private";
    die "mail: $priv exists (--force replaces it)\n" if -f $priv && !$o->{force};
    die "mail: $sel is the key signing now; import under another selector, or --force to replace it in place\n" if $sel eq $self->dkim_selector && !$o->{force};
    die "mail: a new DKIM key (" . $self->dkim_next . ") is already waiting: hearth mail dkim activate or retire it first, or import with --sign\n"
        if defined $self->dkim_next && $self->dkim_next ne $sel && !$o->{sign};
    if ($self->dry_run) { $self->say("mail: would import the key as $priv" . ($o->{sign} ? " and sign with $sel now" : '')); return 0 }
    make_path("$dir/$zone");
    spew_atomic($priv, $pem =~ s/\r//gr =~ s/\n?\z/\n/r, 0640);
    my $gid = (getgrnam('opendkim'))[2];
    chown 0, $gid, $priv if defined $gid && $> == 0;
    my ($rc, $out, $err) = $self->runner->('openssl', 'rsa', '-in', $priv, '-pubout', '-out', "$dir/$zone/$sel.public");
    if ($rc != 0) { unlink $priv, "$dir/$zone/$sel.public"; die "mail: that is not an RSA private key openssl can read: " . errmsg($err || $out) . "\n" }
    chmod 0644, "$dir/$zone/$sel.public";
    $self->{dns_changed} = 1;
    my @changed = ("imported a DKIM key for $zone (selector $sel)");
    if ($o->{sign}) {
        if ($sel ne $self->dkim_selector) { $self->_switch_dkim($sel) }
        push @changed, $self->rerender, $self->_publish_dns;
        $self->say("mail: signing $zone with the imported key $sel now", $self->_dkim_record_lines($sel));
    }
    else {
        $self->config->update_feature('mail', sub ($f) { $f->{dkim_next} = $sel }) unless defined $self->dkim_next && $self->dkim_next ne $sel;
        $self->{fcfg} = $self->config->feature('mail');
        push @changed, $self->rerender;
        $self->say("mail: imported the key $sel for $zone; not signing yet (hearth mail dkim activate, or --sign). DNS must carry:", $self->_dkim_record_lines($sel));
    }
    $self->say_err("  $_") for @changed;
    return 0;
}

sub _publish_dns ($self) {
    my $dns = $self->dns_module or return ();
    my @c = eval { $dns->reconcile };
    return $@ ? ('dns: ' . errmsg($@)) : map { "dns: $_" } @c;
}
sub _dkim_record_lines ($self, $sel) {
    return map { my $p = $self->dkim_public_key($_, $sel); "  $sel._domainkey.$_  TXT  " . ($p ? _txt_chunks("v=DKIM1; k=rsa; p=$p") : '(no key yet)') } $self->domains;
}

sub cmd_dkim ($self, @args) {
    my $sub = (@args && $args[0] =~ /^(rotate|activate|retire|import)$/) ? shift @args : 'status';
    die "mail: DKIM signing is off (features.mail.dkim)\n" if $sub ne 'status' && !$self->dkim;
    return $self->dkim_rotate(@args)   if $sub eq 'rotate';
    return $self->dkim_activate(@args) if $sub eq 'activate';
    return $self->dkim_retire(@args)   if $sub eq 'retire';
    return $self->dkim_import(@args)   if $sub eq 'import';
    $self->getopts(\@args);
    die "usage: hearth mail dkim [rotate [--selector NAME]|activate [--force]|retire|import <domain> <selector> [--sign] [--force]]\n" if @args;
    unless ($self->dkim) { $self->say('mail: DKIM signing is off (features.mail.dkim)'); return 0 }
    my ($cur, $next, $ret, $local) = ($self->dkim_selector, $self->dkim_next, $self->dkim_retiring, $self->dns_local);
    $self->say("mail: DKIM signs with selector $cur" . ($local ? ' (the dns feature here publishes the records)' : ' (the records live at your DNS provider)'));
    for my $zone ($self->domains) {
        for my $sel ($self->dkim_selectors) {
            my $what = $sel eq $cur ? 'signing' : (defined $next && $sel eq $next) ? 'next, not signing yet' : 'retiring';
            my $priv = $self->dkim_dir . "/$zone/$sel.private";
            my $key  = -f $priv ? sprintf('key %d d old', int(($self->now - (stat $priv)[9]) / 86400)) : 'no key';
            $self->say(sprintf('  %-40s %-22s %s%s', "$sel._domainkey.$zone", $what, $key, _visible_text($self->dkim_visible($zone, $sel))));
        }
    }
    $self->say("  $ret->{selector} retires on " . _date($ret->{since} + $self->dkim_retire_days * 86400) . ' (hearth mail dkim retire drops it sooner)') if $ret;
    if (defined $next) {
        $self->say($local ? "  next: sudo hearth mail dkim activate" : ('  publish, if not yet:', $self->_dkim_record_lines($next), '  then: sudo hearth mail dkim activate'));
    }
    return 0;
}

sub dkim_rotate ($self, @args) {
    my $o = $self->getopts(\@args, 'selector=s');
    die "usage: hearth mail dkim rotate [--selector NAME]\n" if @args;
    my $cur = $self->dkim_selector;
    die "mail: a new DKIM key (" . $self->dkim_next . ") is already waiting: hearth mail dkim activate\n" if defined $self->dkim_next;
    my $new = lc($o->{selector} // next_selector($cur));
    die "usage: hearth mail dkim rotate: the selector '$new' must be letters, digits and dashes\n" unless $new =~ /^[a-z0-9][a-z0-9-]*$/;
    die "mail: $new is the selector signing now; pick another name\n" if $new eq $cur;
    die "mail: $new is the key being retired; pick another name\n" if $self->dkim_retiring && $self->dkim_retiring->{selector} eq $new;
    my $local = $self->dns_local;
    if ($self->dry_run) {
        $self->say("mail: would make DKIM key $new for " . join(', ', $self->domains) . ($local ? ", sign with it now and retire $cur in " . $self->dkim_retire_days . ' days' : ' and wait for its records to be published'));
        return 0;
    }
    my @changed = map { $self->_make_dkim_key($_, $new) } $self->domains;
    if ($local) {
        $self->_switch_dkim($new);
        push @changed, $self->rerender, $self->_publish_dns;
        $self->say("mail: signing with DKIM key $new now (" . join(', ', $self->domains) . ')',
                   "  $cur stays published until " . _date($self->now + $self->dkim_retire_days * 86400) . ' for mail still in transit, then goes (hearth mail dkim retire drops it sooner)');
    }
    else {
        $self->config->update_feature('mail', sub ($f) { $f->{dkim_next} = $new });
        $self->{fcfg} = $self->config->feature('mail');
        push @changed, $self->rerender;
        $self->say("mail: DKIM key $new made; it is not signing yet. Publish at your DNS provider:", $self->_dkim_record_lines($new), '  then: sudo hearth mail dkim activate');
    }
    $self->say_err("  $_") for @changed;
    return 0;
}

sub dkim_activate ($self, @args) {
    my $o = $self->getopts(\@args, 'force');
    die "usage: hearth mail dkim activate [--force]\n" if @args;
    my $new = $self->dkim_next // die "mail: no new DKIM key is waiting (hearth mail dkim rotate makes one)\n";
    unless ($o->{force}) {
        for my $zone ($self->domains) {
            my ($v, $where) = $self->dkim_visible($zone, $new);
            next if $v;
            die "mail: $new._domainkey.$zone is not " . (($where // '') eq 'here' ? 'served here' : 'visible in DNS') . ' yet' . (defined $v ? '' : ' (could not ask ' . (($where // '') eq 'here' ? 'this node\'s pdns' : 'the resolver') . ')')
              . ' -- ' . (($where // '') eq 'here' ? 'sudo hearth apply publishes it' : 'publish it (hearth mail dkim shows the record), give it time') . ", or --force\n";
        }
    }
    if ($self->dry_run) { $self->say("mail: would sign with DKIM key $new and retire " . $self->dkim_selector . ' in ' . $self->dkim_retire_days . ' days'); return 0 }
    my $cur = $self->_switch_dkim($new);
    my @changed = ($self->rerender, $self->_publish_dns);
    $self->say("mail: signing with DKIM key $new now (" . join(', ', $self->domains) . ')',
               "  keep $cur._domainkey published until " . _date($self->now + $self->dkim_retire_days * 86400) . ' for mail still in transit; hearth drops the key then (hearth mail dkim says so)'
               . ($self->dns_local ? '' : ', remove the record at your provider after that'));
    $self->say_err("  $_") for @changed;
    return 0;
}

sub dkim_retire ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth mail dkim retire\n" if @args;
    my $r = $self->dkim_retiring // die "mail: no DKIM key is retiring\n";
    if ($self->dry_run) { $self->say("mail: would drop DKIM key $r->{selector} now"); return 0 }
    my @changed = ($self->retire_dkim($r->{selector}, 'retired by hand'), $self->rerender, $self->_publish_dns);
    $self->say("mail: DKIM key $r->{selector} dropped" . ($self->dns_local ? '; its record left DNS' : "; remove $r->{selector}._domainkey at your DNS provider"));
    $self->say_err("  $_") for @changed;
    return 0;
}

# messages in Postfix's queue (postqueue -p: its last line counts them), undef when postqueue could not say
sub queue_count ($self) {
    my ($rc, $out) = $self->runner->('postqueue', '-p');
    return undef unless $rc == 0 && defined $out;
    return $out =~ /-- (\d+) Kbytes in (\d+) Requests?/ ? $2 + 0 : $out =~ /Mail queue is empty/ ? 0 : undef;
}

# ---- the admin page (docs/login.md "Features"; the worker is hearth fleet requests, docs/fleet.md) -----------------
# admin_facts, cheap and local (asked every minute): queue (postqueue's count), mailboxes (as `hearth mail status`
# counts them), usage_counted_at (epoch of the newest mail.usage row: when the vip holder last asked Dovecot), dkim
# ([ { selector, domain, state (signing|next|retiring), signing (bool), key (bool: its private key is on this node),
# public (the key's base64 body, so the API's show-domain can compare it with the record DNS publishes) } ] -- `published`
# is not among them: only a DNS lookup can tell, and the facts never ask the network; `hearth mail dkim` does, and the
# API's admin domains do on the API node), mail_host and dmarc_policy (what the records should say), vip_holder (bool,
# only when features.mail.vip is set), storage (local|shared).
# admin_requests: mail.purge-account { email, account_id } -- the maildir and its index go, as account_purge does.
sub admin_facts ($self) {
    my %f = (queue => $self->queue_count, mailboxes => $self->mailbox_count, storage => ($self->storage_shared ? 'shared' : 'local'), mail_host => $self->mail_host, dmarc_policy => $self->dmarc_policy);
    my $q = eval { $self->quotas };
    $f{usage_counted_at} = ($q && eval { $q->usage_ok('mail') }) ? $q->last_counted('mail') : undef;
    my ($cur, $next, $ret) = ($self->dkim_selector, $self->dkim_next, $self->dkim_retiring);
    $f{dkim} = [ $self->dkim ? (map { my $zone = $_; map { my $sel = $_;
                     { selector => $sel, domain => $zone, state => ($sel eq $cur ? 'signing' : (defined $next && $sel eq $next) ? 'next' : 'retiring'),
                       signing => ($sel eq $cur ? JSON::PP::true : JSON::PP::false), key => (-f $self->dkim_dir . "/$zone/$sel.private" ? JSON::PP::true : JSON::PP::false),
                       public => $self->dkim_public_key($zone, $sel) } } $self->dkim_selectors } $self->domains) : () ];
    $f{vip_holder} = ($self->vip_held ? JSON::PP::true : JSON::PP::false) if defined $self->vip;
    # the mail domains this node's config names (the domains checker keeps a tombstone while a node still names its domain)
    $f{config_domains} = [ $self->config_domains ];
    return \%f;
}
sub admin_requests ($self) {
    return ('mail.purge-account' => { summary => "remove a deleted account's mailbox and its index from the mail store", code => 'request_purge_account' },
            # the open IMAP and submission connections of an account end: served where Dovecot holds them -- the node that
            # holds the mail vip (a pool of one always does); queued by every path that ends credentials
            # (Hearth::Identity::Store::kick_mail: a new password, a revocation, a lock, a suspension)
            'mail.kick-account' => { summary => "end an account's open mail connections (doveadm kick) and flush Dovecot's auth cache for it", code => 'request_kick_account', serves => 'vip_held' });
}
# `doveadm kick <user>` ends every IMAP, POP3 and submission connection the account holds here, then `doveadm auth cache
# flush <user>` forgets any cached answer about its password (Hearth renders no auth cache, so this is for a Dovecot that
# has one anyway). The kick is the request; a flush that fails is noted, not a failure. No `-f`: in 2.3 it forces a
# shared process, in 2.4 it names a passdb field -- the plain form means the same on both. The address is the user mask
# doveadm takes: a wildcard in it (* ?) would kick others, so it is refused.
sub request_kick_account ($self, $args = {}) {
    my $email = lc($args->{email} // die "mail.kick-account: no email given\n");
    die "mail.kick-account: '$email' is not an email address\n" unless $email !~ /[*?\s]/ && $self->mailbox_dir($email);
    my ($rc, $out, $err) = $self->runner->('doveadm', 'kick', $email);
    # nobody connected is no failure: 2.4 says "0 connections kicked" (exit 0), 2.3 "no users found" (exit 68, EX_NOUSER)
    die 'mail.kick-account: doveadm kick failed: ' . errmsg($err || $out || "exit $rc") . "\n" if $rc != 0 && $rc != 68 && (($out // '') . ($err // '')) !~ /no (?:such )?users?\b|not found|0 connections/i;
    my @l = ("kicked the open mail connections of $email" . (length($out // '') ? ': ' . ($out =~ s/\s+/ /gr =~ s/\s+$//r) : ''));
    my ($frc, $fout, $ferr) = $self->runner->('doveadm', 'auth', 'cache', 'flush', $email);
    push @l, $frc == 0 ? "flushed Dovecot's auth cache for $email" : "Dovecot's auth cache was not flushed (no cache, or: " . errmsg($ferr || $fout || "exit $frc") . ')';
    return @l;
}
sub request_purge_account ($self, $args = {}) {
    my $email = $args->{email} // die "mail.purge-account: no email given\n";
    die "mail.purge-account: '$email' is not an email address\n" unless $self->mailbox_dir($email);
    my @gone = $self->account_purge($email, account_id => $args->{account_id});
    return @gone ? @gone : ("no mailbox for $email under " . $self->mailbox_root . ' on this node');
}

sub cmd_status ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth mail status [--json]\n" if @args;
    my %b = map { $_ => $self->banner($_) } (25, 587, 143, 993);
    my ($crt, undef, $kind) = $self->tls_files;
    my $queued = $self->queue_count;
    my $bl = $self->milter_on ? ($self->port_open(blocklink_port()) ? 1 : 0) : undef;
    my %e = $self->edge_ports;
    my $vip = $self->vip;
    my $data = { host => $self->mail_host, domains => [ $self->domains ], mailboxes => $self->mailbox_count, queued => $queued, (%e ? (edge_ports => \%e) : ()),
                 storage => ($self->storage_shared ? 'shared' : 'local'), storage_mode => $self->storage_mode, vip => $vip, vip_held => (defined $vip ? ($self->vip_held ? JSON::PP::true : JSON::PP::false) : undef),
                 smtp => $b{25}, submission => $b{587}, imap => $b{143}, imaps => (defined $b{993} ? 'tls' : undef), tls => (-f $crt ? $crt : undef), tls_kind => (-f $crt ? $kind : undef),
                 block_link => $self->block_link, block_link_url => ($self->block_link_on ? $self->block_link_url : undef), block_link_milter => (defined $bl ? ($bl ? JSON::PP::true : JSON::PP::false) : undef),
                 reply_identity => ($self->reply_identity ? JSON::PP::true : JSON::PP::false) };
    my $cl = $self->calendar_links;
    $data->{calendar_links} = $cl ? "$cl->{url}/app/m/" : undef;
    if ($self->opt('json')) { $self->json($data); return 0 }
    $self->say("mail for " . join(', ', $self->domains) . " at " . $self->mail_host,
        '  smtp 25:        ' . ($b{25} // 'not answering'), '  submission 587: ' . ($b{587} // ($self->submission ? 'not answering' : 'off')),
        '  imap 143:       ' . ($b{143} // 'not answering'), '  imaps 993:      ' . (defined $b{993} ? 'answering (TLS)' : 'not answering'),
        "  mailboxes:      " . ($self->mailbox_count // '?') . " under " . $self->mailbox_root, '  queue:          ' . (defined $queued ? "$queued message" . ($queued == 1 ? '' : 's') : '?'),
        '  storage:        ' . $self->storage_text . ($self->storage_mode eq 'auto' ? '' : ' (storage: ' . $self->storage_mode . ')'),
        (defined $vip ? ('  vip:            ' . $vip . ($self->vip_held ? ' held here: IMAP, delivery and SASL answer on this node' : ' held by another node') . ' (lmtp ' . lmtp_port() . ', sasl ' . sasl_port() . ')') : ()),
        '  tls:            ' . (-f $crt ? "$crt ($kind" . ($kind eq 'self-signed' ? ' until the certificates feature' : '') . ')' : 'none'),
        $cl ? ('  calendar links: ' . "$cl->{url}/app/m/... for $cl->{ttl_days} days (milter on 127.0.0.1:" . blocklink_port() . ($bl ? ' answering' : ' NOT answering') . ')') : (),
        '  block link:     ' . ($self->block_link_on ? $self->block_link . ' (milter on 127.0.0.1:' . blocklink_port() . ($bl ? ' answering' : ' NOT answering') . '), links at ' . $self->block_link_url . '/block/...' : 'off'),
        '  reply identity: ' . ($self->reply_identity ? 'on (a reply to mail that came to a masked address goes out from it; the milter first on submission)' : $self->milter_on ? 'off (reply_identity: false)' : 'off (the milter does not run)'),
        (%e ? ('  edge listeners: ' . join(', ', map { "$_ -> $e{$_}" . ($self->port_open($e{$_}) ? '' : ' (NOT listening)') } sort { $a <=> $b } keys %e) . ' (PROXY protocol from ' . join(', ', $self->edges) . ')') : ()));
    return (defined $b{25} && defined $b{143} && ($bl // 1)) ? 0 : 1;
}

# the purge timer's verb: links older than the store's 90 days go, and the reply identity's records older than its 400
sub cmd_blocklink ($self, $action = '', @args) {
    $self->getopts(\@args);
    die "usage: hearth mail blocklink purge\n" unless $action eq 'purge' && !@args;
    require Hearth::Mail::BlockLink::Store;
    my $store = Hearth::Mail::BlockLink::Store->new(dbh => $self->dbh);
    unless ($store->table_ok) { $self->say('mail: no block links table yet (sudo hearth apply migrates the mail schema)'); return 0 }
    my $replies = $store->reply_table_ok;
    if ($self->dry_run) { $self->say('mail: would drop block links older than ' . $store->days . ' days' . ($replies ? ' and reply-identity records older than ' . $store->reply_days : '')); return 0 }
    my $n = $store->purge;
    $self->say("mail: dropped $n block link" . ($n == 1 ? '' : 's') . ' older than ' . $store->days . ' days');
    if ($replies) { my $r = $store->purge_replies; $self->say("mail: dropped $r reply-identity record" . ($r == 1 ? '' : 's') . ' older than ' . $store->reply_days . ' days') }
    return 0;
}

# ---- full-text search: the sweep (docs/mail.md, "Full-text search") ---------------------------------
# hearth mail index --all | --account <email>   doveadm index -u <user> '*' per account, one at a time, as root;
#                                               progress as counts only (never a subject or an address beyond the account)
# hearth mail index --status                    per account: messages, mailboxes, the size of the index on disk
# hearth mail index optimize                    doveadm fts optimize -u <user> per account (the weekly timer)
# The mailbox side is active/passive behind the vip: only the node that holds it sweeps, the others say who does.
sub cmd_index ($self, @args) {
    my $o = $self->getopts(\@args, 'account=s', 'all', 'status');
    my $action = @args && $args[0] eq 'optimize' ? shift @args : '';
    die "usage: hearth mail index [--account <email> | --all] [--status]   |   hearth mail index optimize\n" if @args || ($o->{all} && defined $o->{account}) || (!$action && !$o->{status} && !$o->{all} && !defined $o->{account});
    die "mail: full-text search is off (features.mail.fts) or Dovecot is older than 2.4\n" unless $self->fts;
    my @accounts = defined $o->{account} ? (lc $o->{account}) : $self->index_accounts;
    if (defined $o->{account}) { die "mail: '$o->{account}' is not an email address\n" unless $o->{account} =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/ }
    if ($action || !$o->{status}) {
        if (defined(my $vip = $self->vip)) {
            unless ($self->vip_held) { $self->say("mail: this node does not hold the mail vip $vip; the node that does indexes (it reads and writes the mailboxes' indexes)"); return 0 }
        }
    }
    if ($o->{status}) {
        $self->say(sprintf '%-40s %9s %9s %10s', 'account', 'messages', 'folders', 'index KB');
        my ($tm, $tk) = (0, 0);
        for my $a (@accounts) {
            my ($rc, $out) = $self->runner->('doveadm', '-f', 'tab', 'mailbox', 'status', '-u', $a, 'messages', '*');
            my ($m, $f) = (0, 0);
            if ($rc == 0) { for (split /\n/, $out) { next if /^mailbox\b/; if (/(\d+)\s*$/) { $m += $1; $f++ } } }
            my ($drc, $dout) = $self->runner->('runuser', '-u', 'vmail', '--', 'du', '-sk', '--', $self->fts_dir($a) . ($self->fts_shared_index ? '' : '/xapian-indexes'));
            my ($kb) = $drc == 0 && $dout =~ /^(\d+)/ ? $1 : 0;
            ($tm += $m, $tk += $kb);
            $self->say(sprintf '%-40s %9d %9d %10d', $a, $m, $f, $kb);
        }
        $self->say(sprintf '%-40s %9d %9s %10d', 'total (' . scalar(@accounts) . ' accounts)', $tm, '', $tk);
        my $sf = $self->fts_state_file;
        $self->say('last sweep: ' . (-f $sf ? (slurp($sf) =~ s/\s+$//r) : 'never'));
        return 0;
    }
    if ($self->dry_run) { $self->say('mail: would ' . ($action ? 'optimize' : 'index') . ' ' . scalar(@accounts) . ' account' . (@accounts == 1 ? '' : 's')); return 0 }
    my ($ok, $bad, $t0) = (0, 0, time);
    my $total = @accounts;
    for my $i (0 .. $#accounts) {
        my $a = $accounts[$i];
        my $t = time;
        my @cmd = $action ? ('doveadm', 'fts', 'optimize', '-u', $a) : ('doveadm', 'index', '-u', $a, '*');
        my ($rc, $out, $err) = $self->runner->(@cmd);
        if ($rc == 0) { $ok++ } else { $bad++ }
        $self->say(sprintf 'mail: %s %d/%d %s in %d s%s', ($action ? 'optimize' : 'index'), $i + 1, $total, $a, time - $t, $rc == 0 ? '' : ' FAILED: ' . substr(errmsg($err || $out), 0, 200));
    }
    $self->say("mail: " . ($action ? 'optimized' : 'indexed') . " $ok account" . ($ok == 1 ? '' : 's') . ($bad ? ", $bad failed" : '') . ' in ' . (time - $t0) . ' s');
    unless ($action || defined $o->{account}) {
        my $sf = $self->fts_state_file;
        make_path((split m{/(?=[^/]+$)}, $sf)[0]);
        spew_atomic($sf, $bad ? "failed " . time . " $bad of $total accounts did not index (journalctl -u dovecot)\n" : "done " . time . " $total accounts\n", 0644);
    }
    return $bad ? 1 : 0;
}
sub index_accounts ($self) {
    my $rows = $self->dbh->selectcol_arrayref(q{SELECT lower(email) FROM identity.accounts WHERE status = 'active' ORDER BY 1});
    return @{ $rows // [] };
}

sub cmd_queue ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth mail queue\n" if @args;
    my ($rc, $out, $err) = $self->runner->('postqueue', '-p');
    $self->say(errmsg($out || $err) || 'Mail queue is empty');
    return $rc == 0 ? 0 : 1;
}

# deliver a message to an account on this machine and watch for it
sub cmd_test ($self, @args) {
    $self->getopts(\@args);
    my $email = shift @args;
    die "usage: hearth mail test <email>\n" if !defined $email || @args;
    die "mail: '$email' is not an email address\n" unless $email =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    my ($user, $domain) = map { lc } split /@/, $email;
    die "mail: $domain is not a mail domain here (" . join(', ', $self->domains) . ")\n" unless grep { $_ eq $domain } $self->domains;
    my $dir = $self->mailbox_root . "/$domain/$user/new";
    my %before = -d $dir ? map { $_ => 1 } _ls($dir) : ();
    my $stamp = "hearth-mail-test-" . time . "-$$";
    my $msg = "From: hearth\@$domain\nTo: $email\nSubject: $stamp\n\nThis is hearth mail test $stamp.\n";
    if ($self->dry_run) { $self->say("mail: would send a test message to $email"); return 0 }
    my ($rc, $out, $err) = $self->runner->('sendmail', '-t', '-oi', { stdin => $msg });
    die "mail: sendmail failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    for (1 .. 50) {
        my @new = grep { !$before{$_} } (-d $dir ? _ls($dir) : ());
        for my $f (@new) {
            my $text = slurp("$dir/$f");
            if ($text =~ /\Q$stamp\E/) {
                my $signed = $text =~ /^DKIM-Signature:/m ? ', DKIM-signed' : ($self->dkim ? ', NOT DKIM-signed' : '');
                $self->say("mail: delivered to $dir/$f$signed");
                return 0;
            }
        }
        select(undef, undef, undef, 0.2);
    }
    die "mail: the test message to $email did not arrive in $dir within 10 s (hearth mail queue, journalctl -u postfix -u dovecot)\n";
}
sub _ls ($dir) { opendir my $dh, $dir or return (); my @f = grep { !/^\./ } readdir $dh; closedir $dh; return @f }

sub _run ($self, @cmd) {
    my ($rc, $out, $err) = $self->runner->(@cmd);
    die "$cmd[0] failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    return 1;
}
sub _random ($n) {
    my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9);
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $bytes, $n or die "cannot read /dev/urandom: $!\n";
    close $fh;
    return join '', map { $c[ ord($_) % @c ] } split //, $bytes;
}

1;
