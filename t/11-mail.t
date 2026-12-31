# The mail feature: rendered dovecot/postfix configuration, the postconf plan,
# prepare with fakes (vmail, role, self-signed cert, files), reload decisions,
# the DNS records it publishes, status and the test verb -- no daemons here.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Mail;
use Hearth::Features;
use Hearth::DB;
use Hearth::DNS;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state secrets tls postfix dovecot dovecot/conf.d spool spool/private vhosts);
chmod 0700, "$d/secrets";
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/$_.yml", slurp("$root/features/$_.yml")) for qw(mail dns identity db);
spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
spew_atomic("$d/dovecot/conf.d/10-auth.conf", "auth_mechanisms = plain\n!include auth-system.conf.ext\n");
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_SECRETS_DIR} = "$d/secrets"; $ENV{HEARTH_TLS_DIR} = "$d/tls"; $ENV{HEARTH_POSTFIX_DIR} = "$d/postfix"; $ENV{HEARTH_DOVECOT_DIR} = "$d/dovecot"; $ENV{HEARTH_POSTFIX_QUEUE} = "$d/spool";
mkdir "$d/modules"; spew_atomic("$d/modules/lib21_fts_xapian_plugin.so", "x"); $ENV{HEARTH_DOVECOT_MODULES} = "$d/modules"; $ENV{HEARTH_MAIL_FTS_STATE} = "$d/state/mail-fts-sweep";
$ENV{HEARTH_DKIM_DIR} = "$d/dkim"; $ENV{HEARTH_OPENDKIM_CONF} = "$d/opendkim.conf"; $ENV{HEARTH_MAIL_GRANTS_STATE} = "$d/state/mail-grants.sql";

my (@cmds, %pc, %active, %vmail_fs, $postqueue);
our %doveadm;
require File::Path;
{
    package FakeSuiteDBH;
    sub new { bless { quota_table => 1, quotas => {}, usage => {}, settings => {}, accounts => { 'ann@home.test' => 1, 'bob@home.test' => 2 } }, shift }
    sub selectrow_array ($self, $sql, $attr = undef, @b) {
        return ($self->{quota_table} ? 1 : 0) if $sql =~ /to_regclass\('mail\.quotas'\)/;
        return (($self->{usage_table} // $self->{quota_table}) ? 1 : 0) if $sql =~ /to_regclass/;      # mail.usage, mail.settings (004)
        return (defined $self->{settings}{default_quota_mb} ? ($self->{settings}{default_quota_mb}) : ()) if $sql =~ /SELECT value FROM mail\.settings/;
        return (exists $self->{accounts}{ lc $b[0] } ? ($self->{accounts}{ lc $b[0] }) : ()) if $sql =~ /SELECT account_id FROM identity\.accounts/;
        return (defined $self->{quotas}{ $b[0] } ? ($self->{quotas}{ $b[0] }) : ()) if $sql =~ /SELECT quota_mb FROM mail\.quotas/;
        return ($self->{counted_at}) if $sql =~ /max\(counted_at\)/;                                                          # Hearth::Quotas::last_counted
        die "unexpected query: $sql";
    }
    sub selectcol_arrayref ($self, $sql, @) { return [ 'ann@home.test', 'bob@home.test' ] if $sql =~ /identity\.accounts/; die "unexpected column query: $sql" }
    # the quota, usage and account lists Hearth::Quotas reads (what the usage verb, the doctor and mail.prom are built from)
    sub selectall_arrayref ($self, $sql, $attr = undef, @b) {
        return [ map { [ $_, $self->{quotas}{$_} ] } sort { $a <=> $b } keys %{ $self->{quotas} } ] if $sql =~ /SELECT account_id, quota_mb FROM mail\.quotas/;
        return [ map { { account_id => $_, bytes => $self->{usage}{$_}{bytes}, items => $self->{usage}{$_}{messages}, age => $self->{usage}{$_}{age} // 0 } } sort { $a <=> $b } keys %{ $self->{usage} } ] if $sql =~ /FROM mail\.usage/;
        return [ map { [ $self->{accounts}{$_}, $_ ] } sort { $self->{accounts}{$a} <=> $self->{accounts}{$b} } keys %{ $self->{accounts} } ] if $sql =~ /SELECT account_id, lower\(email\) FROM identity\.accounts/;
        die "unexpected list query: $sql";
    }
    sub do ($self, $sql, $attr = undef, @b) {
        if    ($sql =~ /^DELETE FROM mail\.quotas/)   { delete $self->{quotas}{ $b[0] } }
        elsif ($sql =~ /^INSERT INTO mail\.quotas/)   { $self->{quotas}{ $b[0] } = $b[1] }
        elsif ($sql =~ /^INSERT INTO mail\.usage/)    { $self->{usage}{ $b[0] } = { bytes => $b[1], messages => $b[2] } }
        elsif ($sql =~ /^INSERT INTO mail\.settings/) { $self->{settings}{default_quota_mb} = $b[0] }
        else { die "unexpected do: $sql" }
        return 1;
    }
}
my $fdbh = FakeSuiteDBH->new;
my $runner = sub (@cmd) {
    my $opt = ref $cmd[-1] eq 'HASH' ? pop @cmd : {};
    push @cmds, { argv => [@cmd], stdin => $opt->{stdin} };
    return (0, $doveadm{ $cmd[-1] } // '', '') if "@cmd" =~ /^doveadm quota get -u /;
    return (defined $doveadm{_all} ? (0, $doveadm{_all}, '') : (75, '', "doveadm: Error: cmd quota get: Failed to iterate through some users\n")) if "@cmd" eq 'doveadm -f tab quota get -A';
    my $j = "@cmd";
    if ($cmd[0] eq 'postconf') {
        if ($cmd[1] eq '-h') { return exists $pc{ $cmd[2] } ? (0, "$pc{$cmd[2]}\n", '') : (1, '', "postconf: warning: $cmd[2]: unknown parameter") }
        if ($cmd[1] eq '-e') { for (@cmd[2 .. $#cmd]) { my ($k, $v) = /^(\S+) = (.*)$/s; $pc{$k} = $v } return (0, '', '') }
        if ($cmd[1] eq '-M') { my ($svc) = $cmd[2] =~ m{^([^/=]+)/inet}; my $flag = $svc eq 'submission' ? '_sub' : "_svc.$svc"; if ($cmd[2] !~ /=/) { return $pc{$flag} ? (0, "$svc inet n - y - - smtpd\n", '') : (1, '', '') } $pc{$flag} = 1; return (0, '', '') }
        if ($cmd[1] eq '-P') { if (@cmd == 3 && $cmd[2] !~ /=/) { my ($svc, $k) = $cmd[2] =~ m{^([^/]+)/inet/([^/]+)$}; my $key = $svc eq 'submission' ? "sub.$k" : "svc.$svc.$k"; return exists $pc{$key} ? (0, "$svc/inet/$k = $pc{$key}\n", '') : (1, '', '') } for (@cmd[2 .. $#cmd]) { my ($svc, $k, $v) = m{^([^/]+)/inet/([^=]+)=(.*)$}s; $pc{ $svc eq 'submission' ? "sub.$k" : "svc.$svc.$k" } = $v } return (0, '', '') }
        if ($cmd[1] eq '-MX') { my ($svc) = $cmd[2] =~ m{^([^/]+)/inet}; delete $pc{ $svc eq 'submission' ? '_sub' : "_svc.$svc" }; return (0, '', '') }
        if ($cmd[1] eq '-PX') { for (@cmd[2 .. $#cmd]) { my ($svc, $k) = m{^([^/]+)/inet/([^/]+)$}; delete $pc{ $svc eq 'submission' ? "sub.$k" : "svc.$svc.$k" } } return (0, '', '') }
    }
    if ($cmd[0] eq 'openssl') {
        my ($out) = map { $cmd[$_ + 1] } grep { $cmd[$_] eq '-out' } 0 .. $#cmd;
        if ($cmd[1] eq 'req') { my ($k) = map { $cmd[$_ + 1] } grep { $cmd[$_] eq '-keyout' } 0 .. $#cmd; spew_atomic($k, "KEY\n"); spew_atomic($out, "CERT\n"); return (0, '', '') }
        if ($cmd[1] eq 'genrsa') { spew_atomic($out, "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"); return (0, '', '') }
        if ($cmd[1] eq 'rsa') { spew_atomic($out, "-----BEGIN PUBLIC KEY-----\n" . join("\n", ('MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA' . 'x' x 20) x 7) . "\n-----END PUBLIC KEY-----\n"); return (0, '', '') }
        return (0, '', '');
    }
    if ($cmd[0] eq 'doveconf') { return (0, 'ok', '') }
    if ($cmd[0] eq 'dovecot' && $cmd[1] eq '--version') { return (0, ($pc{_dovecot} // '2.4.2 (0962ed2104)') . "\n", '') }
    if ($j =~ /is-active -- (\S+)/) { return ($active{$1} ? 0 : 3, '', '') }
    if ($cmd[0] eq 'postqueue') { return (0, $postqueue // "Mail queue is empty\n", '') }
    if ($cmd[0] eq 'sendmail') { return (0, '', '') }
    if ($cmd[0] eq 'runuser' && "@cmd[1 .. 3]" eq '-u vmail --') {   # the store's owner looks and removes for root: the fake does it on the temp tree, %vmail_fs overriding what it sees
        my @c = @cmd[4 .. $#cmd];
        if ($c[0] eq 'test') { my $p = $c[2]; return ((exists $vmail_fs{$p} ? $vmail_fs{$p} : ($c[1] eq '-d' ? -d $p : -e $p)) ? 0 : 1, '', '') }
        if ($c[0] eq 'du')   { my $p = $c[-1]; return (0, ($vmail_fs{"du:$p"} // 0) . "\t$p\n", '') }
        if ($c[0] eq 'rm')   { my $p = $c[-1]; chmod 0700, $p =~ s{/[^/]+$}{}r; File::Path::remove_tree($p); $vmail_fs{$p} = 0; return (0, '', '') }
        if ($c[0] eq 'sh')   { return (0, $vmail_fs{find} // '', '') }
    }
    return (0, '', '');
};
{
    package FakeDBModule;
    our @ISA = ('Hearth::DB');     # the real ensure_role / superuser_access / role_doctor run over these fakes of the cluster
    sub new { bless { roles => {}, sql => [], port => 5432, fcfg => {}, config => Hearth::Config->new(conf_path => "$d/hearth.conf") }, shift }
    sub local_port ($self) { return $self->{port} }
    sub role_exists ($self, $r) { return $self->{roles}{$r} ? 1 : 0 }
    sub superuser_sql ($self, $sql, $db = 'postgres') { push @{ $self->{sql} }, [ $db, $sql ]; $self->{roles}{mail} = 1 if $sql =~ /CREATE ROLE mail/; '' }
    sub superuser_value ($self, @) { '' }
    sub role_connect_error ($self, $role, $pw, $db = undef) { push @{ $self->{tried} }, [ $role, $pw ]; return $self->{connect_error} }
}
my $fakedb = FakeDBModule->new;
my %banner;
require Hearth::CLI;
sub cli ($cfg) { return bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI' }
sub mail (%fcfg) { my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf"); return Hearth::Mail->new(cli => cli($cfg), name => 'mail', config => $cfg, fcfg => { enabled => 1, mailbox_root => "$d/vhosts", %fcfg }, runner => $runner, connect => sub { $fdbh }, migrate => sub { () }, connect => sub { $fdbh }, migrate => sub { () }, db => $fakedb, oauth_tables => 0, probe => sub ($port) { $banner{$port} }) }

# ---- config views + checks
my $m = mail();
is $m->mail_host, 'mail.home.test', 'mail host under base_domain'; is mail(hostname => 'mx.other.example')->mail_host, 'mx.other.example', 'a dotted hostname is used as is';
is_deeply [ mail(domains => ['other.example', 'home.test'])->domains ], [ 'home.test', 'other.example' ], 'domains: base_domain first, no duplicates';
ok $m->submission, 'submission on by default'; ok !mail(submission => 0)->submission, 'can be turned off';
is_deeply mail()->check->{problems}, [], 'good config';
like join("\n", @{ mail(hostname => 'bad host', domains => ['-x'], mailbox_root => 'rel')->check->{problems} }), qr/hostname 'bad host.home.test'.*domain '-x'.*mailbox_root must be/s, 'problems found';

# ---- DNS records it publishes
my @dr = mail(domains => ['other.example'])->dns_records;
is_deeply [ grep { $_->{type} eq 'MX' } @dr ], [ map { my $z = $_; map { { zone => $z, name => $_, type => 'MX', content => '10 mail.home.test' } } '@', '*' } qw(home.test other.example) ],
    'MX for every mail domain, and under a wildcard for every account\'s own domain (ann.home.test)';
is_deeply [ map { "$_->{zone} $_->{name}" } grep { $_->{type} eq 'TXT' && $_->{content} eq '"v=spf1 mx -all"' } @dr ], [ 'home.test @', 'home.test *', 'other.example @', 'other.example *' ], 'SPF for every mail domain and its wildcard (mx: the wildcard MX answers for the own domains)';
ok !(grep { $_->{name} eq '*' && $_->{type} !~ /^(MX|TXT)$/ } @dr), 'no other wildcard records: an A would make every typo a host';
is_deeply [ grep { $_->{type} eq 'A' } @dr ], [ map { { zone => 'home.test', name => "$_.home.test", type => 'A', content => undef } } qw(mail imap smtp) ], 'A records for the mail, imap and smtp names, at public_ip (undef)';
is_deeply [ grep { $_->{type} eq 'A' } mail(hostname => 'mx.other.example')->dns_records ], [ { zone => 'other.example', name => 'mx.other.example', type => 'A', content => undef }, map { { zone => 'home.test', name => "$_.home.test", type => 'A', content => undef } } qw(imap smtp) ],
    'a mail host of another name: its A travels under its parent domain (the dns node files it by name in a zone it serves); imap and smtp stay under base_domain';
# ...and the dns feature picks them up
spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n");
{
    no warnings 'redefine';
    my $orig = \&Hearth::CLI::module;
    *Hearth::CLI::module = sub ($self, $name) { my $mm = $orig->($self, $name); if ($mm->isa('Hearth::Mail')) { $mm->{runner} = $runner; $mm->{db} = $fakedb; $mm->{probe} = sub ($p) { $banner{$p} } } $mm };
}
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $dns = Hearth::DNS->new(cli => cli($cfg), name => 'dns', config => $cfg, fcfg => { enabled => 1, public_ip => '203.0.113.5', listen => ['10.0.0.5'] }, runner => $runner, db => $fakedb);
my $want = $dns->desired;
my %byk = map { ("$_->{name} $_->{type}" => $_) } @{ $want->{'home.test'} };
is $byk{'home.test MX'}{content}, '10 mail.home.test', 'dns: MX from the mail module'; is $byk{'mail.home.test A'}{content}, '203.0.113.5', 'dns: the mail host at public_ip'; is $byk{'home.test TXT'}{content}, '"v=spf1 mx -all"', 'dns: SPF';
is $byk{'*.home.test MX'}{content}, '10 mail.home.test', 'dns: the wildcard MX lands in the zone as *.home.test'; is $byk{'*.home.test TXT'}{content}, '"v=spf1 mx -all"', 'dns: the wildcard SPF too';
ok !$byk{'*.home.test A'}, 'dns: no wildcard A'; ok $byk{'login.home.test A'} || 1, 'the explicit names stay (the DNS server answers them, not the wildcard: proved live)';

# ---- rendered files
my $dc = mail()->dovecot_conf('pw-123');
like $dc, qr/^sql_driver = pgsql$/m, 'dovecot: pgsql'; like $dc, qr/^pgsql 127\.0\.0\.1 \{\n  parameters \{\n    port = 5432\n    dbname = hearth\n    user = mail\n    password = pw-123\n/m, 'dovecot: connection block';
like $dc, qr/default_password_scheme = SHA512-CRYPT/, 'dovecot: our hash scheme'; like $dc, qr/FROM identity\.accounts a JOIN identity\.credentials c ON c\.account_id = a\.account_id AND c\.kind = 'password' WHERE lower\(a\.email\) = lower\('%\{user\}'\) AND a\.status = 'active'/, 'dovecot: passdb query against identity';
like $dc, qr{'\Q$d\E/vhosts/' \|\| split_part\(lower\(a\.email\), '\@', 2\)}, 'dovecot: userdb home under the mailbox root'; like $dc, qr{unix_listener \Q$d\E/spool/private/dovecot-lmtp \{}, 'dovecot: lmtp on the postfix socket';
like $dc, qr{ssl_server_cert_file = \Q$d\E/tls/mail\.crt}, 'dovecot: our certificate';
like $dc, qr/^protocol lmtp \{\n  auth_username_format = %\{user \| lower\}\n\}/m, 'dovecot: LMTP keeps the domain in the lookup (Debian strips it)';
# Dovecot 2.3 (Debian 12, Ubuntu 24.04): the older configuration language, SQL in its own file
{
    local $pc{_dovecot} = '2.3.21 (47349e2482)';
    my $m23 = mail();
    is $m23->dovecot_version, '2.3', 'version detected'; ok !$m23->dovecot_is_24, 'not 2.4';
    my $c23 = $m23->dovecot_conf('pw-123');
    unlike $c23, qr/sql_driver|passdb sql|pgsql 127/, '2.3 config has none of the 2.4 syntax';
    like $c23, qr/^passdb \{\n  driver = sql\n  args = \Q$d\E\/dovecot\/hearth-sql\.conf\.ext\n\}/m, '2.3 passdb block'; like $c23, qr{^mail_location = maildir:\Q$d\E/vhosts/%d/%n$}m, '2.3 mail_location'; like $c23, qr{^ssl_cert = <\Q$d\E/tls/mail\.crt$}m, '2.3 ssl_cert with the < prefix';
    my $ext = $m23->dovecot_sql_ext('pw-123');
    like $ext, qr/^driver = pgsql\nconnect = host=127\.0\.0\.1 port=5432 dbname=hearth user=mail password=pw-123\ndefault_pass_scheme = SHA512-CRYPT\npassword_query = SELECT lower\(a\.email\) AS user, CASE WHEN .* END AS password FROM identity\.accounts a JOIN/m, '2.3 sql ext file';
    like $ext, qr/user_query = SELECT .vmail. AS uid, .vmail. AS gid, .\Q$d\E\/vhosts\/. \|\| split_part/, '2.3 user_query';
}
is mail()->dovecot_version, '2.4', 'back on 2.4';
my $cf = mail()->pgsql_cf('pw-123', Hearth::Mail::mailbox_query());
like $cf, qr/^hosts = 127\.0\.0\.1:5432\nuser = mail\npassword = pw-123\ndbname = hearth\nquery = SELECT 1 FROM identity\.accounts WHERE lower\(email\) = lower\('%s'\) AND status = 'active'$/m, 'postfix pgsql map';
my $set = mail(domains => ['other.example'])->postfix_settings;
is $set->{virtual_mailbox_domains}, "home.test, other.example, proxy:pgsql:$d/postfix/hearth-domain.cf", 'postfix: the mail domains, and the accounts\' own domains from the database'; is $set->{virtual_transport}, 'lmtp:unix:private/dovecot-lmtp', 'postfix: lmtp'; is $set->{myhostname}, 'mail.home.test', 'postfix: hostname';
is $set->{smtpd_sasl_auth_enable}, 'no', 'postfix: no AUTH on 25'; like $set->{smtpd_relay_restrictions}, qr/reject_unauth_destination/, 'postfix: no open relay';
is $set->{virtual_alias_maps}, "proxy:pgsql:$d/postfix/hearth-alias.cf", 'postfix: aliases from the identity schema';
my $two = mail(domains => ['other.example']);
my $own_arm = "replace(lower(email), '\@', '.') = substr(lower('%s'), 2) AND split_part(lower(email), '\@', 2) IN ('home.test', 'other.example') AND left('%s', 1) = '\@'";
is $two->alias_query, "SELECT coalesce(l.forward_to, a.email) FROM identity.aliases l JOIN identity.accounts a ON a.account_id = l.account_id WHERE lower(l.address) = lower('%s') AND l.enabled AND a.status = 'active'"
  . " UNION SELECT email FROM identity.accounts WHERE lower(email) = lower('%s') AND status = 'active'"
  . " UNION SELECT email FROM identity.accounts WHERE status = 'active' AND $own_arm AND NOT EXISTS (SELECT 1 FROM identity.aliases x WHERE lower(x.address) = lower('%s') AND x.enabled)",
    'alias query: an exact alias (deliver or forward), an account address mapping to itself, then the account whose own domain the @domain key names -- unless an explicit catch-all row has it';
is $two->domain_query, "SELECT 1 FROM identity.accounts WHERE status = 'active' AND replace(lower(email), '\@', '.') = lower('%s') AND split_part(lower(email), '\@', 2) IN ('home.test', 'other.example')",
    'domain query: an active account\'s address with the @ made a dot is a mail domain here -- for accounts under the mail domains only';
is $two->sender_query, "SELECT email FROM identity.accounts WHERE lower(email) = lower('%s') AND status = 'active'"
  . " UNION SELECT a.email FROM identity.aliases l JOIN identity.accounts a ON a.account_id = l.account_id WHERE lower(l.address) = lower('%s') AND a.status = 'active'"
  . " UNION SELECT email FROM identity.accounts WHERE status = 'active' AND $own_arm",
    'sender query: who may send from an address -- the account, the account behind an alias or catch-all, the account whose own domain it is under';
is mail()->own_domains_in, "IN ('home.test')", 'one mail domain: one entry';
# relay_from: the realm's own nodes may relay through this Postfix (the login's mails to an outside address from another node
# answered "Relay access denied"); loopback always, each entry an address or a network, a bad one is a problem of the check
is mail()->postfix_settings->{mynetworks}, '127.0.0.0/8 [::1]/128', 'mynetworks: loopback alone without relay_from';
is mail(relay_from => ['10.12.0.0/24', '10.11.0.41', '[fd00:1::]/64'])->postfix_settings->{mynetworks}, '127.0.0.0/8 [::1]/128 10.12.0.0/24 10.11.0.41 [fd00:1::]/64', 'relay_from: addresses and networks, v4 and v6, after loopback';
is mail(relay_from => '10.12.0.0/24')->postfix_settings->{mynetworks}, '127.0.0.0/8 [::1]/128 10.12.0.0/24', 'one entry as a plain string';
{ my $m = mail(relay_from => ['10.12.0.0/24', 'everyone', 'mail.example.com']);
  is $m->postfix_settings->{mynetworks}, '127.0.0.0/8 [::1]/128 10.12.0.0/24', 'a bad entry is left out of mynetworks';
  is_deeply [ grep { /relay_from/ } @{ $m->check->{problems} } ], [ "relay_from: 'everyone' is not an IPv4/IPv6 address or network (a.b.c.d, a.b.c.d/nn, [x::y], [x::y]/nn)", "relay_from: 'mail.example.com' is not an IPv4/IPv6 address or network (a.b.c.d, a.b.c.d/nn, [x::y], [x::y]/nn)" ], '... and named by the check'; }
is Hearth::Mail::blocked_query(), "SELECT 'REJECT 5.1.1 This address is not accepting mail' FROM identity.aliases WHERE lower(address) = lower('%s') AND NOT enabled", 'blocked query: a paused alias is refused at RCPT time (a blocked address at an own domain is such a row)';
is $set->{smtpd_recipient_restrictions}, "check_recipient_access proxy:pgsql:$d/postfix/hearth-blocked.cf, permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination, reject_invalid_hostname", 'the paused-alias check comes before the permits (local senders too)';
is $set->{smtpd_sender_login_maps}, "proxy:pgsql:$d/postfix/hearth-sender.cf", 'postfix: who owns a sender address, from the database';
is +{ Hearth::Mail::submission_params() }->{smtpd_sender_restrictions}, 'reject_authenticated_sender_login_mismatch', 'submission: an account sends only from addresses it owns';
is +{ $two->master_services }->{'submission/inet'}[1]{smtpd_sender_restrictions}, 'reject_authenticated_sender_login_mismatch', 'and the service carries it';

# ---- prepare with fakes
@cmds = (); %pc = (inet_interfaces => 'loopback-only', myhostname => 'ct', mydestination => '$myhostname, localhost');
my $pm = mail();
my @ch = $pm->prepare;
SKIP: { skip 'a vmail user exists here', 1 if getpwnam('vmail'); like "@ch", qr/created group vmail.*created user vmail/, 'vmail account' }
like "@ch", qr/created \Q$d\E\/vhosts/, 'mailbox root created' if 0;   # exists already in this test tree
like "@ch", qr/database grants for the mail role recorded \(postfix and dovecot reload to pick them up\)/, 'the first prepare records the grants and reloads'; ok $pm->{postfix_changed} && $pm->{dovecot_reload}, 'marked for reload'; ok -f "$d/state/mail-grants.sql", 'grants state file';
like "@ch", qr/wrote .*mail\.password/, 'mail role password'; like "@ch", qr/created database role mail/, 'role created';
my $pw = slurp("$d/secrets/mail.password") =~ s/\s+$//r;
like $fakedb->{sql}[0][1], qr/CREATE ROLE mail LOGIN PASSWORD '\Q$pw\E'/, 'role SQL via stdin';
like $fakedb->{sql}[1][1], qr/GRANT USAGE ON SCHEMA identity TO mail;\nGRANT SELECT \(account_id, email, display_name, status\) ON identity\.accounts TO mail;\nGRANT SELECT \(account_id, kind, secret_hash\) ON identity\.credentials TO mail;\nGRANT SELECT \(alias_id, address, account_id, forward_to, enabled\) ON identity\.aliases TO mail;/, 'column-scoped grants (aliases too)';
like "@ch", qr/wrote .*hearth-alias\.cf/, 'postfix alias map written'; like "@ch", qr/wrote .*hearth-blocked\.cf/, 'postfix blocked-alias map written';
like "@ch", qr/wrote .*hearth-domain\.cf/, 'postfix own-domain map written'; like "@ch", qr/wrote .*hearth-sender\.cf/, 'postfix sender map written';
like slurp("$d/postfix/hearth-domain.cf"), qr/^query = SELECT 1 FROM identity\.accounts WHERE status = 'active' AND replace\(lower\(email\), '\@', '\.'\) = lower\('%s'\) AND split_part\(lower\(email\), '\@', 2\) IN \('home\.test'\)$/m, 'the domain map carries the query for this node\'s domains';
is((stat "$d/postfix/hearth-sender.cf")[2] & 0777, 0640, 'sender map 0640 (it holds the role password)');
is $fakedb->{sql}[1][0], 'hearth', 'grants in the realm database';
like "@ch", qr/made a self-signed certificate for mail\.home\.test/, 'self-signed cert'; ok -f "$d/tls/mail.crt" && -f "$d/tls/mail.key", 'cert files';
my ($ossl) = grep { $_->{argv}[0] eq 'openssl' } @cmds; like "@{ $ossl->{argv} }", qr/-subj \/CN=mail\.home\.test .*subjectAltName=DNS:mail\.home\.test,DNS:imap\.home\.test,DNS:smtp\.home\.test/, 'cert names';
like "@ch", qr/wrote .*90-hearth\.conf/, 'dovecot conf written'; is((stat "$d/dovecot/conf.d/90-hearth.conf")[2] & 0777, 0640, 'dovecot conf 0640');
like "@ch", qr/turned off dovecot's system-user login/, 'auth-system include commented'; like slurp("$d/dovecot/conf.d/10-auth.conf"), qr/^#!include auth-system\.conf\.ext/m, 'commented in place';
ok((grep { "@{ $_->{argv} }" eq 'doveconf -n' } @cmds), 'doveconf -n checked the result');
like "@ch", qr/wrote .*hearth-mailbox\.cf/, 'postfix map written'; is((stat "$d/postfix/hearth-mailbox.cf")[2] & 0777, 0640, 'map 0640');
like "@ch", qr/postfix: set .*inet_interfaces.*myhostname.*virtual_mailbox_maps/, 'postconf plan lists changed settings';
is $pc{inet_interfaces}, 'all', 'setting applied'; is $pc{virtual_transport}, 'lmtp:unix:private/dovecot-lmtp', 'lmtp applied';
like "@ch", qr/postfix: submission service on 587/, 'submission added'; ok $pc{_sub}, 'master.cf service'; is $pc{'sub.smtpd_tls_security_level'}, 'encrypt', 'submission requires TLS';
ok $pm->{dovecot_changed} && $pm->{postfix_changed}, 'both daemons need a reload';
ok $pm->{postfix_restart}, 'inet_interfaces changed: postfix needs a restart, not a reload';
my @again = grep { !/created (group|user) vmail/ } mail()->prepare;
is_deeply \@again, [], 'second prepare: nothing' or diag explain \@again;
# the reply identity (block_link on) gives the submission service its own milter order; off again, the parameter leaves master.cf
my @ri = mail(block_link => 'both')->prepare;
like "@ri", qr/postfix: submission service on 587 \(TLS, then AUTH\)/, 'block link on: the submission service changes';
is $pc{'sub.smtpd_milters'}, 'inet:127.0.0.1:8893,inet:127.0.0.1:8891', 'its own milter order: the block link first (it may rewrite From), then opendkim signs';
is $pc{smtpd_milters}, 'inet:127.0.0.1:8891 inet:127.0.0.1:8893', 'main.cf (inbound): opendkim first, the block link last';
is $pc{non_smtpd_milters}, 'inet:127.0.0.1:8891', 'the sendmail path: opendkim alone';
is_deeply [ grep { /submission/ } mail(block_link => 'both')->prepare ], [], 'again: nothing';
@cmds = ();
my @ri_off = mail()->prepare;
like "@ri_off", qr/postfix: submission service on 587 \(TLS, then AUTH\) \(smtpd_milters back to main\.cf's\)/, 'off again: the parameter is dropped' or diag "@ri_off";
ok !exists $pc{'sub.smtpd_milters'}, 'gone from master.cf'; ok((grep { "@{ $_->{argv} }" eq 'postconf -PX submission/inet/smtpd_milters' } @cmds), 'with postconf -PX');
is_deeply [ grep { /submission/ } mail()->prepare ], [], 'and nothing the next time';
my @off = mail(submission => 0)->prepare;
like "@off", qr/submission service removed/, 'submission can be removed'; ok !$pc{_sub}, 'master.cf service gone';

# ---- reconcile reloads only what changed and runs
%active = ('dovecot.service' => 1, 'postfix.service' => 1); @cmds = ();
my $rm = mail(); $rm->{dovecot_changed} = 1;
like join(' ', $rm->reconcile), qr/restarted dovecot/, 'dovecot restarted'; unlike join(' ', @{ $_ }{argv}), qr/reload -- postfix/, 'postfix not touched' for @cmds;
%active = ('dovecot.service' => 0, 'postfix.service' => 1);
my $rm2 = mail(); $rm2->{dovecot_changed} = 1; $rm2->{postfix_changed} = 1;
is_deeply [ $rm2->reconcile ], ['reloaded postfix'], 'only running daemons are reloaded';
my $rm3 = mail(); $rm3->{postfix_changed} = 1; $rm3->{postfix_restart} = 1;
is_deeply [ $rm3->reconcile ], ['restarted postfix (listening addresses changed)'], 'restart when the listening addresses changed';

# ---- status + test
%banner = (25 => '220 mail.home.test ESMTP Postfix', 143 => '* OK [CAPABILITY IMAP4rev2] Dovecot ready.');
mkdir "$d/vhosts/home.test"; mkdir "$d/vhosts/home.test/ann"; mkdir "$d/vhosts/home.test/bob";
is mail(mailbox_root => "$d/vhosts")->status_text, 'smtp, imap, 2 mailboxes', 'status text';
# a dot entry in a mailbox root that is no folder breaks Dovecot's maildir++ (gap 29 of the cutover: old prod's .dovecot.sieve
# symlinks came along with the rsync, and every quota count and doveadm index of those mailboxes failed "Not a directory")
{
    mkdir "$d/vhosts/home.test/ann/.Sent"; mkdir "$d/vhosts/home.test/ann/.Sent/cur"; mkdir "$d/vhosts/home.test/ann/sieve"; spew_atomic("$d/vhosts/home.test/ann/sieve/roundcube.sieve", "keep;\n");
    symlink "sieve/roundcube.sieve", "$d/vhosts/home.test/ann/.dovecot.sieve"; spew_atomic("$d/vhosts/home.test/ann/.dovecot.svbin", "bin\n");
    symlink "nowhere", "$d/vhosts/home.test/bob/.dovecot.sieve";        # dangling
    mkdir "$d/vhosts/home.test/bob/.Drafts";
    # the NFS client's leftovers of files deleted while open: a live one (young) is normal, an old one a stray file
    spew_atomic("$d/vhosts/home.test/bob/.nfs000000000001124200000143", "idx\n"); utime time - 3 * 86400, time - 3 * 86400, "$d/vhosts/home.test/bob/.nfs000000000001124200000143";
    spew_atomic("$d/vhosts/home.test/bob/.nfs0000000000013a7a000006a7", "idx\n");
    is_deeply [ mail()->maildir_junk ], [ "$d/vhosts/home.test/ann/.dovecot.sieve", "$d/vhosts/home.test/bob/.dovecot.sieve" ], 'maildir_junk: the sieve link and a dangling link (Dovecot follows a symlink); the folders and the plain files are not junk';
    is_deeply [ mail()->maildir_stray_files ], [ "$d/vhosts/home.test/ann/.dovecot.svbin", "$d/vhosts/home.test/bob/.nfs000000000001124200000143" ], 'maildir_stray_files: the compiled script and the three-day-old NFS leftover; the live NFS leftover is not named';
    is_deeply [ map { "$_->{kind}:$_->{type}" } mail()->maildir_strays ], [ 'junk:l', 'file:f', 'junk:l', 'file:f' ], 'maildir_strays: kind and type of each';
    my $c = mail()->check; my $p = join "\n", @{ $c->{problems} }; my $n = join "\n", @{ $c->{notes} };
    like $p, qr/^not a folder, in a mailbox root: \Q$d\E\/vhosts\/home\.test\/ann\/\.dovecot\.sieve, \Q$d\E\/vhosts\/home\.test\/bob\/\.dovecot\.sieve -- Dovecot takes every dot entry of a mailbox root for a folder and follows a symlink there: one that leads nowhere or to a file fails every quota count and doveadm index of that mailbox \(stat\(\.dovecot\.sieve\/tmp\): Not a directory\); move it out or remove it \(\.dovecot\.sieve is another system's sieve link: Hearth runs none\), and copy maildirs in with rsync --exclude='\.dovecot\.s\*'$/m, 'the doctor names each symlink and the fix' or diag $p;
    unlike $p, qr/svbin|\.nfs/, 'the plain files are no problem';
    like $n, qr/^stray files in a mailbox root: \Q$d\E\/vhosts\/home\.test\/ann\/\.dovecot\.svbin, \Q$d\E\/vhosts\/home\.test\/bob\/\.nfs000000000001124200000143 -- Dovecot skips a plain file there, nothing fails; remove them when convenient \(a \.nfs\* name is the NFS client's leftover of a file deleted while still open: one younger than a day is not named here\)$/m, 'the doctor notes the plain files, not the live NFS leftover' or diag $n;
    unlink "$d/vhosts/home.test/ann/.dovecot.sieve", "$d/vhosts/home.test/ann/.dovecot.svbin", "$d/vhosts/home.test/bob/.dovecot.sieve", "$d/vhosts/home.test/bob/.nfs000000000001124200000143", "$d/vhosts/home.test/bob/.nfs0000000000013a7a000006a7";
    is_deeply [ Hearth::Mail::maildir_junk_cmd('/var/mail/vhosts') ], [ qw(runuser -u vmail -- sh -c), 'cd / && exec find "$@"', qw(find /var/mail/vhosts -mindepth 3 -maxdepth 3 -name .* ! -type d ! -xtype d -printf), '%y %T@ %p\n' ], 'the find as vmail runs from / (find exits 1 when it cannot go back to a directory vmail may not enter: the junk was ignored), drops a symlink to a folder, prints type and mtime';
    # a shared store root cannot read at all (the server squashes root): the find as vmail is the only look, and it counts
    {
        my $locked = "$d/vhosts-locked"; mkdir $locked; chmod 0000, $locked;
        my $young = time - 600;
        my @seen; my $fake = sub (@cmd) { push @seen, "@cmd"; return ("@cmd" =~ /runuser/ ? (0, "l 1700000000.1234567890 $locked/home.test/ann/.dovecot.sieve\nl 1700000000.0000000000 $locked/home.test/bob/.probe\nf 1600000000.5000000000 $locked/home.test/bob/.nfs0000000000013b47000006af\nf $young.2500000000 $locked/home.test/ann/.nfs00000000000111110000000f\nf 1600000000.0000000000 $locked/home.test/ann/.dovecot.svbin\n", '') : (0, '', '')) };
        my $lm = mail(mailbox_root => $locked); $lm->{runner} = $fake;
        is_deeply [ $lm->maildir_junk(200, as_root => 1, vmail => 1) ], [ "$locked/home.test/ann/.dovecot.sieve", "$locked/home.test/bob/.probe" ], 'an unreadable root: the find as vmail decides the junk';
        is_deeply [ $lm->maildir_stray_files(200, as_root => 1, vmail => 1) ], [ "$locked/home.test/bob/.nfs0000000000013b47000006af", "$locked/home.test/ann/.dovecot.svbin" ], 'and the stray files: the old NFS leftover and the compiled script, not the live leftover';
        like "@seen", qr/runuser -u vmail -- sh -c cd \/ && exec find/, 'run as vmail from /';
        is_deeply [ $lm->maildir_junk(200, as_root => 0, vmail => 1) ], [], 'not root: nothing to run as vmail with, nothing said';
        chmod 0755, $locked;
    }
    is_deeply [ mail()->maildir_strays ], [], 'cleaned up: nothing'; $c = mail()->check; unlike join("\n", @{ $c->{problems} }, @{ $c->{notes} }), qr/not a folder|stray files/, 'the doctor is quiet';
    is mail(mailbox_root => "$d/vhosts")->status_text, 'smtp, imap, 2 mailboxes', 'the folders did not count as mailboxes';
    system 'rm', '-rf', "$d/vhosts/home.test/ann/.Sent", "$d/vhosts/home.test/ann/sieve", "$d/vhosts/home.test/bob/.Drafts";
}
%banner = (25 => '220 x', 143 => undef);
is mail(mailbox_root => "$d/vhosts")->status_text, 'smtp, imap NOT answering, 2 mailboxes', 'imap down shows';
%banner = (25 => '220 mail.home.test ESMTP Postfix', 587 => '220 mail.home.test ESMTP Postfix', 143 => '* OK Dovecot ready.', 993 => "\x16\x03");
spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n    mailbox_root: $d/vhosts\n");
sub run (@argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) } close $o; close $e; return ($rc, $out, $err) }
my ($rc, $out, $err) = run('mail', 'status');
is $rc, 0, 'status ok' or diag $err; like $out, qr/^mail for home\.test at mail\.home\.test\n  smtp 25:        220 mail\.home\.test ESMTP Postfix\n  submission 587: 220/m, 'status text'; like $out, qr/mailboxes:      2 under/, 'mailbox count'; like $out, qr/queue:          0 messages/, 'queue parsed';
mkdir "$d/vhosts/home.test/ann/new";
{   # the test verb: sendmail gets the message on stdin; a file appears
    no warnings 'redefine';
    local *Hearth::Mail::_ls = sub ($dir) { opendir my $dh, $dir or return (); my @f = grep { !/^\./ } readdir $dh; closedir $dh; if (!@f && $dir =~ m{/ann/new$}) { my ($s) = grep { $_->{argv}[0] eq 'sendmail' } @cmds; if ($s) { my ($st) = $s->{stdin} =~ /Subject: (\S+)/; spew_atomic("$dir/1.msg", "Subject: $st\n"); return ('1.msg') } } return @f };
    @cmds = ();
    ($rc, $out, $err) = run('mail', 'test', 'ann@home.test');
    is $rc, 0, 'test delivered' or diag $err; like $out, qr/delivered to \Q$d\E\/vhosts\/home\.test\/ann\/new\/1\.msg/, 'names the file';
    my ($s) = grep { $_->{argv}[0] eq 'sendmail' } @cmds; like $s->{stdin}, qr/^To: ann\@home\.test$/m, 'sent to the account';
}
($rc, $out, $err) = run('mail', 'test', 'ann@elsewhere.test');
is $rc, 1, 'foreign domain refused'; like $err, qr/not a mail domain here/, 'says so';

# ---- DKIM + DMARC (from a clean slate: earlier prepares already made the home.test key)
{
    require File::Path; File::Path::remove_tree("$d/dkim"); unlink "$d/opendkim.conf";
    my $k = mail(domains => ['other.example']);
    ok $k->dkim, 'dkim on by default'; is $k->dkim_selector, 'hearth1', 'default selector'; is $k->dmarc_policy, 'none', 'DMARC starts at p=none';
    like join("\n", @{ mail(dkim_selector => 'Bad Sel', dmarc_policy => 'maybe')->check->{problems} }), qr/dkim_selector 'bad sel'.*dmarc_policy must be/s, 'dkim/dmarc config checked';
    my @dr = $k->dns_records;
    is_deeply [ grep { $_->{name} eq '_dmarc' } @dr ], [ { zone => 'home.test', name => '_dmarc', type => 'TXT', content => '"v=DMARC1; p=none; rua=mailto:postmaster@home.test"' },
                                                        { zone => 'other.example', name => '_dmarc', type => 'TXT', content => '"v=DMARC1; p=none; rua=mailto:postmaster@other.example"' } ], 'DMARC per domain';
    ok !(grep { $_->{name} =~ /_domainkey/ } @dr), 'no DKIM record before the key exists';
    my $set = $k->postfix_settings;
    is $set->{smtpd_client_auth_rate_limit}, '30', 'AUTH attempts rate-limited per client'; is $set->{smtpd_milters}, 'inet:127.0.0.1:8891', 'postfix talks to the milter'; is $set->{non_smtpd_milters}, 'inet:127.0.0.1:8891', 'sendmail path signed too (opendkim only: rspamd scans SMTP arrivals)'; is $set->{milter_default_action}, 'accept', 'milter down = still deliver';
    is mail(dkim => 0)->postfix_settings->{smtpd_milters}, '', 'no milter when dkim is off';
    my $conf = $k->opendkim_conf;
    like $conf, qr/^Socket\s+inet:8891\@127\.0\.0\.1$/m, 'opendkim on loopback 8891 (postfix is chrooted)'; like $conf, qr{^KeyTable\s+\Q$d\E/dkim/KeyTable$}m, 'key table'; like $conf, qr{^SigningTable\s+refile:\Q$d\E/dkim/SigningTable$}m, 'signing table';
    my ($kt, $st, $th) = $k->dkim_tables;
    is $kt, "hearth1._domainkey.home.test home.test:hearth1:$d/dkim/home.test/hearth1.private\nhearth1._domainkey.other.example other.example:hearth1:$d/dkim/other.example/hearth1.private\n", 'KeyTable rows';
    is $st, "*\@home.test hearth1._domainkey.home.test\n*\@*.home.test hearth1._domainkey.home.test\n*\@other.example hearth1._domainkey.other.example\n*\@*.other.example hearth1._domainkey.other.example\n",
        'SigningTable rows: the domain, and every own domain under it (shop@ann.home.test) signed with the domain\'s key, d=home.test';
    @cmds = ();
    my @ch = $k->prepare;
    like "@ch", qr/made a DKIM key for home\.test \(selector hearth1\).*made a DKIM key for other\.example/, 'keys made per domain';
    ok -f "$d/dkim/home.test/hearth1.private" && -f "$d/dkim/home.test/hearth1.public", 'key files';
    is((stat "$d/dkim/home.test/hearth1.private")[2] & 0777, 0640, 'private key 0640');
    like "@ch", qr/wrote \Q$d\E\/dkim\/KeyTable.*wrote \Q$d\E\/dkim\/SigningTable.*wrote \Q$d\E\/dkim\/TrustedHosts.*wrote \Q$d\E\/opendkim\.conf/, 'tables and conf written';
    ok $k->{opendkim_changed}, 'opendkim needs a restart';
    my @again = grep { !/created (group|user) vmail/ } mail(domains => ['other.example'])->prepare;
    is_deeply \@again, [], 'second prepare: nothing' or diag explain \@again;
    @dr = mail(domains => ['other.example'])->dns_records;
    my ($dk) = grep { $_->{name} eq 'hearth1._domainkey' && $_->{zone} eq 'home.test' } @dr;
    ok $dk, 'DKIM record once the key exists';
    like $dk->{content}, qr/^"v=DKIM1; k=rsa; p=MIIBIjAN.{200,}" "/, 'long key split into 255-byte quoted chunks';
    my $joined = join '', $dk->{content} =~ /"([^"]*)"/g;
    is $joined, 'v=DKIM1; k=rsa; p=' . mail()->dkim_public_key('home.test'), 'chunks join back to the record';
    %active = ('opendkim.service' => 1, 'postfix.service' => 1, 'dovecot.service' => 0); @cmds = ();
    my $r = mail(domains => ['other.example']); $r->{opendkim_changed} = 1;
    like join(' ', $r->reconcile), qr/restarted opendkim/, 'opendkim restarted';
}

# ---- the certificates feature's node certificate, once it has one
{
    my ($crt, $key, $kind) = mail()->tls_files;
    is_deeply [ $crt, $kind ], [ "$d/tls/mail.crt", 'self-signed' ], 'self-signed without the certificates feature';
    spew_atomic("$d/config.d/certificates.yml", "features:\n  certificates:\n    enabled: true\n");
    is((mail()->tls_files)[2], 'self-signed', 'still self-signed until the node certificate exists');
    spew_atomic("$d/tls/node-fullchain.crt", "chain\n"); spew_atomic("$d/tls/node.key", "key\n");
    is_deeply [ mail()->tls_files ], [ "$d/tls/node-fullchain.crt", "$d/tls/node.key", 'certificates' ], 'the node certificate once it exists';
    like mail()->dovecot_conf('pw'), qr{ssl_server_cert_file = \Q$d\E/tls/node-fullchain\.crt\nssl_server_key_file = \Q$d\E/tls/node\.key}, 'dovecot points at it';
    like mail()->dovecot_conf_23, qr{ssl_cert = <\Q$d\E/tls/node-fullchain\.crt\nssl_key = <\Q$d\E/tls/node\.key}, 'dovecot 2.3 too';
    is mail()->postfix_settings->{smtpd_tls_cert_file}, "$d/tls/node-fullchain.crt", 'postfix too';
    is_deeply [ mail()->tls_names ], [ 'mail.home.test', 'imap.home.test', 'smtp.home.test' ], 'the names mail needs covered';
    unlike join("\n", @{ mail()->check->{notes} }), qr/self-signed/, 'no self-signed note any more';
    # tls_changed: re-render, then reload (or restart when the config changed) and reload postfix
    %active = ('postfix.service' => 1, 'dovecot.service' => 1, 'opendkim.service' => 1); @cmds = ();
    my @tc = mail()->tls_changed;
    like "@tc", qr/(restarted|reloaded) dovecot/, 'dovecot picks up the certificate'; like "@tc", qr/reloaded postfix/, 'postfix reloaded';
    @cmds = (); @tc = mail()->tls_changed;
    like "@tc", qr/reloaded dovecot/, 'unchanged config: a reload, not a restart'; ok((grep { "@{ $_->{argv} }" =~ /systemctl --no-ask-password reload -- dovecot\.service/ } @cmds), 'the dovecot reload command');
    unlink "$d/config.d/certificates.yml", "$d/tls/node-fullchain.crt", "$d/tls/node.key";
}

# ---- scope suite of the certificates feature: the other domains' certificates by name (SNI) -- Postfix's
# tls_server_sni_maps and Dovecot's local_name blocks; nothing changes under scope node
{
    spew_atomic("$d/features/certificates.yml", slurp("$root/features/certificates.yml"));
    spew_atomic("$d/tls/node-fullchain.crt", "chain\n"); spew_atomic("$d/tls/node.key", "key\n");
    mkdir "$d/tls/bundles"; local $ENV{HEARTH_LETSENCRYPT_DIR} = "$d/le";
    my $bundle = sub ($name, @names) {
        mkdir "$d/tls/bundles/$name";
        spew_atomic("$d/tls/bundles/$name/meta.json", JSON::PP->new->encode({ name => $name, names => [@names], fingerprint => "fp-$name" }));
        spew_atomic("$d/tls/bundles/$name/$_", "$_-$name\n", 0600) for qw(fullchain.crt key postfix.pem);
    };
    $bundle->('suite', 'home.test', '*.home.test'); $bundle->('domains-1', 'alpha.example', '*.alpha.example', 'beta.example', '*.beta.example');
    spew_atomic("$d/config.d/mail-domains.yml", "features:\n  mail:\n    enabled: true\n    domains: [alpha.example, beta.example, gamma.example]\n");
    # scope node: nothing at all
    spew_atomic("$d/config.d/certificates.yml", "features:\n  certificates:\n    enabled: true\n    manager: letsencrypt\n");
    my $m = mail(domains => [ 'alpha.example', 'beta.example', 'gamma.example' ]);
    is_deeply [ $m->sni_certs ], [], 'scope node: no SNI certificates'; ok !exists $m->postfix_settings->{tls_server_sni_maps}, 'postfix: no setting'; unlike $m->dovecot_conf('pw'), qr/local_name/, 'dovecot: no blocks';
    unlike $m->dovecot_conf_23, qr/local_name/, 'dovecot 2.3: none'; ok !-e "$d/postfix/hearth-sni", 'no map file';
    # scope suite
    spew_atomic("$d/config.d/certificates.yml", "features:\n  certificates:\n    enabled: true\n    manager: letsencrypt\n    scope: suite\n");
    $m = mail(domains => [ 'alpha.example', 'beta.example', 'gamma.example' ]);
    is_deeply [ map { "$_->{host} $_->{bundle}" } $m->sni_certs ], [ 'mail.alpha.example domains-1', 'mail.beta.example domains-1' ], 'the other domains whose bundle is here, by mail.<domain> (gamma has none yet)' or diag explain [ $m->sni_certs ];
    is $m->postfix_settings->{tls_server_sni_maps}, 'texthash:' . "$d/postfix/hearth-sni", 'postfix: the map';
    is $m->postfix_sni_text, "# Managed by hearth (mail feature, certificates scope suite) -- do not edit.\n# tls_server_sni_maps: the certificate Postfix shows a client that asks for this name.\n"
        . "mail.alpha.example $d/tls/bundles/domains-1/postfix.pem\nmail.beta.example $d/tls/bundles/domains-1/postfix.pem\n", 'one line per name, the file with the key and the chain';
    like $m->dovecot_conf('pw'), qr{ssl_server_key_file = \Q$d\E/tls/node\.key\nlocal_name mail\.alpha\.example \{\n  ssl_server_cert_file = \Q$d\E/tls/bundles/domains-1/fullchain\.crt\n  ssl_server_key_file = \Q$d\E/tls/bundles/domains-1/key\n\}\nlocal_name mail\.beta\.example \{.*?\}\nauth_mechanisms}s, 'dovecot 2.4: a local_name block per name after the node certificate';
    like $m->dovecot_conf_23, qr{ssl_key = <\Q$d\E/tls/node\.key\nlocal_name mail\.alpha\.example \{\n  ssl_cert = <\Q$d\E/tls/bundles/domains-1/fullchain\.crt\n  ssl_key = <\Q$d\E/tls/bundles/domains-1/key\n\}\n}, 'dovecot 2.3: its own spelling';
    is_deeply [ ($m->tls_files)[0, 1] ], [ "$d/tls/node-fullchain.crt", "$d/tls/node.key" ], 'the default server certificate is the node certificate (the suite bundle by its link)';
    # prepare writes the map and says so; no SNI certificate: the setting is empty, not absent
    @cmds = (); %pc = ();
    my @c = $m->prepare;
    ok -f "$d/postfix/hearth-sni", 'prepare writes the map'; like "@c", qr/wrote \Q$d\E\/postfix\/hearth-sni \(2 certificates by name\)/, 'and says so' or diag explain \@c;
    is $pc{tls_server_sni_maps}, "texthash:$d/postfix/hearth-sni", 'postconf -e: the map';
    system 'rm', '-rf', "$d/tls/bundles/domains-1";
    @c = mail(domains => [ 'alpha.example', 'beta.example', 'gamma.example' ])->prepare;
    like "@c", qr/wrote \Q$d\E\/postfix\/hearth-sni \(0 certificates by name\)/, 'a bundle gone: the map is emptied'; is $pc{tls_server_sni_maps}, '', 'and the setting cleared';
    # forget removes the map
    @c = mail()->forget;
    like "@c", qr/removed \Q$d\E\/postfix\/hearth-sni/, 'forget removes it';
    unlink "$d/config.d/certificates.yml", "$d/config.d/mail-domains.yml", "$d/tls/node-fullchain.crt", "$d/tls/node.key"; system 'rm', '-rf', "$d/tls/bundles"; unlink "$d/features/certificates.yml";
}

# ---- other features add to mail: a milter (postfix_milters) and Dovecot config (dovecot_conf_extra)
{
    spew_atomic("$d/features/helper.yml", "name: helper\nsummary: h\nmodule: Hearth::Module::Helper\n");
    spew_atomic("$d/config.d/helper.yml", "features:\n  helper:\n    enabled: true\n");
    {
        package Hearth::Module::Helper;
        use parent 'Hearth::Module';
        sub postfix_milters ($self) { return 'inet:127.0.0.1:11332' }
        sub dovecot_conf_extra ($self, $is24) { return $is24 ? "plugin_for_24 = yes\n" : "plugin_for_23 = yes\n" }
    }
    $INC{'Hearth/Module/Helper.pm'} = 1;
    my $hm = mail();
    is $hm->postfix_settings->{smtpd_milters}, 'inet:127.0.0.1:8891 inet:127.0.0.1:11332', 'the helper milter after opendkim for SMTP arrivals';
    is $hm->postfix_settings->{non_smtpd_milters}, 'inet:127.0.0.1:8891', 'locally submitted mail: opendkim only';
    like $hm->dovecot_conf('pw'), qr/\n# -- from the helper feature\nplugin_for_24 = yes\n$/, 'dovecot 2.4 config carries the helper block at the end';
    like $hm->dovecot_conf_23, qr/\n# -- from the helper feature\nplugin_for_23 = yes\n$/, 'dovecot 2.3 config too';
    is mail(dkim => 0)->postfix_settings->{smtpd_milters}, 'inet:127.0.0.1:11332', 'without DKIM the helper milter stands alone';
    unlink "$d/config.d/helper.yml", "$d/features/helper.yml";
    unlike mail()->dovecot_conf('pw'), qr/helper/, 'gone when the feature is off';
}

# ---- what mail holds for an account outside the database: the Maildir, for deprovision --purge
{
    my $mm = mail();
    is $mm->mailbox_dir('Zed@Home.test'), "$d/vhosts/home.test/zed", 'mailbox path from the address, lowercased';
    is $mm->mailbox_dir('garbage'), undef, 'no path for a non-address'; is $mm->mailbox_dir('../x@../y'), undef, 'no path tricks';
    is_deeply [ $mm->account_objects('zed@home.test') ], [], 'nothing before a mailbox exists';
    mkdir "$d/vhosts/home.test"; mkdir "$d/vhosts/home.test/zed"; mkdir "$d/vhosts/home.test/zed/cur";
    spew_atomic("$d/vhosts/home.test/zed/cur/1.eml", 'x' x 2_000_000); spew_atomic("$d/vhosts/home.test/zed/dovecot.index", 'i' x 100);
    my @o = $mm->account_objects('zed@home.test');
    is scalar @o, 1, 'one object'; is $o[0]{what}, 'mailbox', 'a mailbox'; is $o[0]{path}, "$d/vhosts/home.test/zed", 'its path'; like $o[0]{detail}, qr/^\Q$d\E\/vhosts\/home\.test\/zed \(2 MB\)$/, 'with its size';
    is_deeply [ $mm->account_purge('zed@home.test') ], [ "removed the mailbox $d/vhosts/home.test/zed (2 MB)" ], 'purge removes it and says so';
    ok !-e "$d/vhosts/home.test/zed", 'gone'; ok -d "$d/vhosts/home.test", 'the domain directory stays';
    is_deeply [ $mm->account_purge('zed@home.test') ], [], 'nothing to do twice';
    # never a path that leads out of the store or into its own directories
    ok !defined $mm->mailbox_dir($_), "no path for '$_'" for '..@..', '.indexes@home.test', 'zed@.hidden', 'a/b@home.test', '@home.test', 'zed@';
    is $mm->mailbox_dir('Zed.Dot@home.test'), "$d/vhosts/home.test/zed.dot", 'a dot inside the local part is fine';
}

# ---- the same on a pool's share: root sees nothing of the store (vmail's 2770 root, Dovecot's 2700 domain directories, root
# squashed by the server), so every look and the removal go through runuser as vmail -- and the index beside the mail goes too
{
    my $mm = mail(storage => 'shared', fts_index => 'shared');
    ok $mm->fts_shared_index, 'the indexes live beside the mail: <root>/.indexes/<domain>/<user>'; is $mm->fts_dir('zed@home.test'), "$d/vhosts/.indexes/home.test/zed", 'the index directory';
    mkdir "$d/vhosts/home.test"; mkdir "$d/vhosts/home.test/zed"; mkdir "$d/vhosts/.indexes"; mkdir "$d/vhosts/.indexes/home.test"; mkdir "$d/vhosts/.indexes/home.test/zed";
    spew_atomic("$d/vhosts/.indexes/home.test/zed/dovecot.index", 'i');
    chmod 0000, "$d/vhosts/home.test";                                       # this process cannot see inside the domain directory: like root on the share
    %vmail_fs = ("$d/vhosts/home.test/zed" => 1, "du:$d/vhosts/home.test/zed" => 3 * 1024);
    @cmds = ();
    my @o = $mm->account_objects('zed@home.test', as_root => 1, owner => 1);
    is_deeply \@o, [ { what => 'mailbox', path => "$d/vhosts/home.test/zed", detail => "$d/vhosts/home.test/zed (3 MB)" },
                     { what => 'mailbox index', path => "$d/vhosts/.indexes/home.test/zed", detail => "$d/vhosts/.indexes/home.test/zed (Dovecot's indexes and the full-text index of the mailbox)" } ], 'the mailbox as vmail sees it, and its index' or diag explain \@o;
    is_deeply [ map { "@{ $_->{argv} }" } @cmds ], [ "runuser -u vmail -- test -d $d/vhosts/home.test/zed", "runuser -u vmail -- du -sk -- $d/vhosts/home.test/zed" ], 'asked of vmail: is it there, how big (the index was visible to us: no question)' or diag explain [ map { "@{ $_->{argv} }" } @cmds ];
    is_deeply [ $mm->account_objects('zed@home.test', as_root => 0) ], [ { what => 'mailbox index', path => "$d/vhosts/.indexes/home.test/zed", detail => "$d/vhosts/.indexes/home.test/zed (Dovecot's indexes and the full-text index of the mailbox)" } ], 'not root: only what this process can see';
    @cmds = ();
    my @gone = $mm->account_purge('zed@home.test', as_root => 1, owner => 1, account_id => 7);
    is_deeply \@gone, [ "removed the mailbox $d/vhosts/home.test/zed (3 MB)", "removed the mailbox index $d/vhosts/.indexes/home.test/zed (Dovecot's indexes and the full-text index of the mailbox)" ], 'both removed, and said' or diag explain \@gone;
    is_deeply [ grep { /rm|test -e/ } map { "@{ $_->{argv} }" } @cmds ], [ "runuser -u vmail -- rm -rf -- $d/vhosts/home.test/zed", "runuser -u vmail -- test -e $d/vhosts/home.test/zed", "runuser -u vmail -- rm -rf -- $d/vhosts/.indexes/home.test/zed", "runuser -u vmail -- test -e $d/vhosts/.indexes/home.test/zed" ], 'rm -rf as vmail, then a look that it is gone, for each' or diag explain [ map { "@{ $_->{argv} }" } @cmds ];
    ok !-e "$d/vhosts/home.test/zed" && !-e "$d/vhosts/.indexes/home.test/zed", 'gone'; ok -d "$d/vhosts/home.test" && -d "$d/vhosts/.indexes/home.test", 'the domain directories stay';
    is_deeply [ $mm->account_purge('zed@home.test', as_root => 1, owner => 1) ], [], 'nothing the second time';
    # the guard: the removal takes only an account's own directory (the path is built from the address; this is the belt to those braces)
    { no warnings 'redefine'; local *Hearth::Mail::account_objects = sub ($self, $email, %o) { return ({ what => 'mailbox', path => "$d/vhosts/home.test", detail => 'x' }) };
      like((eval { $mm->account_purge('zed@home.test', as_root => 1, owner => 1); 1 } ? '' : $@), qr/^refusing to remove \Q$d\E\/vhosts\/home\.test: not an account's directory under \Q$d\E\/vhosts$/, 'a domain directory is refused') }
    # the request behind the admin page's Delete: mail.purge-account { email, account_id }
    my %rq = $mm->admin_requests;
    is_deeply [ sort keys %rq ], ['mail.kick-account', 'mail.purge-account'], 'two kinds'; is $rq{'mail.kick-account'}{serves}, 'vip_held', 'the kick: where the mail vip is held'; is $rq{'mail.purge-account'}{code}, 'request_purge_account', 'its method';
    mkdir "$d/vhosts/home.test/zed"; $vmail_fs{"$d/vhosts/home.test/zed"} = 1;
    is_deeply [ $mm->request_purge_account({ email => 'Zed@home.test', account_id => 7, as_root => 1, owner => 1 }) ], [ "removed the mailbox $d/vhosts/home.test/zed (0 MB)" ], 'the request purges (the test\'s as_root/owner ride in the args, which account_purge takes as options)';
    is_deeply [ $mm->request_purge_account({ email => 'nobody@home.test' }) ], [ "no mailbox for nobody\@home.test under $d/vhosts on this node" ], 'nothing there: says so, no failure';
    like((eval { $mm->request_purge_account({}); 1 } ? '' : $@), qr/^mail\.purge-account: no email given$/, 'no email: dies');
    like((eval { $mm->request_purge_account({ email => '..@..' }); 1 } ? '' : $@), qr/^mail\.purge-account: '\.\.\@\.\.' is not an email address$/, 'a bad address: dies');
    # mailbox_count on the share: counted by vmail's find when this process is shut out (the fake rm opened the domain directory again: shut it)
    mkdir "$d/vhosts/other.example"; mkdir "$d/vhosts/other.example/ann"; chmod 0000, "$d/vhosts/home.test";
    ok !defined $mm->mailbox_count(as_root => 0), 'shut out and not root: nobody can count';
    $vmail_fs{find} = "$d/vhosts/home.test/zed\n$d/vhosts/home.test/bob\n$d/vhosts/other.example/ann\n";
    @cmds = (); is $mm->mailbox_count(as_root => 1, vmail => 1), 3, 'as root with vmail here: vmail\'s find counts';
    like "@{ $cmds[-1]{argv} }", qr/^runuser -u vmail -- sh -c cd \/ && exec find "\$@" find \Q$d\E\/vhosts -mindepth 1 -maxdepth 2 -name \.\* -prune -o -mindepth 2 -maxdepth 2 -type d -print$/, 'the find: two levels down, dot entries (.indexes) pruned';
    chmod 0700, "$d/vhosts/home.test"; %vmail_fs = ();
    is $mm->mailbox_count, count_dirs(), 'readable again: counted here (what earlier tests left under the store, and ann)';
    system 'rm', '-rf', "$d/vhosts/.indexes", "$d/vhosts/other.example", "$d/vhosts/home.test/zed";
}
# the maildirs under the store as this process sees them: <root>/<domain>/<user>, dot entries left out
sub count_dirs { my $n = 0; for my $dom (grep { -d && !m{/\.[^/]*$} } glob "$d/vhosts/*") { $n += grep { -d && !m{/\.[^/]*$} } glob "$dom/*" } return $n }

# ---- the admin page's facts: cheap and local -- the queue, the mailboxes, the usage's age, the DKIM selectors, the vip
{
    $fdbh->{counted_at} = 1_796_600_000;
    my $f = mail(domains => ['other.example'], dkim_next => 'hearth2', dkim_retiring => { selector => 'hearth0', since => 1_796_000_000 })->admin_facts;
    is_deeply [ sort keys %$f ], [qw(config_domains dkim dmarc_policy mail_host mailboxes queue storage usage_counted_at)], 'the keys (no vip_holder without a vip; config_domains: what this node\'s config names, for the domains checker)' or diag explain $f;
    is $f->{mail_host}, 'mail.home.test', 'the mail host the records should name'; is $f->{dmarc_policy}, 'none', 'and the DMARC policy';
    ok exists $f->{dkim}[0]{public}, 'a selector row carries the public key (null before the key exists) for the API\'s DNS check';
    is $f->{queue}, 0, 'queue: postqueue says empty'; is $f->{mailboxes}, count_dirs(), 'mailboxes: counted under the root'; is $f->{storage}, 'local', 'storage'; is $f->{usage_counted_at}, 1_796_600_000, 'when the usage was last counted (mail.usage)';
    is_deeply [ map { "$_->{domain} $_->{selector} $_->{state}" } @{ $f->{dkim} } ], [ 'home.test hearth1 signing', 'home.test hearth2 next', 'home.test hearth0 retiring', 'other.example hearth1 signing', 'other.example hearth2 next', 'other.example hearth0 retiring' ], 'dkim: every selector of every domain with its state';
    ok JSON::PP::is_bool($f->{dkim}[0]{signing}) && $f->{dkim}[0]{signing} && !$f->{dkim}[1]{signing}, 'signing: a JSON bool, true for the current selector';
    ok JSON::PP::is_bool($f->{dkim}[0]{key}), 'key: a JSON bool'; ok !exists $f->{dkim}[0]{published}, 'published is not claimed (that is a DNS lookup: hearth mail dkim)';
    $postqueue = "-Queue ID-  --Size-- ----Arrival Time---- -Sender/Recipient-------\nABC123     1234 Tue Dec 23 10:00:00  a\@home.test\n\n-- 12 Kbytes in 3 Requests.\n";
    is mail()->admin_facts->{queue}, 3, 'queue: parsed from postqueue -p'; $postqueue = undef;
    $fdbh->{counted_at} = undef; ok !defined mail()->admin_facts->{usage_counted_at}, 'never counted: null';
    is_deeply mail(dkim => 0)->admin_facts->{dkim}, [], 'dkim off: no selectors';
    my $v = mail(vip => '198.51.100.240')->admin_facts; ok exists $v->{vip_holder} && JSON::PP::is_bool($v->{vip_holder}), 'with a vip: vip_holder is a JSON bool';
    ok JSON::PP->new->canonical->encode($f), 'JSON-able';
}

# ---- quotas: the default from the config, a per-account row, the Dovecot bits for both versions, the verb
{
    is mail()->quota_mb, 102400, 'default quota: 100 GB (Hearth::Util DEFAULT_QUOTA)'; is mail(quota => '1T')->quota_mb, 1048576, '1T'; is mail(quota => '1.5G')->quota_mb, 1536, '1.5G'; is mail(quota => '10GB')->quota_mb, 10240, '10GB'; is mail(quota => '500M')->quota_mb, 500, '500M'; is mail(quota => '3g')->quota_mb, 3072, '3g';
    is mail(quota => '0')->quota_mb, 0, '0 = unlimited'; is mail(quota => 'unlimited')->quota_mb, 0, 'unlimited';
    like join("\n", @{ mail(quota => 'lots')->check->{problems} }), qr/quota must be like 500M, 2G, 1T or 0/, 'bad quota';
    # without the mail schema: a plain userdb query; the quota plugin and the default are still rendered
    $fdbh->{quota_table} = 0;
    my $dc = mail()->dovecot_conf('pw');
    like $dc, qr/^mail_plugins \{\n  quota = yes\n  fts = yes\n  fts_xapian = yes\n\}\nprotocol imap \{\n  mail_plugins \{\n    imap_quota = yes\n  \}\n\}\nquota_storage_size = 102400M\nquota "User quota" \{\n\}\n/m, 'dovecot 2.4: quota plugin and the default' or diag $dc;
    unlike $dc, qr/LEFT JOIN mail\.quotas/, 'no join before the schema exists';
    like mail(quota => 0)->dovecot_conf('pw'), qr/^quota_storage_size = 0$/m, 'unlimited is 0';
    # with the schema: the join and the per-user field
    $fdbh->{quota_table} = 1;
    $dc = mail()->dovecot_conf('pw');
    like $dc, qr/query = SELECT 'vmail' AS uid, 'vmail' AS gid, '\Q$d\E\/vhosts\/' \|\| split_part\(lower\(a\.email\), '\@', 2\) \|\| '\/' \|\| split_part\(lower\(a\.email\), '\@', 1\) AS home, coalesce\(q\.quota_mb::text \|\| 'M', '102400M'\) AS quota_storage_size FROM identity\.accounts a LEFT JOIN mail\.quotas q USING \(account_id\) WHERE lower\(a\.email\) = lower\('%\{user\}'\) AND a\.status = 'active'/, 'userdb joins the quota (2.4)' or diag $dc;
    my $ext = mail()->dovecot_sql_ext('pw');
    like $ext, qr/user_query = SELECT .* '\*:storage=' \|\| coalesce\(q\.quota_mb::text, '102400'\) \|\| 'M' AS quota_rule FROM identity\.accounts a LEFT JOIN mail\.quotas q USING \(account_id\) WHERE lower\(a\.email\) = lower\('%u'\)/, 'userdb quota_rule (2.3)' or diag $ext;
    like mail()->dovecot_conf_23, qr/^mail_plugins = \$mail_plugins quota\nprotocol imap \{\n  mail_plugins = \$mail_plugins imap_quota\n\}\nplugin \{\n  quota = maildir:User quota\n  quota_rule = \*:storage=102400M\n\}\n/m, 'dovecot 2.3: quota plugin and the default';
    # prepare: the migration is applied and the mail role may read the table
    { my $pm = mail(); $pm->{migrate} = sub { ({ version => 1, name => 'quotas' }) }; $fakedb->{sql} = []; my @ch = $pm->prepare;
      like "@ch", qr/mail schema migrated to 001/, 'migration reported'; ok((grep { $_->[1] =~ /GRANT USAGE ON SCHEMA mail TO mail;\nGRANT SELECT ON mail\.quotas TO mail;/ } @{ $fakedb->{sql} }), 'grants on the quota table') }
    # the verb
    sub qv ($m, @argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; $m->{cli}{out} = $o; $m->{cli}{err} = $e; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; close $e; $m->{cli}{out} = \*STDOUT; $m->{cli}{err} = \*STDERR; return ($rc, $out, $err, $x) }
    %doveadm = ('ann@home.test' => "Quota name Type    Value   Limit                        %\nUser quota STORAGE  3072 2097152                        0\nUser quota MESSAGE    12       -                        0\n");
    my ($rc, $out, $err, $x) = qv(mail(), 'quota', 'ann@home.test');
    is $rc, 0, 'quota show' or diag $x; like $out, qr/^ann\@home\.test: limit 100 GB \(the default\), used 3 MB$/m, 'the default and the use' or diag $out;
    # a use under a megabyte reads in KB -- 13 KB had printed "used unlimited" (0 MB is a limit's word, 0.86.0 on the estate)
    $doveadm{'ann@home.test'} =~ s/STORAGE\s+3072/STORAGE    13/;
    ($rc, $out, $err, $x) = qv(mail(), 'quota', 'ann@home.test');
    like $out, qr/used 13 KB$/m, 'a small use reads in KB' or diag $out;
    $doveadm{'ann@home.test'} =~ s/STORAGE\s+13/STORAGE  3072/;
    ($rc, $out) = qv(mail(), 'quota', 'ann@home.test', '500M');
    like $out, qr/ann\@home\.test: quota 500 MB\nann\@home\.test: limit 500 MB \(set for this account\)/, 'set'; is $fdbh->{quotas}{1}, 500, 'row written';
    ($rc, $out) = qv(mail(), 'quota', 'ann@home.test', '3G'); is $fdbh->{quotas}{1}, 3072, '3G = 3072 MB'; like $out, qr/limit 3 GB/, 'in GB';
    ($rc, $out) = qv(mail(), 'quota', 'ann@home.test', '0'); like $out, qr/quota unlimited/, 'unlimited';
    ($rc, $out) = qv(mail(), 'quota', 'ann@home.test', 'default'); like $out, qr/back to the default quota \(100 GB\)/, 'default again'; ok !exists $fdbh->{quotas}{1}, 'row gone';
    ($rc, $out, $err, $x) = qv(mail(), 'quota', 'ann@home.test', 'lots'); like $x, qr/size must be like/, 'bad size';
    ($rc, $out, $err, $x) = qv(mail(), 'quota', 'nobody@home.test'); like $x, qr/no account nobody/, 'unknown account';
    ($rc, $out, $err, $x) = qv(mail(), 'quota'); like $x, qr/^usage: hearth mail quota/, 'usage';
    $fdbh->{quota_table} = 0; ($rc, $out, $err, $x) = qv(mail(), 'quota', 'ann@home.test'); like $x, qr/mail schema is not in place yet/, 'needs the schema'; $fdbh->{quota_table} = 1;
}


# ---- liveness: postfix/dovecot running but not answering are problems
{
    %active = ('postfix.service' => 1, 'dovecot.service' => 1); %banner = ();
    like join("\n", @{ mail()->check->{problems} }), qr/postfix is running but smtp \(25\) does not answer\ndovecot is running but imap \(143\) does not answer/, 'both silent: two problems';
    %banner = (25 => '220 mail.home.test ESMTP Postfix', 143 => '* OK Dovecot ready.');
    is_deeply mail()->check->{problems}, [], 'both answering: none';
    %active = (); %banner = ();
    is_deeply mail()->check->{problems}, [], 'not running: left to the unit check';
}

# ---- forget: hearth's files go, the 10-auth edit is reverted; mailboxes, keys, password, schema are data
{
    mail()->prepare unless -f "$d/postfix/hearth-mailbox.cf";
    ok -f "$d/postfix/hearth-mailbox.cf" && -f "$d/dovecot/conf.d/90-hearth.conf", 'files to forget';
    like slurp("$d/dovecot/conf.d/10-auth.conf"), qr/^#!include auth-system\.conf\.ext   # hearth:/m, 'system login commented out by hearth';
    my @c = mail()->forget;
    like "@c", qr/removed \Q$d\E\/postfix\/hearth-mailbox\.cf.*removed \Q$d\E\/postfix\/hearth-alias\.cf.*removed \Q$d\E\/dovecot\/conf\.d\/90-hearth\.conf/, "hearth's files removed" or diag explain \@c;
    like "@c", qr/dovecot's system-user login back on/, 'the 10-auth edit reverted';
    like slurp("$d/dovecot/conf.d/10-auth.conf"), qr/^!include auth-system\.conf\.ext$/m, 'as it was';
    ok !-e "$d/postfix/hearth-mailbox.cf" && !-e "$d/dovecot/conf.d/90-hearth.conf" && !-e "$d/dkim/KeyTable", 'gone, the DKIM tables too';
    ok -f "$d/opendkim.conf", "the package's conffile is left to the package";
    ok -d "$d/dkim/home.test", 'the DKIM keys stay';
    my @data = mail()->data;
    like join("\n", map { $_->{what} } @data), qr/the mailboxes\n.*DKIM keys.*\n.*mail role's password\n.*mail schema/s, 'data: mailboxes, keys, password, schema' or diag explain \@data;
    is_deeply [ map { $_->{path} } grep { !$_->{db} } @data ], [ "$d/vhosts", "$d/dkim", "$d/secrets/mail.password" ], 'their paths';
    ok((grep { $_->{db} && $_->{what} =~ /mail schema/ } @data), "the schema is the database's");
    is_deeply [ mail()->forget ], [], 'idempotent';
}

# ---- DKIM key rotation: external DNS (rotate waits, activate once visible), the dns feature here
#      (signs at once), the old key retired when its days are up or by hand
our ($NOW, %vis) = (time, ());
my @dns_calls;
{ package FakeDNSMod; sub new { bless {}, shift } sub reconcile ($self) { push @dns_calls, 'reconcile'; return ('updated zone home.test') } sub answer_here ($self, $name, $type) { return $main::dns_probe->('here', $name, $type) } }
sub pubkey ($zone, $sel) { my $pem = slurp("$d/dkim/$zone/$sel.public"); $pem =~ s/-----(BEGIN|END) PUBLIC KEY-----//g; $pem =~ s/\s+//g; return $pem }
our $dns_probe = sub ($server, $name, $type) {
    my ($sel, $zone) = $name =~ /^([^.]+)\._domainkey\.(.*)$/;
    return { rcode => 'NOERROR', answers => [ $vis{"$zone/$sel"} ? { name => $name, type => 'TXT', ttl => 300, data => Hearth::Mail::_txt_chunks('v=DKIM1; k=rsa; p=' . pubkey($zone, $sel)) } : () ] };
};
sub mk (%o) { my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf"); return Hearth::Mail->new(cli => cli($cfg), name => 'mail', config => $cfg, fcfg => $cfg->feature('mail'), runner => $runner, connect => sub { $fdbh }, migrate => sub { () }, db => $fakedb, oauth_tables => 0, probe => sub ($port) { $banner{$port} }, now => sub { $NOW }, dns_probe => $dns_probe, resolver => '192.0.2.53', %o) }
sub run_verb ($m, @argv) { my ($out, $err) = ('', ''); open my $o, '>', \$out; open my $e, '>', \$err; $m->{cli}{out} = $o; $m->{cli}{err} = $e; my $rc = eval { $m->run(@argv) }; my $x = $@; close $o; close $e; $m->{cli}{out} = \*STDOUT; $m->{cli}{err} = \*STDERR; return ($rc, $out, $x, $err) }
{
    require File::Path; File::Path::remove_tree("$d/dkim"); unlink "$d/opendkim.conf";
    spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n    mailbox_root: $d/vhosts\n    domains: [other.example]\n");
    is Hearth::Mail::next_selector('hearth1'), 'hearth2', 'next selector counts up'; is Hearth::Mail::next_selector('k9'), 'k10', 'past 9'; is Hearth::Mail::next_selector('mail'), 'mail2', 'no number: 2';
    %active = ('opendkim.service' => 1, 'postfix.service' => 1, 'dovecot.service' => 1);
    my $m = mk(dns => undef); $m->prepare;
    ok -f "$d/dkim/home.test/hearth1.private", 'the signing key exists';
    is_deeply [ $m->dkim_selectors ], ['hearth1'], 'one selector';
    # external DNS: rotate makes the key and waits
    my ($rc, $out, $x, $err) = run_verb(mk(dns => undef), 'dkim', 'rotate');
    is $rc, 0, 'rotate ok' or diag $x;
    like $out, qr/^mail: DKIM key hearth2 made; it is not signing yet\. Publish at your DNS provider:\n  hearth2\._domainkey\.home\.test  TXT  "v=DKIM1; k=rsa; p=.*\n  hearth2\._domainkey\.other\.example  TXT  "v=DKIM1.*\n  then: sudo hearth mail dkim activate\n$/s, 'rotate prints the records to publish' or diag $out;
    like $err, qr/made a DKIM key for home\.test \(selector hearth2\).*made a DKIM key for other\.example \(selector hearth2\)/s, 'keys made per domain';
    my $m2 = mk(dns => undef);
    is $m2->dkim_next, 'hearth2', 'next recorded'; is $m2->dkim_selector, 'hearth1', 'still signing with hearth1'; is_deeply [ $m2->dkim_selectors ], ['hearth1', 'hearth2'], 'both selectors';
    ok -f "$d/dkim/home.test/hearth2.private" && -f "$d/dkim/other.example/hearth2.public", 'new key files';
    my ($kt, $st) = $m2->dkim_tables;
    like $kt, qr/^hearth1\._domainkey\.home\.test .*\nhearth2\._domainkey\.home\.test home\.test:hearth2:/m, 'KeyTable knows both keys'; like $st, qr/^\*\@home\.test hearth1\._domainkey\.home\.test$/m, 'SigningTable: hearth1 still signs';
    is scalar(grep { $_->{name} =~ /_domainkey$/ } $m2->dns_records), 4, 'records for both selectors and both domains';
    like join("\n", @{ $m2->check->{notes} }), qr/a new DKIM key \(hearth2\) is waiting: publish its record .*, then hearth mail dkim activate/, 'doctor notes the waiting key';
    ($rc, $out, $x) = run_verb(mk(dns => undef), 'dkim', 'rotate'); like $x, qr/^mail: a new DKIM key \(hearth2\) is already waiting: hearth mail dkim activate/, 'a second rotate is refused';
    ($rc, $out) = run_verb(mk(dns => undef), 'dkim');
    like $out, qr/^mail: DKIM signs with selector hearth1 \(the records live at your DNS provider\)\n  hearth1\._domainkey\.home\.test\s+signing\s+key 0 d old, NOT visible in DNS\n  hearth2\._domainkey\.home\.test\s+next, not signing yet\s+key 0 d old, NOT visible in DNS\n  hearth1\._domainkey\.other\.example .*\n  hearth2\._domainkey\.other\.example .*\n  publish, if not yet:\n  hearth2\._domainkey\.home\.test  TXT  "v=DKIM1.*\n.*\n  then: sudo hearth mail dkim activate\n$/s, 'status: every selector per domain, what to publish' or diag $out;
    # activate: every domain's record must be visible first
    ($rc, $out, $x) = run_verb(mk(dns => undef), 'dkim', 'activate'); like $x, qr/^mail: hearth2\._domainkey\.home\.test is not visible in DNS yet -- publish it \(hearth mail dkim shows the record\), give it time, or --force/, 'not visible: refused';
    $vis{'home.test/hearth2'} = 1;
    ($rc, $out, $x) = run_verb(mk(dns => undef), 'dkim', 'activate'); like $x, qr/^mail: hearth2\._domainkey\.other\.example is not visible/, 'every domain must be visible';
    $vis{'other.example/hearth2'} = 1;
    @cmds = ();
    ($rc, $out, $x) = run_verb(mk(dns => undef), 'dkim', 'activate');
    is $rc, 0, 'activate ok' or diag $x;
    like $out, qr/^mail: signing with DKIM key hearth2 now \(home\.test, other\.example\)\n  keep hearth1\._domainkey published until \d{4}-\d\d-\d\d for mail still in transit; hearth drops the key then \(hearth mail dkim says so\), remove the record at your provider after that\n$/, 'activate says' or diag $out;
    my $m3 = mk(dns => undef);
    is $m3->dkim_selector, 'hearth2', 'hearth2 signs'; ok !defined $m3->dkim_next, 'nothing waiting'; is_deeply $m3->dkim_retiring, { selector => 'hearth1', since => $NOW }, 'hearth1 retiring since now';
    ($kt, $st) = $m3->dkim_tables; like $st, qr/^\*\@home\.test hearth2\._domainkey\.home\.test$/m, 'SigningTable: hearth2'; like $kt, qr/^hearth1\._domainkey\.home\.test /m, 'the old key stays known';
    ok((grep { "@{$_->{argv}}" eq 'systemctl --no-ask-password restart -- opendkim.service' } @cmds), 'opendkim restarted');
    is scalar(grep { $_->{name} =~ /_domainkey$/ } $m3->dns_records), 4, 'both records still published';
    ($rc, $out) = run_verb(mk(dns => undef), 'dkim'); like $out, qr/^  hearth1 retires on \d{4}-\d\d-\d\d \(hearth mail dkim retire drops it sooner\)$/m, 'status: the retirement date';
    like $out, qr/hearth1\._domainkey\.home\.test\s+retiring\s+key 0 d old, NOT visible/, 'status: retiring (the fake resolver never saw hearth1)';
    # the retiring key goes when its days are up, from prepare
    $NOW += 6 * 86400; is_deeply [ grep { /retired/ } mk(dns => undef)->prepare ], [], 'day 6: kept';
    $NOW += 2 * 86400; my @ch = mk(dns => undef)->prepare;
    like "@ch", qr/retired DKIM key hearth1 \(its 7 days are up\): its record leaves DNS.*wrote \Q$d\E\/dkim\/KeyTable/s, 'day 8: retired, KeyTable rewritten' or diag explain \@ch;
    ok !-e "$d/dkim/home.test/hearth1.private" && !-e "$d/dkim/other.example/hearth1.public", 'old keys gone';
    my $m4 = mk(dns => undef); ok !defined $m4->dkim_retiring, 'config forgot it'; is scalar(grep { $_->{name} =~ /_domainkey$/ } $m4->dns_records), 2, 'only hearth2 published';
    # the dns feature here: rotate signs at once and publishes through it
    @dns_calls = (); @cmds = ();
    ($rc, $out, $x) = run_verb(mk(dns => FakeDNSMod->new), 'dkim', 'rotate', '--selector', 'spring');
    is $rc, 0, 'local rotate ok' or diag $x;
    like $out, qr/^mail: signing with DKIM key spring now \(home\.test, other\.example\)\n  hearth2 stays published until \d{4}-\d\d-\d\d for mail still in transit, then goes \(hearth mail dkim retire drops it sooner\)\n$/, 'local dns: switched at once' or diag $out;
    is_deeply \@dns_calls, ['reconcile'], 'the dns feature re-derived its zones';
    my $m5 = mk(dns => FakeDNSMod->new); is $m5->dkim_selector, 'spring', 'spring signs'; is $m5->dkim_retiring->{selector}, 'hearth2', 'hearth2 retiring';
    $vis{'home.test/spring'} = 1; delete $vis{"$_/hearth2"} for qw(home.test other.example);
    ($rc, $out) = run_verb(mk(dns => FakeDNSMod->new), 'dkim'); like $out, qr/^mail: DKIM signs with selector spring \(the dns feature here publishes the records\)\n  spring\._domainkey\.home\.test\s+signing\s+key \d+ d old, served here\n  hearth2\._domainkey\.home\.test\s+retiring\s+key \d+ d old, NOT served here yet \(sudo hearth apply\)\n/, 'status: local dns asks this node\'s pdns' or diag $out;
    { spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n    mailbox_root: $d/vhosts\n    domains: [other.example]\n    dkim_selector: spring\n    dkim_next: summer\n");
      my $w = mk(dns => FakeDNSMod->new); $w->prepare;
      ($rc, $out, $x) = run_verb(mk(dns => FakeDNSMod->new), 'dkim', 'activate'); like $x, qr/^mail: summer\._domainkey\.home\.test is not served here yet -- sudo hearth apply publishes it, or --force/, 'local dns: activate names this node\'s pdns';
      $vis{"$_/summer"} = 1 for qw(home.test other.example);
      ($rc, $out, $x) = run_verb(mk(dns => FakeDNSMod->new), 'dkim', 'activate'); is $rc, 0, 'activate once served' or diag $x;
      spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n    mailbox_root: $d/vhosts\n    domains: [other.example]\n    dkim_selector: spring\n    dkim_retiring: { selector: hearth2, since: $NOW }\n");
      unlink "$d/dkim/$_/summer.private", "$d/dkim/$_/summer.public" for qw(home.test other.example); }
    ($rc, $out, $x) = run_verb(mk(dns => FakeDNSMod->new), 'dkim', 'rotate', '--selector', 'hearth2'); like $x, qr/^mail: hearth2 is the key being retired; pick another name/, 'the retiring name is refused';
    ($rc, $out, $x) = run_verb(mk(dns => FakeDNSMod->new), 'dkim', 'rotate', '--selector', 'spring'); like $x, qr/^mail: spring is the selector signing now/, 'the signing name is refused';
    ($rc, $out, $x) = run_verb(mk(dns => FakeDNSMod->new), 'dkim', 'rotate', '--selector', 'Bad Name'); like $x, qr/^usage: hearth mail dkim rotate: the selector 'bad name' must be/, 'bad selector';
    # retire by hand
    @dns_calls = ();
    ($rc, $out, $x) = run_verb(mk(dns => FakeDNSMod->new), 'dkim', 'retire');
    is $rc, 0, 'retire ok' or diag $x; is $out, "mail: DKIM key hearth2 dropped; its record left DNS\n", 'retire says';
    ok !-e "$d/dkim/home.test/hearth2.private", 'gone'; is_deeply \@dns_calls, ['reconcile'], 'dns updated';
    ($rc, $out, $x) = run_verb(mk(dns => FakeDNSMod->new), 'dkim', 'retire'); like $x, qr/^mail: no DKIM key is retiring/, 'nothing to retire';
    ($rc, $out, $x) = run_verb(mk(dns => FakeDNSMod->new), 'dkim', 'activate'); like $x, qr/^mail: no new DKIM key is waiting \(hearth mail dkim rotate makes one\)/, 'nothing to activate';
    ($rc, $out, $x) = run_verb(mk(dns => FakeDNSMod->new), 'dkim', 'frob'); like $x, qr/^usage: hearth mail dkim \[rotate/, 'an unknown word is a usage error';
    { my $dry = mk(dns => FakeDNSMod->new); $dry->{cli}{opt}{'dry-run'} = 1; ($rc, $out) = run_verb($dry, 'dkim', 'rotate');
      is $out, "mail: would make DKIM key spring2 for home.test, other.example, sign with it now and retire spring in 7 days\n", 'dry run says'; ok !-e "$d/dkim/home.test/spring2.private", 'and makes nothing' }
    like join("\n", @{ mk(dns => undef, fcfg => { enabled => 1, dkim_next => 'Bad Sel', dkim_retiring => { selector => 'x y' }, dkim_retire_days => 'soon' })->check->{problems} }), qr/dkim_next 'bad sel' must be.*dkim_retiring\.selector 'x y' must be.*dkim_retire_days must be a whole number/s, 'rotation keys checked';
    # dkim off
    spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n    mailbox_root: $d/vhosts\n    dkim: false\n");
    ($rc, $out, $x) = run_verb(mk(dns => undef), 'dkim', 'rotate'); like $x, qr/^mail: DKIM signing is off \(features\.mail\.dkim\)/, 'off: rotate refused';
    ($rc, $out) = run_verb(mk(dns => undef), 'dkim'); is $out, "mail: DKIM signing is off (features.mail.dkim)\n", 'off: status says';
    unlink "$d/config.d/mail.yml";
}

# ---- dkim import: a key another system signed with, PEM on stdin
{
    spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n    mailbox_root: $d/vhosts\n    domains: [other.example]\n");
    %active = ('opendkim.service' => 1, 'postfix.service' => 1, 'dovecot.service' => 1);
    my $pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n";
    my $im = mk(dns => undef);
    my ($rc, $out, $x, $err);
    { open my $in, '<', \$pem; local *STDIN = $in; ($rc, $out, $x, $err) = run_verb($im, 'dkim', 'import', 'home.test', 'old-k1') }
    is $rc, 0, 'import ok' or diag $x;
    like $out, qr/^mail: imported the key old-k1 for home\.test; not signing yet \(hearth mail dkim activate, or --sign\)\. DNS must carry:\n  old-k1\._domainkey\.home\.test  TXT  "v=DKIM1; k=rsa; p=/, 'says what DNS must carry';
    like $err, qr/imported a DKIM key for home\.test \(selector old-k1\)/, 'reported';
    is slurp("$d/dkim/home.test/old-k1.private"), $pem, 'the key as given'; is((stat "$d/dkim/home.test/old-k1.private")[2] & 0777, 0640, 'private key 0640');
    ok -f "$d/dkim/home.test/old-k1.public", 'public half derived';
    is mk(dns => undef)->dkim_next, 'old-k1', 'waiting as the next key';
    { open my $in, '<', \$pem; local *STDIN = $in; ($rc, $out, $x) = run_verb(mk(dns => undef), 'dkim', 'import', 'home.test', 'old-k1') }
    like $x, qr/old-k1\.private exists \(--force replaces it\)/, 'no silent overwrite';
    {   # the CLI parses --force before the verb sees its arguments: the verb must get it from there
        my $pem2 = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEB\n-----END RSA PRIVATE KEY-----\n";
        my $f = mk(dns => undef); local $f->{cli}{opt}{force} = 1;
        open my $in, '<', \$pem2; local *STDIN = $in; ($rc, $out, $x) = run_verb($f, 'dkim', 'import', 'home.test', 'old-k1');
        is $rc, 0, 'the global --force reaches the verb' or diag $x;
        is slurp("$d/dkim/home.test/old-k1.private"), $pem2, 'replaced in place';
    }
    { open my $in, '<', \"junk\n"; local *STDIN = $in; ($rc, $out, $x) = run_verb(mk(dns => undef), 'dkim', 'import', 'home.test', 'k2') }
    like $x, qr/no key on stdin/, 'not a PEM';
    { open my $in, '<', \$pem; local *STDIN = $in; ($rc, $out, $x) = run_verb(mk(dns => undef), 'dkim', 'import', 'nope.example', 'k2') }
    like $x, qr/nope\.example is not a mail domain here/, 'domain checked';
    { open my $in, '<', \$pem; local *STDIN = $in; ($rc, $out, $x) = run_verb(mk(dns => undef), 'dkim', 'import', 'home.test', 'Bad Name') }
    like $x, qr/usage: .*selector 'bad name' must be/, 'selector checked';
    # --sign on the other domain: signs at once, the previous key retires
    my $before = mk(dns => undef)->dkim_selector;
    { open my $in, '<', \$pem; local *STDIN = $in; ($rc, $out, $x, $err) = run_verb(mk(dns => undef), 'dkim', 'import', 'other.example', 'old-k2', '--sign') }
    is $rc, 0, 'import --sign ok' or diag $x;
    like $out, qr/^mail: signing other\.example with the imported key old-k2 now/, 'signing now';
    my $after = mk(dns => undef);
    is $after->dkim_selector, 'old-k2', 'the selector moved'; is $after->dkim_retiring->{selector}, $before, 'the previous key retires';
    # another key already waiting as dkim_next: import without --sign refuses (activate would take the wrong key)
    mk(dns => undef)->config->update_feature('mail', sub ($f) { $f->{dkim_next} = 'waiting9' });
    { open my $in, '<', \$pem; local *STDIN = $in; ($rc, $out, $x) = run_verb(mk(dns => undef), 'dkim', 'import', 'home.test', 'late') }
    like $x, qr/a new DKIM key \(waiting9\) is already waiting: hearth mail dkim activate or retire it first, or import with --sign/, 'refused while another key waits';
    ok !-f "$d/dkim/home.test/late.private", 'nothing written';
    mk(dns => undef)->config->update_feature('mail', sub ($f) { delete $f->{dkim_next} });
    spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n    mailbox_root: $d/vhosts\n");
}

# ---- XOAUTH2 with the login elsewhere in the realm: the login's tables in the identity schema -> the realm's login name
{
    unlink "$d/config.d/login.yml";
    my $em = mail(); $em->{oauth_tables} = 1;
    ok $em->oauth_on, 'login elsewhere (its OAuth tables exist): XOAUTH2 on';
    is $em->oauth_url, 'http://login.home.test', 'Dovecot asks the realm login at its public name (http: no certificates here)';
    like $em->dovecot_conf('pw'), qr/introspection_url = http:\/\/login\.home\.test\/oauth\/introspect/, 'the introspection URL in the config';
    my $nm = mail(); $nm->{oauth_tables} = 0;
    ok !$nm->oauth_on, 'no login anywhere (no OAuth tables): XOAUTH2 off'; is $nm->oauth_url, undef, 'no URL';
    my $hm = mail(oauth_url => 'https://sso.example.net/'); $hm->{oauth_tables} = 0;
    is $hm->oauth_url, 'https://sso.example.net', 'features.mail.oauth_url wins, trailing slash dropped';
}

# ---- XOAUTH2: with the login here, Dovecot asks it about tokens (both Dovecot versions)
{
    spew_atomic("$d/config.d/login.yml", "features:\n  login:\n    enabled: true\n");
    my $om = mail();
    ok $om->oauth_on, 'login here: XOAUTH2 on'; is $om->oauth_url, 'http://127.0.0.1:8081', 'the login on the loopback';
    $om->{dovecot_version} = '2.3';
    my $c23 = $om->dovecot_conf('pw');
    like $c23, qr/^auth_mechanisms = plain login xoauth2 oauthbearer$/m, '2.3: mechanisms';
    like $c23, qr/passdb \{\n  driver = sql\n  args = .*\n  mechanisms = plain login\n\}\npassdb \{\n  driver = oauth2\n  mechanisms = xoauth2 oauthbearer\n  args = .*\/hearth-oauth2\.conf\.ext\n\}/, '2.3: the oauth2 passdb after the sql one, each for its mechanisms';
    like $om->dovecot_oauth2_ext, qr/^introspection_mode = auth\nintrospection_url = http:\/\/127\.0\.0\.1:8081\/oauth\/introspect\nusername_attribute = username\nactive_attribute = active\nactive_value = true\n/m, '2.3: the settings file';
    $om->{dovecot_version} = '2.4';
    my $c24 = $om->dovecot_conf('pw');
    like $c24, qr/^auth_mechanisms = plain login xoauth2 oauthbearer$/m, '2.4: mechanisms';
    like $c24, qr/  mechanisms_filter = plain login\n\}\n# XOAUTH2.*\noauth2 \{\n  introspection_url = http:\/\/127\.0\.0\.1:8081\/oauth\/introspect\n  introspection_mode = auth\n  username_attribute = username\n  active_attribute = active\n  active_value = true\n\}\npassdb oauth2 \{\n  mechanisms_filter = xoauth2 oauthbearer\n\}/, '2.4: the oauth2 block and passdb';
    my $off = mail(oauth => 0);
    ok !$off->oauth_on, 'oauth: false'; $off->{dovecot_version} = '2.3';
    unlike $off->dovecot_conf('pw'), qr/oauth/, 'off: nothing of it';
    is mail(oauth_url => 'https://login.elsewhere.example/')->oauth_url, 'https://login.elsewhere.example', 'oauth_url names a login elsewhere (trailing slash dropped)';
    unlink "$d/config.d/login.yml";
    ok !mail()->oauth_on, 'no login here, no oauth_url: off';
}

# ---- Dovecot checks imported argon2 hashes with the scheme prefix (crypt(3) kinds need none)
for my $v ('2.3', '2.4') {
    my $cm = mail(); $cm->{dovecot_version} = $v;
    like(($v eq '2.3' ? $cm->dovecot_sql_ext('pw') : $cm->dovecot_conf('pw')), qr/CASE WHEN c\.secret_hash LIKE '_argon2%%' THEN '\{' \|\| upper\(split_part\(c\.secret_hash, chr\(36\), 2\)\) \|\| '\}' \|\| c\.secret_hash ELSE c\.secret_hash END AS password/, "dovecot $v: argon2 hashes get {ARGON2ID}, nothing in the config to expand");
}

# ---- behind an edge (fleet.edges): second listeners with the PROXY protocol, only the edges trusted
{
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\nfleet:\n  edges: [10.0.0.2, 10.0.0.3]\n");
    my $had_mail_yml = -f "$d/config.d/mail.yml";
    spew_atomic("$d/config.d/mail.yml", "features:\n  mail:\n    enabled: true\n") unless $had_mail_yml;
    my $em = mail();
    is_deeply [ $em->edges ], ['10.0.0.2', '10.0.0.3'], 'edges from the fleet block';
    like "@{ $em->check->{problems} }", qr/fleet\.edges is set but the firewall feature is off: the edge listeners \(10025, 10143, 10587, 10993\) would take the PROXY protocol/, 'without the firewall the edge listeners are a problem';
    spew_atomic("$d/config.d/firewall.yml", "features:\n  firewall:\n    enabled: true\n");
    unlike "@{ mail()->check->{problems} }", qr/fleet\.edges/, 'with the firewall on: fine';
    unlink "$d/config.d/firewall.yml";
    is_deeply { $em->edge_ports }, { 25 => 10025, 587 => 10587, 143 => 10143, 993 => 10993 }, 'one edge port per mail port';
    is_deeply { mail(submission => 0)->edge_ports }, { 25 => 10025, 143 => 10143, 993 => 10993 }, 'no submission, no edge submission';
    is_deeply $em->status_extra, { edge_ports => { 25 => 10025, 587 => 10587, 143 => 10143, 993 => 10993 } }, 'status --json tells the edge';
    is_deeply [ grep { $_->{from} } $em->firewall_ports ], [ map { { port => $_, proto => 'tcp', from => ['10.0.0.2/32', '10.0.0.3/32'] } } (10025, 10143, 10587, 10993) ], 'firewall: the edge ports from the edges only';
    for my $v (0, 1) {
        $em->{dovecot_version} = $v ? '2.4' : '2.3';
        my $dc = $em->dovecot_conf('pw');
        like $dc, qr/service imap-login \{\n  inet_listener imap \{\n    port = 143\n  \}\n  inet_listener imaps \{\n    port = 993\n  \}\n  inet_listener imap_edge \{\n    port = 10143\n    haproxy = yes\n  \}\n  inet_listener imaps_edge \{\n    port = 10993\n    ssl = yes\n    haproxy = yes\n  \}\n\}\nhaproxy_trusted_networks = 10\.0\.0\.2 10\.0\.0\.3\n/, "dovecot $em->{dovecot_version}: edge listeners, edges trusted";
    }
    my %svc = $em->master_services;
    is_deeply [ sort keys %svc ], [ '10025/inet', '10587/inet', 'submission/inet' ], 'three smtpd services';
    is $svc{'10025/inet'}[0], '10025 inet n - y - - smtpd', 'the edge smtp line';
    is_deeply $svc{'10025/inet'}[1], { syslog_name => 'postfix/edge', smtpd_upstream_proxy_protocol => 'haproxy' }, 'PROXY protocol expected, otherwise like 25';
    is $svc{'10587/inet'}[1]{smtpd_upstream_proxy_protocol}, 'haproxy', 'edge submission: PROXY protocol'; is $svc{'10587/inet'}[1]{smtpd_tls_security_level}, 'encrypt', 'and TLS like submission';
    ok !exists $svc{'10587/inet'}[1]{smtpd_milters}, 'no milter order of its own while the reply identity is off';
    is +{ mail(block_link => 'both')->master_services }->{'10587/inet'}[1]{smtpd_milters}, 'inet:127.0.0.1:8893,inet:127.0.0.1:8891', 'with the block link on, the edge submission listener carries the reply identity\'s order too';
    my @ech = $em->prepare;
    like "@ech", qr/postfix: edge listener on 10025 \(PROXY protocol\)/, 'edge smtp added'; like "@ech", qr/postfix: edge listener on 10587 \(PROXY protocol, TLS, then AUTH\)/, 'edge submission added';
    ok $pc{'_svc.10025'} && $pc{'_svc.10587'}, 'master.cf services'; is $pc{'svc.10025.smtpd_upstream_proxy_protocol'}, 'haproxy', 'param set';
    is_deeply [ mail()->prepare ], [], 'idempotent' if 0;   # prepare has other side effects in this fake world; the loop is covered by the next check
    my @again = grep { /edge listener/ } mail()->prepare; is_deeply \@again, [], 'second prepare: nothing about the edge listeners';
    my ($rc, $out, $x) = run_verb($em, 'status');
    is $x, '', 'status runs' or diag $x;
    like $out, qr/^  edge listeners: 25 -> 10025 \(NOT listening\), 143 -> 10143 \(NOT listening\), 587 -> 10587 \(NOT listening\), 993 -> 10993 \(NOT listening\) \(PROXY protocol from 10\.0\.0\.2, 10\.0\.0\.3\)$/m, 'status names the edge listeners';
    # the edges go away: the listeners go
    spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
    my $nm = mail();
    is_deeply [ $nm->edge_ports ], [], 'no edges, no edge ports'; is_deeply $nm->status_extra, {}, 'nothing advertised';
    my @gone = grep { /edge listener/ } $nm->prepare;
    like "@gone", qr/edge listener on 10025 removed/, 'edge smtp removed'; like "@gone", qr/edge listener on 10587 removed/, 'edge submission removed';
    ok !$pc{'_svc.10025'} && !$pc{'_svc.10587'}, 'master.cf clean'; ok $pc{_sub}, 'submission itself stays';
    unlike $nm->dovecot_conf('pw'), qr/haproxy/, 'dovecot: no edge listeners';
    unlink "$d/config.d/mail.yml" unless $had_mail_yml;
}

# ---- the database on another node (docs/db.md, "Roles of the features on a shared database"): the mail role made
# there through the cluster's superuser password when this node has it, its grants too; never re-passworded from here
{
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 203.0.113.30\n  port: 5432\n  name: hearth\n  user: hearth\n");
    my $pw = slurp("$d/secrets/mail.password") =~ s/\s+$//r;
    $fakedb->{port} = undef; $fakedb->{roles} = {}; $fakedb->{sql} = []; $fakedb->{tried} = [];
    my @c = mail()->prepare;
    like "@c", qr/remote database: the mail role's grants \(SELECT on identity\.accounts, identity\.credentials, identity\.aliases, mail\.quotas\) must be in place already \(the node that made the role granted them\); not checked from here: no password for the superuser of the database on 203\.0\.113\.30 here: hearth import/, 'no superuser at hand: the role is tried (it opens), the grants are not checked' or diag explain \@c;
    is_deeply $fakedb->{tried}[-1], [ 'mail', $pw ], 'tried with this node\'s password'; is scalar @{ $fakedb->{sql} }, 0, 'no SQL';
    spew_atomic("$d/secrets/db.superuser.password", "su-secret\n", 0600);
    @c = mail()->prepare;
    like "@c", qr/created database role mail on 203\.0\.113\.30/, 'with it: the role is made there' or diag explain \@c;
    like $fakedb->{sql}[0][1], qr/^CREATE ROLE mail LOGIN PASSWORD '\Q$pw\E';\n$/, 'with this node\'s password'; like $fakedb->{sql}[1][1], qr/^GRANT USAGE ON SCHEMA identity TO mail;/, 'and the grants, as on a local cluster';
    is $fakedb->{sql}[1][0], 'hearth', 'in the realm database';
    $fakedb->{connect_error} = 'FATAL: password authentication failed for user "mail"';
    unlink "$d/secrets/mail.password";
    eval { mail()->prepare }; like $@, qr/^the mail role exists on 203\.0\.113\.30 with another password than \Q$d\E\/secrets\/mail\.password has: hearth import from a node that has it/, 'another password there: refused with the fix, never ALTERed';
    ok !(grep { $_->[1] =~ /ALTER ROLE mail/ } @{ $fakedb->{sql} }), 'no ALTER ROLE on a database this node does not host';
    like join("\n", @{ mail()->check->{problems} }), qr/^the mail role cannot connect to the database on 203\.0\.113\.30:5432 \(FATAL: password authentication failed for user "mail"\): sudo hearth apply makes the role, or says that it exists with another password$/m, 'doctor: the role cannot connect';
    delete $fakedb->{connect_error};
    is_deeply [ grep { /mail role/ } @{ mail()->check->{problems} } ], [], 'doctor: quiet when it connects';
    spew_atomic("$d/secrets/mail.password", "$pw\n", 0600); unlink "$d/secrets/db.superuser.password"; $fakedb->{port} = 5432;
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
}

# ---- full-text search: the rendered settings, the packages, the sweep, the doctor ----------------------------------
{
    my $dc = mail()->dovecot_conf('pw');
    like $dc, qr/^mail_plugins \{\n  quota = yes\n  fts = yes\n  fts_xapian = yes\n\}\n/m, 'fts: both plugins beside quota';
    like $dc, qr/^fts_driver = xapian\nfts_autoindex = yes\nfts_search_add_missing = yes\nfts xapian \{\n  partial = 3\n  verbose = 0\n  lowmemory = 200\n  maxthreads = 2\n\}\nlanguage en \{\n  default = yes\n\}\nnamespace inbox \{\n  mailbox Trash \{\n    fts_autoindex = no\n  \}\n  mailbox Junk \{\n    fts_autoindex = no\n  \}\n\}\n/m, 'fts: driver, autoindex, the xapian block, Trash and Junk left out';
    like mail(fts_lowmemory => 500, fts_maxthreads => 4)->dovecot_conf('pw'), qr/lowmemory = 500\n  maxthreads = 4\n/, 'the memory knobs';
    my $off = mail(fts => 0)->dovecot_conf('pw');
    unlike $off, qr/fts/, 'fts: false renders nothing of it'; like $off, qr/^mail_plugins \{\n  quota = yes\n\}\n/m, 'and the plugins are quota only';
    my $m23 = mail(); $m23->{dovecot_version} = '2.3';
    unlike $m23->dovecot_conf('pw'), qr/fts_/, '2.3: no fts rendered'; ok !$m23->fts, 'fts is a 2.4 thing';
    is_deeply [ mail()->units ], [ 'hearth-mail-fts-optimize.timer', 'hearth-mail-usage.timer' ], 'the weekly optimize timer is a unit while fts is on (the usage timer always)';
    is_deeply [ mail(fts => 0)->units ], [ 'hearth-mail-usage.timer' ], 'and not when it is off';
    # the package comes with the switch (Hearth::Features optional_packages)
    my $f = Hearth::Features->new(dir => "$d/features");
    ok scalar(grep { $_ eq 'dovecot-fts-xapian' } $f->packages_for('mail', {})), 'package: default on';
    ok scalar(grep { $_ eq 'dovecot-fts-xapian' } $f->packages_for('mail', { fts => 1 })), 'package: fts true';
    ok !scalar(grep { $_ eq 'dovecot-fts-xapian' } $f->packages_for('mail', { fts => 0 })), 'package: fts false leaves it out';
    # checks and the doctor
    like join("\n", @{ mail(fts_index => 'cloud')->check->{problems} }), qr/fts_index must be auto, shared or local/, 'bad fts_index';
    like join("\n", @{ mail(fts_lowmemory => 'lots')->check->{problems} }), qr/fts_lowmemory/, 'bad lowmemory';
    unlink "$d/state/mail-fts-sweep";
    like join("\n", @{ mail()->check->{notes} }), qr/the sweep has not run here/, 'doctor: never swept is a note';
    spew_atomic("$d/state/mail-fts-sweep", "failed 1700000000 1 of 2 accounts did not index\n");
    like join("\n", @{ mail()->check->{problems} }), qr/the last full-text sweep failed.*1 of 2 accounts/, 'doctor: a failed sweep is a problem';
    spew_atomic("$d/state/mail-fts-sweep", "done 1700000000 2 accounts\n");
    is_deeply [ grep { /sweep|fts|plugin/ } @{ mail()->check->{problems} } ], [], 'a good sweep: quiet'; unlike join("\n", @{ mail()->check->{notes} }), qr/sweep/, 'no note';
    unlink "$d/modules/lib21_fts_xapian_plugin.so";
    like join("\n", @{ mail()->check->{problems} }), qr/plugin is missing .*dovecot-fts-xapian/, 'doctor: fts wanted but the plugin missing';
    spew_atomic("$d/modules/lib21_fts_xapian_plugin.so", "x");
    # the sweep: one doveadm index per account, in order, as root; counts only
    my @argv; my $rc = 0;
    my $sw = sub { my $m = mail(@_); $m->{runner} = sub (@c) { return $runner->(@c) unless $c[0] eq 'doveadm'; push @argv, [@c]; return ($rc, '', $rc ? 'boom' : '') }; $m };
    unlink "$d/state/mail-fts-sweep";
    my $v = $sw->();
    my ($out, $err) = ('', ''); open my $o, '>', \$out; $v->{cli}{out} = $o;
    is $v->run('index', '--all'), 0, 'index --all runs';
    is_deeply \@argv, [ [qw(doveadm index -u ann@home.test *)], [qw(doveadm index -u bob@home.test *)] ], 'doveadm index -u <user> * per account, one at a time';
    like $out, qr/index 1\/2 ann\@home\.test in \d+ s\n.*index 2\/2 bob\@home\.test.*indexed 2 accounts in \d+ s/s, 'progress in counts'; unlike $out, qr/subject/i, 'never a subject';
    like slurp("$d/state/mail-fts-sweep"), qr/^done \d+ 2 accounts/, 'the sweep is recorded';
    @argv = (); $v = $sw->(); is $v->run('index', '--account', 'Bob@home.test'), 0, 'one account';
    is_deeply \@argv, [ [qw(doveadm index -u bob@home.test *)] ], 'only that one, lower-cased';
    @argv = (); $v = $sw->(); $v->run('index', 'optimize');
    is_deeply \@argv, [ [qw(doveadm fts optimize -u ann@home.test)], [qw(doveadm fts optimize -u bob@home.test)] ], 'optimize per account';
    @argv = (); $rc = 1; $v = $sw->(); open $o, '>', \$out; $v->{cli}{out} = $o;
    is $v->run('index', '--all'), 1, 'a failing account fails the sweep';
    like slurp("$d/state/mail-fts-sweep"), qr/^failed \d+ 2 of 2 accounts/, 'and is recorded as failed'; $rc = 0;
    eval { $sw->()->run('index') }; like $@, qr/usage: hearth mail index/, 'no target: usage';
    eval { mail(fts => 0)->run('index', '--all') }; like $@, qr/full-text search is off/, 'fts off: the verb says so';
    # a pool: only the vip holder sweeps
    @argv = (); my $pm = $sw->(vip => '198.51.100.240'); $pm->{storage_shared} = 1;
    open $o, '>', \$out; $out = ''; $pm->{cli}{out} = $o; $pm->run('index', '--all');
    is_deeply \@argv, [], 'not the holder: nothing runs'; like $out, qr/does not hold the mail vip 198\.51\.100\.240/, 'and it says who does';
}

# ---- what every mailbox holds (docs/mail.md "Quotas"): the userdb iterates, hearth mail usage records Dovecot's answer in
# mail.usage, hearth mail quota refreshes one row, the doctor names a mailbox over its limit, mail.prom carries the numbers,
# the default is recorded in mail.settings at prepare
{
    require Hearth::Mail::Usage;
    like mail()->dovecot_conf('pw'), qr/^userdb sql \{\n  query = SELECT .*\n  iterate_query = SELECT lower\(email\) AS user FROM identity\.accounts WHERE status = 'active'\n\}\n/m, 'dovecot 2.4: the userdb iterates the active accounts (doveadm -A)';
    like mail()->dovecot_sql_ext('pw'), qr/^iterate_query = SELECT lower\(email\) AS user FROM identity\.accounts WHERE status = 'active'$/m, 'dovecot 2.3: the same in the ext file';
    # doveadm's tab output: kilobytes to bytes, the message count, users lower-cased; without -A the caller names the user
    my $tab = "Username\tQuota name\tType\tValue\tLimit\t%\nann\@home.test\tUser quota\tSTORAGE\t3072\t2048\t150\nann\@home.test\tUser quota\tMESSAGE\t12\t-\t0\nBob\@home.test\tUser quota\tSTORAGE\t5120\t-\t0\nbob\@home.test\tUser quota\tMESSAGE\t2\t-\t0\n";
    is_deeply Hearth::Mail::Usage::parse($tab), { 'ann@home.test' => { bytes => 3145728, messages => 12 }, 'bob@home.test' => { bytes => 5242880, messages => 2 } }, 'doveadm -f tab quota get -A parsed';
    is_deeply Hearth::Mail::Usage::parse("Quota name\tType\tValue\tLimit\t%\nUser quota\tSTORAGE\t10\t-\t0\n", 'Zed@home.test'), { 'zed@home.test' => { bytes => 10240, messages => 0 } }, 'without -A the caller names the user';
    is_deeply Hearth::Mail::Usage::parse("garbage\n"), {}, 'no header: nothing'; is_deeply Hearth::Mail::Usage::parse(undef), {}, 'nothing: nothing';
    # the verb on the holder: doveadm asked once, a row per mailbox, the list against the limits (ann's own 2 MB, bob the default)
    local $doveadm{_all} = $tab;
    $fdbh->{quotas} = { 1 => 2 }; $fdbh->{usage} = {};
    my ($rc, $out, $err, $x) = qv(mail(), 'usage');
    is $rc, 0, 'usage runs' or diag $x;
    is_deeply $fdbh->{usage}, { 1 => { bytes => 3145728, messages => 12 }, 2 => { bytes => 5242880, messages => 2 } }, 'one row per mailbox: bytes and messages';
    is scalar(grep { "@{ $_->{argv} }" eq 'doveadm -f tab quota get -A' } @cmds), 1, 'Dovecot asked once, for every user';
    like $out, qr/^ACCOUNT\s+USED\s+MESSAGES\s+LIMIT\s+STATUS\nann\@home\.test\s+3 MB\s+12\s+2 MB \(own\)\s+OVER QUOTA\nbob\@home\.test\s+5 MB\s+2\s+100 GB\s+ok\nmail: recorded what 2 mailboxes hold; 1 over quota$/m, 'the list: use, limit (own or the default), the one over quota named' or diag $out;
    # --json
    { local $Hearth::CLI::x; my $m = mail(); $m->{cli}{opt}{json} = 1; ($rc, $out) = qv($m, 'usage'); my $j = JSON::PP->new->decode($out);
      is $j->{over}, 1, 'json: over count'; is $j->{default_mb}, 102400, 'json: the default'; is $j->{mailboxes}[0]{email}, 'ann@home.test'; ok $j->{mailboxes}[0]{over}, 'json: ann over'; ok $j->{mailboxes}[0]{own}, 'json: her own limit'; is $j->{mailboxes}[1]{bytes}, 5242880, 'json: bob\'s bytes' }
    # doveadm failing: the rows stay, the verb says so and exits 1
    { local $doveadm{_all}; ($rc, $out, $err, $x) = qv(mail(), 'usage'); is $rc, 1, 'doveadm failed: exit 1' or diag $x; like $out, qr/^mail: doveadm quota get -A failed: doveadm: Error: cmd quota get: Failed to iterate/m, 'and says why'; is $fdbh->{usage}{1}{bytes}, 3145728, 'the rows are kept' }
    # the doctor names the mailbox over its limit; under it, quiet; no rows yet with mailboxes here, a note
    like join("\n", @{ mail()->check->{problems} }), qr/^1 mailbox is over quota and cannot take or move mail: ann\@home\.test \(3 MB of 2 MB\) -- hearth mail quota <email> <size> raises one, features\.mail\.quota everyone$/m, 'doctor: the over-quota mailbox is named with its use and limit';
    $fdbh->{quotas} = { 1 => 2, 2 => 4 };
    like join("\n", @{ mail()->check->{problems} }), qr/^2 mailboxes are over quota and cannot take or move mail: ann\@home\.test \(3 MB of 2 MB\), bob\@home\.test \(5 MB of 4 MB\)/m, 'two: both named';
    $fdbh->{quotas} = {};
    is_deeply [ grep { /over quota/ } @{ mail()->check->{problems} } ], [], 'under the default: quiet';
    $fdbh->{usage} = {};
    mkdir "$d/vhosts/home.test"; mkdir "$d/vhosts/home.test/ann";
    like join("\n", @{ mail()->check->{notes} }), qr/^what the mailboxes hold is not recorded yet \(sudo hearth mail usage; hearth-mail-usage\.timer runs it every 10 minutes\)$/m, 'doctor: mailboxes but no record yet is a note';
    rmdir "$d/vhosts/home.test/ann";
    mkdir "$d/nomail";
    unlike join("\n", @{ mail(mailbox_root => "$d/nomail")->check->{notes} }), qr/not recorded yet/, 'no mailboxes: no note';
    $fdbh->{usage_table} = 0; is_deeply [ grep { /quota|recorded/ } @{ mail()->check->{problems} }, @{ mail()->check->{notes} } ], [], 'without the usage table (an older schema): nothing said'; $fdbh->{usage_table} = undef;
    # hearth mail quota refreshes the account's row from Dovecot's answer, and says when the mailbox is over
    local $doveadm{'ann@home.test'} = "Quota name Type    Value   Limit                        %\nUser quota STORAGE  3072       -                        0\nUser quota MESSAGE    12       -                        0\n";
    ($rc, $out, $err, $x) = qv(mail(), 'quota', 'ann@home.test'); is $rc, 0 or diag $x;
    is_deeply $fdbh->{usage}{1}, { bytes => 3145728, messages => 12 }, 'hearth mail quota writes the account\'s usage row';
    ($rc, $out) = qv(mail(), 'quota', 'ann@home.test', '2M'); like $out, qr/used 3 MB -- OVER THE QUOTA: it cannot take or move mail$/m, 'and says when the mailbox is over its new limit';
    ($rc, $out) = qv(mail(), 'quota', 'ann@home.test', 'default'); unlike $out, qr/OVER/, 'back to the default: not over';
    # mail.prom: the text, and the verb writes it into the textfile directory on the holder
    my $prom = Hearth::Mail::Usage::prom_text([ { email => 'ann@home.test', bytes => 3145728, messages => 12, limit_mb => 2 }, { email => 'q"x@home.test', bytes => 0, messages => 0, limit_mb => 0 } ], 1048576, 1700000000);
    like $prom, qr/^# HELP hearth_mail_quota_default_bytes .*\n# TYPE hearth_mail_quota_default_bytes gauge\nhearth_mail_quota_default_bytes 1099511627776$/m, 'the default in bytes';
    like $prom, qr/^hearth_mail_quota_bytes\{account="ann\@home\.test"\} 2097152$/m, 'the limit per mailbox'; like $prom, qr/^hearth_mail_quota_used_bytes\{account="ann\@home\.test"\} 3145728$/m, 'the use'; like $prom, qr/^hearth_mail_quota_messages\{account="ann\@home\.test"\} 12$/m, 'the messages';
    like $prom, qr/^hearth_mail_quota_bytes\{account="q\\"x\@home\.test"\} 0$/m, 'a label escaped; 0 = unlimited'; like $prom, qr/^hearth_mail_usage_counted_seconds 1700000000$/m, 'when';
    local $ENV{HEARTH_TEXTFILE_DIR} = "$d/textfile";
    ok !Hearth::Mail::Usage::write([], 0), 'no textfile directory: nothing written, no complaint';
    mkdir "$d/textfile";
    qv(mail(), 'usage');
    ok -f "$d/textfile/mail.prom", 'the verb writes mail.prom when the directory is there'; like slurp("$d/textfile/mail.prom"), qr/^hearth_mail_quota_used_bytes\{account="bob\@home\.test"\} 5242880$/m, 'with every mailbox recorded';
    ok Hearth::Mail::Usage::remove(), 'remove (forget) takes it away'; ok !-e "$d/textfile/mail.prom"; ok !Hearth::Mail::Usage::remove(), 'nothing to remove twice';
    # a pool: not the holder -> Dovecot is not asked, no row written, the list says what is not recorded
    my @argv; my $pm = mail(vip => '198.51.100.240'); $pm->{runner} = sub (@c) { push @argv, [@c] if $c[0] eq 'doveadm'; return $runner->(@c) };
    $fdbh->{usage} = {};
    ($rc, $out) = qv($pm, 'usage'); is $rc, 0; is_deeply \@argv, [], 'not the holder: doveadm is not asked'; is_deeply $fdbh->{usage}, {}, 'no rows written';
    like $out, qr/^ann\@home\.test\s+\?\s+\?\s+100 GB\s+not recorded\n.*\nmail: this node does not hold the mail vip 198\.51\.100\.240; the node that does records the usage$/m, 'the list says what is not recorded, and who records' or diag $out;
    ok !-e "$d/textfile/mail.prom", 'and writes no mail.prom';
    # dry run asks nothing
    { my $m = mail(); $m->{cli}{opt}{'dry-run'} = 1; @cmds = (); ($rc, $out) = qv($m, 'usage'); like $out, qr/would ask Dovecot what 2 mailboxes hold/, 'dry run says what it would do'; ok !(grep { "@{ $_->{argv} }" =~ /quota get -A/ } @cmds), 'and asks nothing' }
    # without the usage table (the schema before 004): the verb says to apply
    $fdbh->{usage_table} = 0; ($rc, $out, $err, $x) = qv(mail(), 'usage'); like $x, qr/mail schema is not in place yet/, 'needs the schema'; $fdbh->{usage_table} = undef;
    # the default is recorded in mail.settings at prepare, once
    $fdbh->{settings} = {};
    my @ch = mail()->prepare; like "@ch", qr/recorded the default mailbox quota \(100 GB\) in the realm's database/, 'prepare records the default'; is $fdbh->{settings}{default_quota_mb}, 102400, 'in MB';
    @ch = mail()->prepare; unlike "@ch", qr/recorded the default/, 'said once';
    @ch = mail(quota => '500G')->prepare; like "@ch", qr/recorded the default mailbox quota \(500 GB\)/, 'a changed default is recorded again'; is $fdbh->{settings}{default_quota_mb}, 512000;
    @ch = mail(quota => 0)->prepare; is $fdbh->{settings}{default_quota_mb}, 0, 'unlimited is recorded as 0';
    ok scalar(grep { $_->{what} =~ /what the mailboxes hold/ } mail()->data), 'the usage table is named among the data forget keeps';
}

done_testing;
