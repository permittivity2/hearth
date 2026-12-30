# The identity module: the schema's deletability rule (static), password
# hashing, and the account verbs against a fake store (the SQL itself is
# exercised live on a real cluster).
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Features;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Identity;
use Hearth::Identity::Password;
use Hearth::Mailer;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d features etc state);
spew_atomic("$d/hearth.conf", "base_domain: home.test\ninclude: $d/config.d/\n");
spew_atomic("$d/features/identity.yml", slurp("$root/features/identity.yml"));
spew_atomic("$d/features/holder.yml", "name: holder\nsummary: holds things for accounts\nmodule: Hearth::Module::Holder\n");
spew_atomic("$d/config.d/holder.yml", "features:\n  holder:\n    enabled: true\n");
{
    package Hearth::Module::Holder;
    use parent 'Hearth::Module';
    our @purged;
    our %ids;              # the account id each hook was handed (deprovision passes it: a store may name things by it)
    sub account_objects ($self, $email, %o) { $ids{objects}{$email} = $o{account_id}; return $email =~ /^bob/ ? ({ what => 'mailbox', path => "/m/$email", detail => "/m/$email (3 MB)" }) : () }
    our $store_at_purge;   # set by the test: the hook looks the account up as drive's does, so the row must still be there
    sub account_purge ($self, $email, %o) { $ids{purge}{$email} = $o{account_id}; push @purged, $store_at_purge && $store_at_purge->find($email) ? $email : "$email (row already gone)"; return ("removed /m/$email (3 MB)") }
}
$INC{'Hearth/Module/Holder.pm'} = 1;

ok Hearth::Features->new(dir => "$d/features")->get('identity'), 'identity manifest valid';

# ---- design for deletability: every account_id column references accounts with CASCADE or SET NULL
my @sql = glob("$root/schema/*/*.sql");
ok @sql >= 1, 'schema files shipped';
my $tables = 0;
for my $file (@sql) {
    my $text = slurp($file);
    while ($text =~ /CREATE TABLE\s+(\S+)\s*\((.*?)\n\);/sg) {
        my ($table, $body) = ($1, $2);
        next if $table eq 'identity.accounts';
        next unless $body =~ /^\s*account_id\s/m;
        $tables++;
        like $body, qr/account_id\s+bigint\s+(?:NOT NULL\s+)?REFERENCES identity\.accounts \(account_id\) ON DELETE (CASCADE|SET NULL)/,
            "$table: account_id cascades (or SET NULLs) from identity.accounts";
    }
}
ok $tables >= 4, "the rule was checked on $tables tables";
like slurp("$root/schema/identity/001_accounts.sql"), qr/CREATE UNIQUE INDEX accounts_email_key ON identity\.accounts \(lower\(email\)\)/, 'emails unique case-insensitively';

# ---- passwords
my $h = Hearth::Identity::Password::hash('correct horse battery staple');
like $h, qr/^\$6\$rounds=100000\$[.\/A-Za-z0-9]{16}\$/, 'SHA-512 crypt with 100000 rounds and a 16-char salt';
ok Hearth::Identity::Password::verify('correct horse battery staple', $h), 'verifies';
ok !Hearth::Identity::Password::verify('wrong', $h), 'rejects the wrong one';
ok !Hearth::Identity::Password::verify('correct horse battery staple', undef), 'no hash, no login';
isnt Hearth::Identity::Password::hash('x'), Hearth::Identity::Password::hash('x'), 'fresh salt every time';
like exception(sub { Hearth::Identity::Password::hash('') }), qr/must not be empty/, 'empty password refused';

# ---- the verbs against a fake store
{
    package FakeStore;
    sub new { bless { accounts => {}, next => 1, calls => [], roles => { admin => 'may administer', user => 'ordinary' }, sessions_purged => 3,
                      offenders => [], walk => [ { schema => 'identity', table => 'sessions', column => 'account_id', on_delete => 'CASCADE' },
                                                 { schema => 'identity', table => 'audit', column => 'account_id', on_delete => 'SET NULL' } ] }, shift }
    sub _rec ($self, @c) { push @{ $self->{calls} }, [@c] }
    sub find ($self, $email) { my ($a) = grep { lc $_->{email} eq lc $email } values %{ $self->{accounts} }; return $a }
    sub list ($self, %o) { return [ map { { %$_, roles => join(',', sort @{ $_->{roles} }) } } sort { $a->{email} cmp $b->{email} }
                                    grep { defined $o{status} ? $_->{status} eq $o{status} : $o{all} || $_->{status} =~ /^(active|disabled)$/ } values %{ $self->{accounts} } ] }
    sub search ($self, $q, %o) { my $t = lc $q; return [ grep { index(lc $_->{email}, $t) >= 0 || index(lc($_->{display_name} // ''), $t) >= 0 } @{ $self->list(all => $o{all}) } ] }
    sub counts ($self) { my %n = (active => 0, disabled => 0, archived => 0, deleted => 0); $n{ $_->{status} }++ for values %{ $self->{accounts} }; return \%n }
    sub roles_of ($self, $id) { return sort @{ $self->{accounts}{$id}{roles} } }
    sub known_roles ($self) { return map { { role => $_, description => $self->{roles}{$_} } } sort keys %{ $self->{roles} } }
    sub create ($self, %a) { my $id = $self->{next}++; $self->{accounts}{$id} = { account_id => $id, email => $a{email}, display_name => $a{display_name}, status => 'active', created_at => '2026-12-07 00:00:00+00', roles => [ @{ $a{roles} // [] } ], hash => $a{secret_hash} }; $self->_rec('create', $a{email}); return $id }
    sub set_password ($self, $id, $hash) { $self->{accounts}{$id}{hash} = $hash; $self->_rec('set_password', $id); 1 }
    # a new password's revocations (Hearth::Identity::Store::revoke_access): the counts, recorded
    sub revoke_access ($self, $id, %o) { $self->_rec('revoke_access', $id, $o{reason}); return { sessions => 2, tokens => 1, apps => 0, browsers => 1 } }
    sub set_status ($self, $id, $st) { my $a = $self->{accounts}{$id}; $a->{status} = $st; $st eq 'active' ? (delete @$a{qw(disabled_at archived_at deleted_at)}) : ($a->{"${st}_at"} = '2026-12-23 13:00:00+00'); $self->_rec('set_status', $id, $st); 1 }
    sub audit_rows ($self, %o) { my @r = ({ audit_id => 3, at => '2026-12-07 02:40:11.123456-06', event => 'login.failed', account_id => undef, details => '{"client":"203.0.113.9","email":"ann@example.test"}', email => undef },
                                        { audit_id => 2, at => '2026-12-07 02:30:00-06', event => 'login.ok', account_id => 1, details => '{"client":"203.0.113.9"}', email => 'ann@example.test' },
                                        { audit_id => 1, at => '2026-12-06 23:00:00-06', event => 'account.created', account_id => 2, details => '{"email":"bob@example.test","roles":[]}', email => 'bob@example.test' });
                                 @r = grep { ($_->{email} // '') eq lc $o{email} || $_->{details} =~ /"email":"\Q$o{email}\E"/ } @r if defined $o{email}; $self->_rec('audit_rows', %o); my $lim = $o{limit} // 50; return @r[0 .. ($lim - 1 < $#r ? $lim - 1 : $#r)] }
    # grant takes the realm's admin_second_factor (identity 014): recorded, so the verb's call is checked; the mark itself is the store's business
    sub grant ($self, $id, $r, %o) { push @{ $self->{accounts}{$id}{roles} }, $r; $self->_rec('grant', $id, $r, { %o }); 1 }
    sub revoke ($self, $id, $r, %o) { $self->{accounts}{$id}{roles} = [ grep { $_ ne $r } @{ $self->{accounts}{$id}{roles} } ]; $self->_rec('revoke', $id, $r); 1 }
    sub purge_sessions ($self) { $self->_rec('purge_sessions'); return $self->{sessions_purged} }
    sub hash_sessions ($self) { $self->_rec('hash_sessions'); return { hashed => 2, left => 0, expired => 1 } }
    sub purge_tokens ($self) { $self->_rec('purge_tokens'); return 2 }
    sub password_hash ($self, $id) { return $self->{accounts}{$id}{hash} }
    sub create_token ($self, $id, $kind, $hours) { my $raw = "tok$kind" . ++$self->{ntok} . ('x' x 30); $self->{tokens}{$raw} = { account_id => $id, kind => $kind, hours => $hours }; $self->_rec('create_token', $id, $kind, $hours); return $raw }
    sub mail_failed ($self, $id, $what, $error) { $self->_rec('mail_failed', $id, $what); 1 }
    # the second factor (identity 011) as `hearth account 2fa` reads and resets it
    sub second_factor_of ($self, $id) { my $f = $self->{factors}{$id} or return undef; return { %$f, confirmed => defined $f->{confirmed_at} ? 1 : 0 } }
    sub recovery_codes_left ($self, $id) { return $self->{factors}{$id}{left} // 0 }
    # the operator's mark with its clock (identity 013/014), as `hearth account 2fa require` sets it
    sub mf_cols ($self) { 1 }
    sub grace_cols ($self) { 1 }
    sub set_second_factor_required ($self, $id, $on, %o) { my $a = $self->{accounts}{$id}; if ($on) { $a->{second_factor_required} = 1; $a->{second_factor_required_epoch} //= time } else { delete @$a{qw(second_factor_required second_factor_required_epoch)} } $self->_rec('require', $id, $on, $o{via}); 1 }
    sub step_ups ($self, $email, $limit = 5) { return ({ audit_id => 9, at => '2026-12-24 10:00:00+00', event => 'admin.step_up', details => '{"client":"203.0.113.9","method":"totp","via":"api"}', email => $email }) }
    sub remove_second_factor ($self, $id, %o) { $self->_rec('remove_second_factor', $id, $o{reset} ? 'reset' : 'removed', $o{via}); return delete $self->{factors}{$id} ? 1 : 0 }
    sub owned_rows ($self, $id) { return [ map { { %$_, rows => ($id ? 2 : 0) } } @{ $self->{walk} } ] }
    sub schema_offenders ($self) { return $self->{offenders} }
    sub purge ($self, $id) { delete $self->{accounts}{$id}; $self->_rec('purge', $id); 1 }
    sub count ($self) { my @a = values %{ $self->{accounts} }; return (scalar @a, scalar grep { $_->{status} eq 'active' } @a) }
    sub aliases_of ($self, $id) { return sort { $a->{address} cmp $b->{address} } grep { $_->{account_id} == $id } values %{ $self->{aliases} // {} } }
    sub all_aliases ($self) { return map { { %$_, email => $self->{accounts}{ $_->{account_id} }{email} } } sort { $a->{address} cmp $b->{address} } values %{ $self->{aliases} // {} } }
    sub find_alias ($self, $addr) { my ($l) = grep { lc $_->{address} eq lc $addr } values %{ $self->{aliases} // {} }; return $l ? { %$l, email => $self->{accounts}{ $l->{account_id} }{email} } : undef }
    sub add_alias ($self, $id, $addr, $fwd = undef) { my $aid = ++$self->{next_alias}; $self->{aliases}{$aid} = { alias_id => $aid, address => $addr, account_id => $id, forward_to => $fwd, created_at => '2026-12-07 00:00:00+00' }; $self->_rec('add_alias', $addr); $aid }
    sub remove_alias ($self, $addr) { my $l = $self->find_alias($addr) or return 0; delete $self->{aliases}{ $l->{alias_id} }; $self->_rec('remove_alias', $addr); 1 }
    sub set_alias_enabled ($self, $addr, $on, %o) { my $l = $self->find_alias($addr) or return 0; $self->{aliases}{ $l->{alias_id} }{enabled} = $on ? 1 : 0; $self->_rec($on ? 'alias_enabled' : 'alias_disabled', $addr); 1 }
}
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$d/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
require Hearth::CLI;
my $store = FakeStore->new;
$Hearth::Module::Holder::store_at_purge = $store;
{
    no warnings 'redefine';
    my $orig = \&Hearth::CLI::module;
    *Hearth::CLI::module = sub ($self, $name) { my $m = $orig->($self, $name); if ($m->isa('Hearth::Identity')) { $m->{store} = $store; $m->{mailer} = $main::mailer; $m->{link_base} = 'https://login.example.test'; $m->{requests} = $main::requests if $main::requests } $m };
}
sub run (@argv) {
    my ($out, $err) = ('', '');
    open my $o, '>', \$out; open my $e, '>', \$err;
    my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) }
    close $o; close $e;
    return ($rc, $out, $err);
}
spew_atomic("$d/config.d/identity.yml", "features:\n  identity:\n    enabled: true\n");

my ($rc, $out, $err) = run('status');
like $out, qr/warning: identity: identity needs the database/, 'status says the database is missing' or diag $out;
spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");

($rc, $out, $err) = run('account', 'list');
is $rc, 0, 'list ok' or diag $err; like $out, qr/no accounts yet/, 'empty list';

{ open my $in, '<', \"s3cret-pass\n"; local *STDIN = $in; ($rc, $out, $err) = run('account', 'add', 'ann@example.test', '--name', 'Ann', '--role', 'admin') }
is $rc, 0, 'add ok' or diag $err;
like $out, qr/account ann\@example\.test created \(#1\), roles: admin/, 'add reported';
unlike $out . $err, qr/s3cret-pass/, 'password never printed';
like $store->{accounts}{1}{hash}, qr/^\$6\$/, 'stored hashed';
ok Hearth::Identity::Password::verify('s3cret-pass', $store->{accounts}{1}{hash}), 'stored hash verifies';

($rc, $out, $err) = run('account', 'add', 'ann@example.test');
is $rc, 1, 'duplicate refused'; like $err, qr/already exists/, 'says so';
($rc, $out, $err) = run('account', 'add', 'not-an-email');
is $rc, 2, 'bad email is a usage error';
($rc, $out, $err) = run('account', 'add', 'bob@example.test', '--role', 'king');
is $rc, 2, 'unknown role is a usage error'; like $err, qr/unknown role 'king'/, 'names it';
($rc, $out, $err) = run('account', 'add', 'bob@example.test', '--no-password');
is $rc, 0, 'no-password account' or diag $err; like $out, qr/no password/, 'says so'; ok !defined $store->{accounts}{2}{hash}, 'no hash stored';

($rc, $out, $err) = run('account', 'list');
like $out, qr/^ann\@example\.test\s+Ann\s+active\s+admin\s+2026-12-07$/m, 'ann row' or diag $out;
like $out, qr/^bob\@example\.test\s+active\s+-/m, 'bob row (no roles)';

($rc, $out, $err) = run('account', 'show', 'ann@example.test');
is $rc, 0, 'show ok'; like $out, qr/name: Ann · status: active · roles: admin/, 'show line'; like $out, qr/identity\.sessions\s+CASCADE\s+2/, 'owned rows walk shown';
push @{ $store->{walk} }, { schema => 'identity', table => 'sessions', column => 'grantee_id', on_delete => 'CASCADE' };
($rc, $out, $err) = run('account', 'show', 'ann@example.test');
like $out, qr/identity\.sessions \(account_id\)\s+CASCADE\s+2.*identity\.sessions \(grantee_id\)\s+CASCADE\s+2/s, 'a table pointing at accounts twice names the columns';
pop @{ $store->{walk} };
($rc, $out, $err) = run('account', 'show', 'zed@example.test');
is $rc, 1, 'unknown account'; like $err, qr/no account with the email zed/, 'says so';

($rc, $out, $err) = run('account', 'role', 'bob@example.test', 'grant', 'user');
is $rc, 0, 'grant'; is_deeply $store->{accounts}{2}{roles}, ['user'], 'role granted';
is_deeply $store->{calls}[-1], [ 'grant', 2, 'user', { admin_second_factor => 1 } ], 'the verb tells the store the realm asks its administrators for the factor (on unless the config says no)';
($rc, $out, $err) = run('account', 'role', 'bob@example.test', 'revoke', 'user');
is_deeply $store->{accounts}{2}{roles}, [], 'role revoked';
($rc, $out, $err) = run('account', 'role', 'bob@example.test', 'grant', 'king');
is $rc, 1, 'unknown role refused on grant';

{ open my $in, '<', \"new-pass\n"; local *STDIN = $in; ($rc, $out, $err) = run('account', 'passwd', 'bob@example.test') }
is $rc, 0, 'passwd'; ok Hearth::Identity::Password::verify('new-pass', $store->{accounts}{2}{hash}), 'new password stored';
like $out, qr/password set for bob\@example\.test; 2 sessions signed out, 1 personal API token revoked, 1 trusted browser forgotten/, 'passwd revokes everything and says what went (docs/login.md "What a new password ends")';

($rc, $out, $err) = run('account', 'disable', 'bob@example.test');
like $out, qr/bob\@example\.test is now disabled \(sessions ended\)/, 'disabled'; is $store->{accounts}{2}{status}, 'disabled', 'status set';
($rc, $out, $err) = run('account', 'disable', 'bob@example.test');
like $out, qr/already disabled/, 'idempotent disable';
($rc, $out, $err) = run('account', 'enable', 'bob@example.test');
is $store->{accounts}{2}{status}, 'active', 're-enabled';

# archived: the same lock, meant to stay; out of the default list, back with restore
($rc, $out, $err) = run('account', 'archive', 'bob@example.test');
is $rc, 0, 'archive ok' or diag $err; like $out, qr/bob\@example\.test is now archived \(sessions ended; out of the lists until restored\)/, 'archived';
is $store->{accounts}{2}{status}, 'archived', 'status archived'; ok $store->{accounts}{2}{archived_at}, 'stamped';
($rc, $out, $err) = run('account', 'list');
unlike $out, qr/bob\@/, 'an archived account is out of the default list'; like $out, qr/ann\@/, 'the active one stays';
($rc, $out, $err) = run('account', 'list', '--archived');
like $out, qr/bob\@example\.test\s+archived/, '--archived lists it alone'; unlike $out, qr/ann\@/, '... alone';
($rc, $out, $err) = run('account', 'list', '--all');
like $out, qr/bob\@/, '--all has it too';
($rc, $out, $err) = run('account', 'show', 'bob@example.test');
like $out, qr/status: archived/, 'show says archived'; like $out, qr/· archived 2026-12-23/, 'show has the stamp';
($rc, $out, $err) = run('status');
like $out, qr/2 accounts \(1 active, 1 archived\)/, 'status text counts the archived' or diag $out;
($rc, $out, $err) = run('account', 'restore', 'bob@example.test');
like $out, qr/bob\@example\.test is now active/, 'restored'; is $store->{accounts}{2}{status}, 'active', 'active again'; ok !$store->{accounts}{2}{archived_at}, 'stamp cleared';
($rc, $out, $err) = run('account', 'restore', 'bob@example.test');
like $out, qr/already active/, 'restore of an active account is idempotent';
($rc, $out, $err) = run('account', 'list', '--archived');
like $out, qr/no archived accounts/, 'none archived now';

($rc, $out, $err) = run('--dry-run', 'account', 'deprovision', 'bob@example.test');
is $rc, 0, 'dry-run deprovision'; like $out, qr/^would deprovision bob/, 'says would'; is $store->{accounts}{2}{status}, 'active', 'nothing changed';
($rc, $out, $err) = run('account', 'deprovision', 'bob@example.test');
like $out, qr/bob\@example\.test deprovisioned/, 'soft-deleted'; is $store->{accounts}{2}{status}, 'deleted', 'status deleted';
($rc, $out, $err) = run('account', 'enable', 'bob@example.test');
is $rc, 1, 'a deprovisioned account cannot be re-enabled'; like $err, qr/stay gone/, 'says so';
($rc, $out, $err) = run('account', 'list');
unlike $out, qr/bob/, 'deprovisioned hidden by default';
($rc, $out, $err) = run('account', 'list', '--all');
like $out, qr/^bob\@example\.test\s+deleted/m, 'shown with --all';
($rc, $out, $err) = run('--dry-run', 'account', 'deprovision', 'bob@example.test', '--purge');
like $out, qr/^would purge bob\@example\.test: delete the account and the 2 rows it owns \(2 audit rows kept, unlinked\), and its mailbox \(holder\)/, 'purge dry-run counts the walk and the objects other features hold';
like $out, qr/^    holder: mailbox\s+DELETE\s+\/m\/bob\@example\.test \(3 MB\)$/m, 'the mailbox is listed'; is_deeply \@Hearth::Module::Holder::purged, [], 'dry run purges nothing';
ok exists $store->{accounts}{2}, 'still there';
($rc, $out, $err) = run('account', 'deprovision', 'bob@example.test', '--purge');
like $out, qr/bob\@example\.test purged/, 'purged'; ok !exists $store->{accounts}{2}, 'gone';
like $out, qr/^holder: removed \/m\/bob\@example\.test \(3 MB\)$/m, 'the other feature removed its object'; is_deeply \@Hearth::Module::Holder::purged, ['bob@example.test'], 'while the account row was still there (drive names its folder by the id)';
like $out, qr/^mail: the account's things stay on the nodes that run mail \(the request queue is not in the realm's database\): run this command there too$/m, 'no request queue: what stays on the nodes, said';
# with the realm's request queue: the store features not on this node get the requests the admin page's Delete queues
{
    package FakeRequests;
    sub new { bless { rows => [] }, shift }
    sub add ($self, %o) { push @{ $self->{rows} }, { %o }; return scalar @{ $self->{rows} } }
}
our $requests = FakeRequests->new;
my $carol = $store->create(email => 'carol@example.test', display_name => 'Carol', roles => ['user']);
($rc, $out, $err) = run('--dry-run', 'account', 'deprovision', 'carol@example.test', '--purge');
like $out, qr/^    mail\.purge-account\s+REQUEST\s+not here: a node with mail removes it$/m, 'dry run: the requests listed';
like $out, qr/^    webmail\.purge-account\s+REQUEST/m, '... the webmail\'s too'; is_deeply $requests->{rows}, [], 'and none queued';
($rc, $out, $err) = run('account', 'deprovision', 'carol@example.test', '--purge');
is $rc, 0, 'purged' or diag $err; ok !exists $store->{accounts}{$carol}, 'the row gone';
is_deeply [ map { $_->{kind} } @{ $requests->{rows} } ], [qw(mail.purge-account drive.purge-account calendar.purge-account webmail.purge-account)], 'one request per store feature not on this node (no overview, no quota tables: all four)';
is_deeply $requests->{rows}[0]{args}, { email => 'carol@example.test', account_id => $carol }, 'the address and the id, as the admin page queues them';
is $requests->{rows}[0]{asked_by}, 'hearth account deprovision'; ok !defined $requests->{rows}[0]{target}, 'any node of the feature';
like $out, qr/^webmail: queued request #4 \(webmail\.purge-account\): a node that runs webmail removes it within a minute/m, 'said, with the request\'s number';
undef $requests;

# aliases: extra addresses for an account, or forwards
($rc, $out, $err) = run('account', 'alias', 'list');
is $rc, 0, 'alias list (none)'; like $out, qr/no aliases/, 'none yet';
($rc, $out, $err) = run('account', 'alias', 'add', 'sales@example.test', 'ann@example.test');
is $rc, 0, 'alias added' or diag $err; like $out, qr/alias sales\@example\.test -> ann\@example\.test added/, 'add reported';
($rc, $out, $err) = run('account', 'alias', 'add', 'Sales@example.test', 'ann@example.test');
is $rc, 1, 'duplicate alias refused (case-insensitively)'; like $err, qr/already an alias/, 'says so';
($rc, $out, $err) = run('account', 'alias', 'add', 'ann@example.test', 'ann@example.test');
is $rc, 1, 'an account address cannot be an alias'; like $err, qr/is an account/, 'says so';
($rc, $out, $err) = run('account', 'alias', 'add', '@example.test', 'ann@example.test');
is $rc, 0, 'a catch-all alias (@domain) is allowed' or diag $err; like $out, qr/alias \@example\.test -> ann\@example\.test added/, 'catch-all added';
($rc, $out, $err) = run('account', 'alias', 'add', '@', 'ann@example.test'); is $rc, 2, 'a bare @ is not';
run('account', 'alias', 'remove', '@example.test');
($rc, $out, $err) = run('account', 'alias', 'add', 'out@example.test', 'ann@example.test', '--forward-to', 'ann@elsewhere.test');
is $rc, 0, 'forwarding alias'; like $out, qr/forwarding to ann\@elsewhere\.test/, 'forward reported';
($rc, $out, $err) = run('account', 'alias', 'add', 'x@example.test', 'ann@example.test', '--forward-to', 'nope');
is $rc, 2, 'bad forward address is a usage error';
($rc, $out, $err) = run('account', 'alias', 'list');
like $out, qr/^out\@example\.test\s+ann\@example\.test\s+ann\@elsewhere\.test\s+on\s+2026-12-07$/m, 'forward row'; like $out, qr/^sales\@example\.test\s+ann\@example\.test\s+-\s+on\s+2026-12-07$/m, 'delivery row';
($rc, $out, $err) = run('account', 'alias', 'disable', 'sales@example.test');
is $rc, 0, 'alias disabled' or diag $err; like $out, qr/alias sales\@example\.test paused: mail to it is refused/, 'says paused';
($rc, $out, $err) = run('account', 'alias', 'list'); like $out, qr/^sales\@example\.test\s+ann\@example\.test\s+-\s+paused\s+/m, 'listed as paused';
($rc, $out, $err) = run('account', 'alias', 'enable', 'sales@example.test'); like $out, qr/resumed/, 'resumed';
($rc, $out, $err) = run('account', 'alias', 'disable', 'nothere@example.test'); is $rc, 1, 'unknown alias'; like $err, qr/no alias nothere/, 'says so';
($rc, $out, $err) = run('account', 'alias', 'list', 'ann@example.test');
like $out, qr/sales\@example\.test/, 'one account\'s aliases';
($rc, $out, $err) = run('account', 'alias', 'remove', 'out@example.test');
is $rc, 0, 'alias removed'; ($rc, $out, $err) = run('account', 'alias', 'remove', 'out@example.test'); is $rc, 1, 'removing twice fails';
($rc, $out, $err) = run('account', 'audit');
is $rc, 0, 'audit ok' or diag $err; like $out, qr/^WHEN\s+EVENT\s+ACCOUNT\s+DETAILS\n2026-12-07 02:40:11\s+login\.failed\s+ann\@example\.test\s+\{"client":"203\.0\.113\.9"\}\n2026-12-07 02:30:00\s+login\.ok\s+ann\@example\.test\s+\{"client":"203\.0\.113\.9"\}\n2026-12-06 23:00:00\s+account\.created\s+bob\@example\.test\s+\{"roles":\[\]\}\n$/, 'the audit table: newest first, the email pulled out of the details' or diag $out;
($rc, $out, $err) = run('account', 'audit', 'bob@example.test', '--last', '1');
like $out, qr/account\.created\s+bob/, 'one account'; unlike $out, qr/login/, 'others left out'; is $store->{calls}[-1][1], 1, 'limit passed' if 0;
($rc, $out, $err) = run('account', 'audit', 'nobody'); is $rc, 2, 'a non-address is a usage error';
($rc, $out, $err) = run('account', 'audit', '--since', '24h', '--last', '5000'); is $rc, 0, 'audit --since 24h' or diag $err;
{ my ($call) = grep { $_->[0] eq 'audit_rows' } reverse @{ $store->{calls} }; my $o = ref $call->[1] eq 'HASH' ? $call->[1] : { @{$call}[ 1 .. $#$call ] };
  ok defined $o->{since} && abs($o->{since} - (time - 86400)) < 120, 'the store is asked for the rows since 24 h ago (unix seconds)' or diag explain $call; is $o->{limit}, 5000, '... with the limit'; }
is Hearth::Identity::since_epoch('7d', 1_000_000), 1_000_000 - 7 * 86400, 'since_epoch: days'; is Hearth::Identity::since_epoch('90m', 1_000_000), 1_000_000 - 5400, 'minutes';
is Hearth::Identity::since_epoch('2026-12-25'), 1798156800, 'a date is midnight UTC'; is Hearth::Identity::since_epoch('2026-12-25T06:30:00Z'), 1798180200, 'a stamp'; ok !defined Hearth::Identity::since_epoch('yesterday'), 'words are refused';
($rc, $out, $err) = run('account', 'audit', '--since', 'yesterday'); is $rc, 2, '... as a usage error'; like $err, qr/--since takes a span ago/, '... that says the forms';
($rc, $out, $err) = run('--json', 'account', 'audit', '--last', '2'); like $out, qr/"event" : "login\.failed"/, 'json';
($rc, $out, $err) = run('account', 'sessions', 'purge');
like $out, qr/3 expired sessions and 2 spent or expired links deleted/, 'sessions purge: sessions and one-time links';
($rc, $out, $err) = run('account', 'sessions', 'hash');
is $rc, 0, 'sessions hash ok' or diag $err;
like $out, qr/^identity: session ids are stored as hashes from now on; 2 live sessions rewritten, 1 expired deleted$/m, 'sessions hash: what it did' or diag $out;
($rc, $out, $err) = run('account', 'sessions', 'nonsense');
like $err, qr{usage: hearth account sessions purge\|hash}, 'sessions: purge or hash';
($rc, $out, $err) = run('account', 'roles');
like $out, qr/^admin\s+may administer/m, 'roles listed';

($rc, $out, $err) = run('account', 'check-schema');
is $rc, 0, 'schema ok'; like $out, qr/2 tables cascade from identity\.accounts/, 'walk listed'; like $out, qr/^ok: every table/m, 'ok line';
$store->{offenders} = [ { schema => 'drive', table => 'files', on_delete => undef } ];
($rc, $out, $err) = run('account', 'check-schema');
is $rc, 1, 'offender fails the check'; like $out, qr/drive\.files \(no foreign key\)/, 'offender named';

($rc, $out, $err) = run('status');
like $out, qr/^identity\s+enabled\s+.*1 account \(1 active\)/m, 'status text counts accounts (after the timer unit)' or diag $out;

sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }
# forget: nothing on disk; the accounts are the database's
{
    my ($dd) = Hearth::Identity->new(name => 'identity', config => Hearth::Config->new(conf_path => "$d/hearth.conf"), fcfg => {})->data;
    ok $dd->{db}, 'a database entry'; like $dd->{what}, qr/schema identity/, 'named';
    is_deeply [ Hearth::Identity->new(name => 'identity', config => Hearth::Config->new(conf_path => "$d/hearth.conf"), fcfg => {})->forget_data ], [], 'nothing to remove locally';
}

# ---- invitations and reset links through the CLI (the link is printed, or mailed through a fake mailer)
our @mails;
our $mailer = Hearth::Mailer->new(from => 'noreply@example.test', transport => sub ($from, $to, $msg) { push @mails, { from => $from, to => $to, msg => $msg }; die "boom: refused\n" if $to =~ /^fail/; 1 });
{
    ($rc, $out, $err) = run('account', 'invite', 'cat@example.test', '--name', 'Cat', '--role', 'user');
    is $rc, 0, 'invite ok' or diag $err;
    like $out, qr/^identity: account cat\@example\.test created \(#\d+\), roles: user, no password yet\nidentity: invitation for cat\@example\.test, once, for 7 days:\n  https:\/\/login\.example\.test\/reset\/tokinvite\d+x+\n$/, 'created without a password, link printed' or diag $out;
    my ($cat) = grep { $_->{email} eq 'cat@example.test' } values %{ $store->{accounts} };
    ok $cat && !defined $cat->{hash}, 'no credential yet';
    my ($tok) = grep { $_->[0] eq 'create_token' } reverse @{ $store->{calls} }; is_deeply $tok, [ 'create_token', $cat->{account_id}, 'invite', 168 ], 'an invite token for 7 days';
    ($rc, $out, $err) = run('account', 'invite', 'cat@example.test'); is $rc, 1, 'twice: refused'; like $err, qr/already exists \(hearth account reset-link cat\@example\.test\)/, 'points at reset-link';
    ($rc, $out, $err) = run('account', 'invite', 'dog@example.test', '--mail');
    is $rc, 0, 'invite --mail ok' or diag $err; like $out, qr/an invitation was mailed to dog\@example\.test \(once, for 7 days\)/, 'says mailed';
    is scalar @mails, 1, 'one mail'; is $mails[0]{to}, 'dog@example.test', 'to them'; like $mails[0]{msg}, qr/^Subject: Your account at home\.test\r$/m, 'subject (base_domain)'; like $mails[0]{msg}, qr{https://login\.example\.test/reset/tokinvite\d+x+}, 'the link in the body';
    like $mails[0]{msg}, qr/^From: noreply\@example\.test\r$/m, 'from noreply'; like $mails[0]{msg}, qr/^Auto-Submitted: auto-generated\r$/m, 'auto-submitted';
    # the phone app's connect link in the welcome mail, its QR attached where the module is installed (Hearth::Login::Connect; docs/login.md "The phone app")
    like $mails[0]{msg}, qr{^  https://account\.home\.test/app/connect\?u=dog%40example\.test\r$}m, 'the connect link, on the realm\'s account site'; like $mails[0]{msg}, qr/your password is typed on this realm's own sign-in page, never in the app/, 'and what the app is';
    require Hearth::Login::Connect;
    if (Hearth::Login::Connect::qr_available()) { like $mails[0]{msg}, qr{^Content-Type: multipart/mixed; boundary=}m, 'multipart: the QR attached'; like $mails[0]{msg}, qr{^Content-Disposition: inline; filename="hearth-connect\.png"\r\nContent-ID: <hearth-connect\@home\.test>\r$}m, 'inline, with a Content-ID'; like $mails[0]{msg}, qr/scan the QR code attached \(hearth-connect\.png\)/, 'named in the text' }
    else { like $mails[0]{msg}, qr{^Content-Type: text/plain; charset=utf-8\r$}m, 'no Imager::QRCode here: the link alone, plain text'; unlike $mails[0]{msg}, qr/QR code attached/, 'and the text does not promise one' }
    @mails = (); ($rc, $out, $err) = run('account', 'reset-link', 'ann@example.test', '--mail'); is $rc, 0; like $mails[0]{msg}, qr/^Subject: Reset your password/m; unlike $mails[0]{msg}, qr{/app/connect}, 'a reset link is not a welcome: no connect paragraph';
    ($rc, $out, $err) = run('account', 'invite', 'fail@example.test', '--mail');
    is $rc, 1, 'a mail that fails: exit 1'; like $err, qr/could not mail fail\@example\.test through 127\.0\.0\.1:25 \(boom: refused\); hand the link over yourself, it works once, for 7 days:\n  https:\/\/login\.example\.test\/reset\//, 'the link is still given';
    ok((grep { $_->[0] eq 'mail_failed' } @{ $store->{calls} }), 'the failure is audited');
    ($rc, $out, $err) = run('account', 'invite', 'nope'); is $rc, 2, 'bad email: usage';
    ($rc, $out, $err) = run('--dry-run', 'account', 'invite', 'eel@example.test'); like $out, qr/would create eel\@example\.test without a password and print an invitation link/, 'dry run';
    # reset-link
    ($rc, $out, $err) = run('account', 'reset-link', 'ann@example.test');
    is $rc, 0, 'reset-link ok' or diag $err; like $out, qr/^identity: reset link for ann\@example\.test, once, for 2 hours:\n  https:\/\/login\.example\.test\/reset\/tokreset\d+x+\n$/, 'a reset link for an account with a password';
    ($tok) = grep { $_->[0] eq 'create_token' } reverse @{ $store->{calls} }; is $tok->[3], 2, 'two hours';
    ($rc, $out, $err) = run('account', 'reset-link', 'cat@example.test');
    like $out, qr/^identity: invitation for cat\@example\.test, once, for 7 days:/, 'for an account without a password it is an invitation again';
    @mails = (); ($rc, $out, $err) = run('account', 'reset-link', 'ann@example.test', '--mail');
    is $rc, 0, 'reset-link --mail'; like $out, qr/a reset link was mailed to ann\@example\.test \(once, for 2 hours\)/, 'says mailed'; like $mails[0]{msg}, qr/^Subject: Reset your password at home\.test\r$/m, 'reset subject';
    run('account', 'disable', 'cat@example.test');
    ($rc, $out, $err) = run('account', 'reset-link', 'cat@example.test'); is $rc, 1, 'disabled: refused'; like $err, qr/cat\@example\.test is disabled; only an active account/, 'says why';
    ($rc, $out, $err) = run('account', 'reset-link', 'zed@example.test'); is $rc, 1, 'unknown account';
    ($rc, $out, $err) = run('account', 'reset-link'); is $rc, 2, 'needs an email';
}

# ---- other hash kinds: imported accounts keep their passwords
{
    my $argon = eval { require Crypt::Argon2; Crypt::Argon2::argon2id_pass('pw-Test-1234', 'saltsaltsaltsalt', 3, '64M', 1, 32) };
    SKIP: {
        skip 'Crypt::Argon2 is not installed (apt install libcrypt-argon2-perl)', 3 unless $argon;
        like $argon, qr/^\$argon2id\$/, 'an argon2id hash to check';
        ok Hearth::Identity::Password::verify('pw-Test-1234', $argon), 'argon2id verified';
        ok !Hearth::Identity::Password::verify('wrong', $argon), 'and refused';
    }
    is Hearth::Identity::Password::kind_of('$6$rounds=100000$abc$def'), 'sha512-crypt', 'kind: sha512-crypt';
    is Hearth::Identity::Password::kind_of('$2y$10$abcdefghijklmnopqrstuu'), 'bcrypt', 'kind: bcrypt';
    is Hearth::Identity::Password::kind_of('$y$j9T$abc$def'), 'yescrypt', 'kind: yescrypt';
    is Hearth::Identity::Password::kind_of('$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA'), 'argon2id', 'kind: argon2id';
    is Hearth::Identity::Password::kind_of('plaintext'), undef, 'a bare word is no hash';
    is Hearth::Identity::Password::kind_of('$1$md5$xyz'), undef, 'md5-crypt is not taken';
    ok !Hearth::Identity::Password::verify('pw', '$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA'), 'a bad argon2 hash is refused, not fatal';
}

# ---- import: accounts another system made
{
    my $jsonl = join '', map { "$_\n" } (
        '{"email":"Imp@example.test","name":"Imported","roles":["user"],"status":"active","password_hash":"$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA","aliases":[{"address":"shop@example.test","enabled":false},{"address":"@example.test"},{"address":"old@example.test","forward_to":"imp@elsewhere.example"}]}',
        '{"email":"ann@example.test","name":"Ann again","password_hash":"$6$rounds=5000$salt$hash"}',
        '{"email":"off@example.test","status":"disabled","password_hash":"$2y$10$abcdefghijklmnopqrstuu"}',
        '{"email":"nohash@example.test","password_hash":null}',
        qq({"email":"zoe\@example.test","name":"Zo\xc3\xab Jos\xc3\xa9","password_hash":"\$6\$rounds=5000\$salt\$hash"}),
        '{"email":"bad","password_hash":"nope","roles":["king"],"status":"gone","aliases":[{"address":"x"}]}',
        'this is not json',
        '{"email":"Ann@example.test","aliases":[{"address":"@other.example"},{"address":"blink@other.example","enabled":false}]}',     # aliases only: an account that is here
        '{"email":"ghost@example.test","aliases":[{"address":"g@other.example"}]}',                                                  # aliases only, no such account
        '{"email":"imp@example.test","aliases":[{"address":"more@other.example"}]}',                                                 # aliases only, for the account line 1 makes
    );
    { open my $in, '<', \$jsonl; local *STDIN = $in; ($rc, $out, $err) = run('account', 'import', '--dry-run') }
    is $rc, 1, 'dry run: bad lines make exit 1' or diag $err;
    like $out, qr/^imp\@example\.test: would create \(roles user\), password kept \(argon2id\)$/m, 'dry run names the kind';
    like $out, qr/^  alias shop\@example\.test \(paused\) would be added\n  alias \@example\.test would be added\n  alias old\@example\.test -> imp\@elsewhere\.example would be added$/m, 'aliases listed';
    like $out, qr/^ann\@example\.test: exists, left as it is$/m, 'existing account skipped';
    like $out, qr/^off\@example\.test: would create \(roles user\), password kept \(bcrypt\), disabled$/m, 'disabled account (role user by default)';
    like $out, qr/^nohash\@example\.test: would create \(roles user\), no password$/m, 'a null hash is fine (invite later)';
    like $err, qr/^line 6: email 'bad' is not an email address; password_hash is not a hash this realm can check.*; status 'gone' is not active, disabled or archived; unknown role 'king'.*; alias address 'x' is not an address/m, 'every fault of a line named';
    like $err, qr/^line 7: not a JSON object$/m, 'junk named';
    like $out, qr/^ann\@example\.test: exists \(aliases only\)\n  alias \@other\.example would be added\n  alias blink\@other\.example \(paused\) would be added$/m, 'a line without password_hash: aliases for the account that is here';
    like $err, qr/^line 9: ghost\@example\.test: no such account here and no password_hash: import the account first \(an account without a password takes "password_hash": null\)$/m, 'aliases for an account that is not here: the line\'s fault, said plainly';
    like $out, qr/^imp\@example\.test: would exist by then \(created above; aliases only\)\n  alias more\@other\.example would be added$/m, 'aliases for an account a line above would create: fine in the dry run too';
    like $out, qr/^would create 4 accounts, 3 existed, 6 aliases to add, 3 lines skipped$/m, 'dry-run summary';
    ok !$store->find('imp@example.test'), 'dry run created nothing';
    { open my $in, '<', \$jsonl; local *STDIN = $in; ($rc, $out, $err) = run('account', 'import') }
    is $rc, 1, 'exit 1 for the bad lines';
    like $out, qr/^imp\@example\.test: created \(#\d+, roles user, password kept \(argon2id\)\)$/m, 'created';
    like $out, qr/^ann\@example\.test: exists \(aliases only\)\n  alias \@other\.example\n  alias blink\@other\.example \(paused\)$/m, 'the alias-only line added hers';
    like $out, qr/^imp\@example\.test: exists \(aliases only\)\n  alias more\@other\.example$/m, 'and the one for the account made above';
    like $err, qr/^line 9: ghost\@example\.test: no such account here and no password_hash/m, 'the missing account is the fault of its line only';
    like $out, qr/^created 4 accounts, 3 existed, 6 aliases added, 3 lines skipped$/m, 'summary';
    is $store->find('zoe@example.test')->{display_name}, "Zo\x{eb} Jos\x{e9}", 'UTF-8 bytes on stdin became characters';
    my $imp = $store->find('imp@example.test');
    ok $imp, 'account exists'; is $store->password_hash($imp->{account_id}), '$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA', 'hash stored as given';
    is $store->find('off@example.test')->{status}, 'disabled', 'disabled applied';
    my %al = map { $_->{address} => $_ } $store->aliases_of($imp->{account_id});
    ok $al{'shop@example.test'} && !$al{'shop@example.test'}{enabled}, 'paused alias'; ok $al{'@example.test'}, 'catch-all'; is $al{'old@example.test'}{forward_to}, 'imp@elsewhere.example', 'forward';
    ok $al{'more@other.example'}, 'the alias-only line\'s alias is his';
    my %ann = map { $_->{address} => $_ } $store->aliases_of($store->find('ann@example.test')->{account_id});
    ok $ann{'@other.example'} && $ann{'blink@other.example'} && !$ann{'blink@other.example'}{enabled}, 'the catch-all and the paused block of another domain are hers';
    ok !$store->find('ghost@example.test'), 'no account was made for the alias-only line of a missing one';
    { open my $in, '<', \$jsonl; local *STDIN = $in; ($rc, $out, $err) = run('account', 'import') }
    like $out, qr/^created 0 accounts, 7 existed, 0 aliases added, 3 lines skipped$/m, 'a second import changes nothing';
    { open my $in, '<', \"\n"; local *STDIN = $in; ($rc, $out, $err) = run('account', 'import', 'extra') }
    is $rc, 2, 'usage'; like $err, qr/usage: hearth account import/, 'usage text';
}

# ---- the second factor from the terminal: status, and the operator's reset (audited by the store, the person mailed)
{
    ($rc, $out, $err) = run('account', '2fa', 'status', 'ann@example.test');
    is $rc, 0, '2fa status ok' or diag $err; like $out, qr/^ann\@example\.test: no second factor enrolled$/m, 'none enrolled';
    my $ann = $store->find('ann@example.test');
    ($rc, $out, $err) = run('account', '2fa', 'reset', 'ann@example.test');
    is $rc, 1, 'nothing to reset: refused'; like $err, qr/ann\@example\.test has no second factor to reset/;
    $store->{factors}{ $ann->{account_id} } = { kind => 'totp', enrolled_at => '2026-12-24 09:00:00+00', confirmed_at => undef, last_used_at => undef };
    ($rc, $out, $err) = run('account', '2fa', 'status', 'ann@example.test');
    like $out, qr/an authenticator app enrolment was started 2026-12-24 09:00:00\+00 and not confirmed yet/, 'a pending enrolment says so';
    $store->{factors}{ $ann->{account_id} } = { kind => 'totp', enrolled_at => '2026-12-24 09:00:00+00', confirmed_at => '2026-12-24 09:01:00+00', last_used_at => '2026-12-24 10:00:00+00', left => 9 };
    ($rc, $out, $err) = run('account', '2fa', 'status', 'ann@example.test');
    like $out, qr/^ann\@example\.test: authenticator app since 2026-12-24 09:00:00\+00, last used 2026-12-24 10:00:00\+00, 9 recovery codes left\n  recovery address: none\n  trusted browsers: none\n  step-up 2026-12-24 10:00:00 via api from 203\.0\.113\.9$/m, 'the app, the codes left, the recovery address, the browsers, the last step-ups' or diag $out;
    ($rc, $out, $err) = run('--json', 'account', '2fa', 'status', 'ann@example.test');
    my $j = JSON::PP->new->decode($out); is $j->{recovery_codes_left}, 9; is $j->{factor}{confirmed}, 1; is scalar @{ $j->{step_ups} }, 1, '--json: the same as data';
    @mails = ();
    ($rc, $out, $err) = run('account', '2fa', 'reset', 'ann@example.test');
    is $rc, 0, 'reset ok' or diag $err; like $out, qr/the second factor of ann\@example\.test was reset \(the trusted browsers too\); they enrol again on the account page \(Security\)/, 'says what happened';
    is_deeply $store->{calls}[-1], [ 'remove_second_factor', $ann->{account_id}, 'reset', 'cli' ], 'the store removed it as a reset, via cli';
    is scalar @mails, 1, 'the person is mailed'; is $mails[0]{to}, 'ann@example.test'; like $mails[0]{msg}, qr/^Subject: Your second factor at home\.test was reset\r$/m; like $mails[0]{msg}, qr/set a second factor up again at https:\/\/login\.example\.test\/account#security/, 'and told where to enrol again';
    ok !$store->{factors}{ $ann->{account_id} }, 'gone';
    # identity 014: the mark's clock and the grace in the status line and in --json; require says the grace; --off on an administrator warns
    ($rc, $out, $err) = run('account', '2fa', 'require', 'ann@example.test');
    is $rc, 0, 'require ok' or diag $err; like $out, qr/required of ann\@example\.test from now on: without one the sign-in lands on the account page's Security block, and after 7 days of grace a sign-in without one may do nothing but set one up$/m, 'require says the grace';
    is_deeply $store->{calls}[-1], [ 'require', $ann->{account_id}, 1, 'cli' ], 'the store marked it via cli';
    $ann->{second_factor_required_epoch} = time - 86400;
    ($rc, $out, $err) = run('account', '2fa', 'status', 'ann@example.test');
    like $out, qr/^ann\@example\.test: no second factor enrolled \(required of this account\)\n  second factor required since \d{4}-\d\d-\d\d \d\d:\d\d; the grace ends \d{4}-\d\d-\d\d \d\d:\d\d \(6 days left\)\n/m, 'status: none enrolled, the grace left' or diag $out;
    ($rc, $out, $err) = run('--json', 'account', '2fa', 'status', 'ann@example.test');
    $j = JSON::PP->new->decode($out); ok $j->{required}; like $j->{required_since}, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/; like $j->{grace_ends_at}, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/; ok !$j->{grace_over}, '--json: the clock, the grace not over';
    $ann->{second_factor_required_epoch} = time - 8 * 86400;
    ($rc, $out, $err) = run('account', '2fa', 'status', 'ann@example.test');
    like $out, qr/the grace ended \d{4}-\d\d-\d\d \d\d:\d\d: a sign-in without one may do nothing but set one up$/m, 'status: the grace run';
    ($rc, $out, $err) = run('--json', 'account', '2fa', 'status', 'ann@example.test'); ok JSON::PP->new->decode($out)->{grace_over}, '--json: over';
    $store->{factors}{ $ann->{account_id} } = { kind => 'totp', enrolled_at => '2026-12-24 09:00:00+00', confirmed_at => '2026-12-24 09:01:00+00', last_used_at => undef, left => 10 };
    ($rc, $out, $err) = run('account', '2fa', 'status', 'ann@example.test');
    like $out, qr/10 recovery codes left \(required of this account\)\n  required since \d{4}-\d\d-\d\d \d\d:\d\d \(a factor is enrolled: the grace does not matter\)\n/m, 'status with a factor: since when, no grace talk';
    ($rc, $out, $err) = run('--json', 'account', '2fa', 'status', 'ann@example.test'); $j = JSON::PP->new->decode($out); is $j->{grace_ends_at}, undef, '--json: no grace once enrolled'; ok !$j->{grace_over};
    delete $store->{factors}{ $ann->{account_id} };
    ($rc, $out, $err) = run('account', '2fa', 'require', '--off', 'ann@example.test');
    is $rc, 0, '--off ok' or diag $err; like $out, qr/optional for ann\@example\.test again\nidentity: ann\@example\.test holds the admin role: the next hearth apply on a login node marks it again while features\.login\.admin_second_factor is on$/m, '--off on an administrator says apply marks it again';
    ok !$ann->{second_factor_required}, 'lifted';
    ($rc, $out, $err) = run('account', '2fa', 'status'); is $rc, 2, 'usage'; like $err, qr/usage: hearth account 2fa status\|reset\|require \[--off\] <email>/;
    ($rc, $out, $err) = run('account', '2fa', 'frob', 'ann@example.test'); is $rc, 2, 'an unknown action is usage too';
}

done_testing;
