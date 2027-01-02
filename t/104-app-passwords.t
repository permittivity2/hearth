# App passwords (identity 031; docs/login.md "App passwords"; security review 2026-12-30, #3), on a throwaway PostgreSQL:
# the rule on the main password (identity.app_password_state: off, grace with its notice a day, on; the realm's
# app_passwords_enforce and app_passwords_grace_days; the owner's own choice), Hearth::Identity::AppPasswords (the shape, the
# scopes, create/check/rename/revoke, the four-character lookup, a device's removal revokes its own), the functions Dovecot's
# passdb calls (as the mail role would), the login's /auth over HTTP Basic (a service door takes an app password of its scope
# and applies the rule; any other site and the sign-in page never take one), the API's abilities (the fresh code, never a
# secret in a list, an app's token refused, the administrator's), the security notices, the mail feature's Dovecot
# configuration (2.4 and 2.3) and the root verb.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use File::Temp qw(tempdir);
use JSON::PP ();
use Hearth::Util qw(slurp spew_atomic);

plan skip_all => 'Mojolicious is not installed' unless eval { require Test::Mojo; 1 };
require Pg; no warnings 'once';
my $pg = Pg::start();
plan skip_all => $Pg::why unless $pg;
$ENV{MOJO_REVERSE_PROXY} = 1;
my $dbh = $pg->{dbh};
require Hearth::Identity::Store; require Hearth::Identity::Password; require Hearth::Identity::AppPasswords; require Hearth::Identity::Devices;
require Hearth::Identity::Security; require Hearth::Security::Notice;
my $AP = 'Hearth::Identity::AppPasswords';
my $store = Hearth::Identity::Store->new(dbh => $dbh, key => 'k' x 32);
my $pw = 'a long test password';
my $mk = sub ($name, @roles) { return $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user', @roles]) };
my ($ann, $bob, $root) = ($mk->('ann'), $mk->('bob'), $mk->('root', 'admin'));
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/') ON CONFLICT DO NOTHING");
my $n = sub ($sql, @b) { my ($v) = $dbh->selectrow_array($sql, undef, @b); return $v // 0 };
my $factor = sub ($id) { $dbh->do("INSERT INTO identity.second_factors (account_id, kind, secret, confirmed_at) VALUES (?, 'totp', 'x', now()) ON CONFLICT (account_id, kind) DO UPDATE SET confirmed_at = now()", undef, $id) };
my $state = sub ($id) { return Hearth::Identity::AppPasswords::policy($store, $id) };
my $setting = sub ($name, $v) { defined $v ? $dbh->do('INSERT INTO identity.settings (name, value) VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value', undef, $name, $v)
                                           : $dbh->do('DELETE FROM identity.settings WHERE name = ?', undef, $name) };

# ---- 031's back-fill, then 032: a realm upgraded from 0.135 with accounts that have a factor is cut off from nothing ------
{
    require Hearth::DB::Schema;
    $dbh->do('CREATE DATABASE upgrade_path');
    (my $dsn = $pg->{dsn}) =~ s/dbname=postgres/dbname=upgrade_path/;
    my $h = DBI->connect($dsn, 'postgres', '', { RaiseError => 1, PrintError => 0, AutoCommit => 1 }); $h->do('SET client_min_messages TO warning');
    my $src = "$FindBin::Bin/../schema";
    my $only = sub ($max) { my $d = tempdir(CLEANUP => 1); mkdir "$d/identity"; symlink "$src/identity/$_", "$d/identity/$_" for grep { /^(\d{3})_/ && $1 <= $max } do { opendir my $dh, "$src/identity"; readdir $dh }; $d };
    my $s30 = Hearth::DB::Schema->new(dbh => $h, dir => $only->(30)); $s30->ensure; $s30->apply('identity');
    my $hs = Hearth::Identity::Store->new(dbh => $h);
    my $old = $hs->create(email => 'admin@example.com', display_name => 'Admin', secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user', 'admin']);
    $h->do("INSERT INTO identity.second_factors (account_id, kind, secret, confirmed_at) VALUES (?, 'totp', 'x', now() - interval '100 days')", undef, $old);
    Hearth::DB::Schema->new(dbh => $h, dir => $only->(31))->apply('identity');
    my ($back) = $h->selectrow_array('SELECT required_since IS NOT NULL FROM identity.app_password_policy WHERE account_id = ?', undef, $old);
    ok $back, '031 back-filled a start for the account with a factor';
    $h->do("UPDATE identity.app_password_policy SET required_since = now() - interval '30 days'");      # as if 031 ran a month ago
    my @done = Hearth::DB::Schema->new(dbh => $h, dir => $src)->apply('identity');
    is join(',', map { $_->{version} } @done), '32,33,34', 'then 032 (and 033, the notice mail kinds; 034, the Vault\'s availability)';
    my ($cleared) = $h->selectrow_array('SELECT required_since IS NULL FROM identity.app_password_policy WHERE account_id = ?', undef, $old);
    ok $cleared, '032 clears the back-filled start';
    is $h->selectrow_hashref('SELECT state FROM identity.app_password_state(?)', undef, $old)->{state}, 'off', 'the default: off, the main password works';
    $h->do("UPDATE identity.app_password_policy SET required_since = now() - interval '30 days'");      # a stale start, whatever left it
    $h->do("INSERT INTO identity.settings (name, value) VALUES ('app_passwords_enforce', 'second_factor')");
    my $st = $h->selectrow_hashref('SELECT state, since FROM identity.app_password_state(?)', undef, $old);
    is $st->{state}, 'grace', 'the realm turns it on a month later: a grace, not a cut-off';
    $h->disconnect;
}

# ---- the shape --------------------------------------------------------------------------------------------------------------
{
    ok Hearth::Identity::AppPasswords::ready($store), 'identity 031 is there';
    my %seen;
    for (1 .. 50) {
        my $p = Hearth::Identity::AppPasswords::generate();
        like $p, qr/^[a-km-np-z2-9]{4}(?:-[a-km-np-z2-9]{4}){3}$/, 'xxxx-xxxx-xxxx-xxxx, no l, o, 0 or 1' if $_ <= 3;
        $seen{$p}++;
    }
    is scalar(keys %seen), 50, 'fifty different';
    is length(Hearth::Identity::AppPasswords::ALPHABET()), 32, '32 letters: 16 of them are 80 bits';
    is Hearth::Identity::AppPasswords::normalize(' K7MP 2XQA-hv9r tw4e '), 'k7mp-2xqa-hv9r-tw4e', 'any case, spaces or dashes: the shown form';
    is Hearth::Identity::AppPasswords::normalize('k7mp2xqahv9rtw4e'), 'k7mp-2xqa-hv9r-tw4e', 'no dashes';
    ok !defined Hearth::Identity::AppPasswords::normalize('a long test password'), 'a sentence is no app password';
    ok !defined Hearth::Identity::AppPasswords::normalize('k7mp-2xqa-hv9r-tw4l'), 'a letter outside the alphabet';
    ok !defined Hearth::Identity::AppPasswords::normalize('k7mp-2xqa-hv9r'), 'too short';
    is_deeply Hearth::Identity::AppPasswords::parse_scopes(undef), [qw(mail calendar contacts files)], 'nothing: all four';
    is_deeply Hearth::Identity::AppPasswords::parse_scopes('files, mail'), [qw(mail files)], 'a list in words, in the usual order';
    is_deeply Hearth::Identity::AppPasswords::parse_scopes(['Calendar']), ['calendar'], 'a list';
    eval { Hearth::Identity::AppPasswords::parse_scopes('mail,admin') }; like $@, qr/no such service: 'admin'/, 'an unknown service';
}

# ---- the rule on the main password --------------------------------------------------------------------------------------
# (identity 032: off by default -- nobody's main password is refused unless the owner opted in or the realm set a requirement;
# a realm's requirement starts its grace no earlier than the setting was written, nor than the account's factor was confirmed)
my $ago = sub ($id, $days) {      # the requirement (and what it may not start before) $days days old, as if set that long ago
    $dbh->do("UPDATE identity.app_password_policy SET required_since = now() - make_interval(days => ?) WHERE account_id = ?", undef, $days, $id);
    $dbh->do("UPDATE identity.settings SET updated_at = now() - make_interval(days => ?) WHERE name = 'app_passwords_enforce'", undef, $days + 1);
    $dbh->do("UPDATE identity.second_factors SET confirmed_at = now() - make_interval(days => ?) WHERE account_id = ?", undef, $days + 1, $id);
};
{
    is $state->($ann)->{state}, 'off', 'no factor: off';
    $factor->($ann);
    is $state->($ann)->{state}, 'off', 'a factor, the realm\'s default: still off -- the main password keeps working';
    ok !$n->('SELECT count(*) FROM identity.app_password_policy WHERE account_id = ? AND required_since IS NOT NULL', $ann), 'and no clock is started';
    my $v = Hearth::Identity::Security::current($store, {});
    is $v->{app_passwords_enforce}, 'off', 'the setting: off by default'; is $v->{app_passwords_grace_days}, 14;
    $setting->('app_passwords_enforce', 'nonsense');
    is $state->($ann)->{state}, 'off', 'a value that does not parse: off';
    $setting->('app_passwords_enforce', 'second_factor');
    my $s = $state->($ann);
    is $s->{state}, 'grace', 'the realm asks it of accounts with a factor: the grace'; is $s->{why}, 'second_factor'; ok $s->{required};
    is $n->("SELECT (until - since) = interval '14 days' FROM identity.app_password_state(?)", $ann), 1, '14 days by default';
    is $n->("SELECT abs(extract(epoch FROM since - now())) < 60 FROM identity.app_password_state(?)", $ann), 1, 'counted from now';
    # a start recorded long before the setting (031's back-fill, or one left from an earlier time the setting was on) is
    # overtaken by the setting's own moment: nobody is cut off by a flip
    $dbh->do("UPDATE identity.app_password_policy SET required_since = now() - interval '40 days' WHERE account_id = ?", undef, $ann);
    is $state->($ann)->{state}, 'grace', 'a stale start does not cut off: the grace runs from the setting';
    is $n->("SELECT abs(extract(epoch FROM since - now())) < 60 FROM identity.app_password_state(?)", $ann), 1, 'since = the setting\'s moment';
    $ago->($ann, 15);
    is $state->($ann)->{state}, 'on', '15 days after the setting and the start: on';
    $dbh->do("UPDATE identity.second_factors SET confirmed_at = now() WHERE account_id = ?", undef, $ann);
    is $state->($ann)->{state}, 'grace', 'a factor confirmed today: its own grace from today';
    $setting->('app_passwords_grace_days', '0');
    is $state->($ann)->{state}, 'on', 'grace days 0: on at once';
    $setting->('app_passwords_grace_days', '5');
    is $n->("SELECT (until - since) = interval '5 days' FROM identity.app_password_state(?)", $ann), 1, 'the realm\'s days';
    $setting->('app_passwords_grace_days', 'nonsense');
    is $n->("SELECT (until - since) = interval '14 days' FROM identity.app_password_state(?)", $ann), 1, 'days that do not parse: 14';
    $setting->('app_passwords_grace_days', undef);
    $setting->('app_passwords_enforce', 'off');
    is $state->($ann)->{state}, 'off', 'enforce off: off';
    ok !$n->('SELECT required_since IS NOT NULL FROM identity.app_password_policy WHERE account_id = ?', $ann), 'and the clock is cleared';
    $setting->('app_passwords_enforce', 'all');
    is $state->($bob)->{state}, 'grace', 'enforce all: an account without a factor too'; is $state->($bob)->{why}, 'realm';
    $setting->('app_passwords_enforce', 'off');
    Hearth::Identity::AppPasswords::set_opt_in($store, $bob, 1, via => 'test');
    is $state->($bob)->{state}, 'on', 'the owner\'s own choice: on at once, no grace, whatever the realm says'; is $state->($bob)->{why}, 'opted_in';
    is $n->("SELECT count(*) FROM identity.audit WHERE account_id = ? AND event = 'app_password.policy'", $bob), 1, 'audited';
    Hearth::Identity::AppPasswords::set_opt_in($store, $bob, 0);
    is $state->($bob)->{state}, 'off', 'withdrawn';
    $setting->('app_passwords_enforce', undef);
    is $state->($ann)->{state}, 'off', 'the default again: off for the account with a factor';
    # off: the grace's notice stays silent
    ok !Hearth::Identity::AppPasswords::main_used($store, 'ann@example.com', 'mail', '192.0.2.1'), 'off: no notice for a use of the main password';
    is $n->("SELECT count(*) FROM identity.security_events WHERE account_id = ? AND kind = 'app_password_needed'", $ann), 0, 'none queued';
    # the realm's settings know both names
    is Hearth::Identity::Security::parse('app_passwords_enforce', 'ALL'), 'all', 'an enum'; eval { Hearth::Identity::Security::parse('app_passwords_enforce', 'some') }; like $@, qr/one of second_factor, all, off/;
    my $to = Hearth::Identity::Security::prepare($store, {}, { app_passwords_enforce => 'second_factor', app_passwords_grace_days => 30 });
    my $after = Hearth::Identity::Security::apply($store, {}, $to, by => { account_id => $root, email => 'root@example.com' }, via => 'test');
    is $after->{app_passwords_enforce}, 'second_factor'; is $after->{app_passwords_grace_days}, 30;
    is Hearth::Identity::Security::json($after)->{app_passwords_enforce}, 'second_factor', 'a string in the JSON';
    is $n->("SELECT count(*) FROM identity.audit WHERE event = 'settings.changed' AND details->>'name' = 'app_passwords_enforce'"), 1, 'audited';
    is $state->($ann)->{state}, 'grace', 'the function reads the same setting';
    like join("\n", Hearth::Identity::Security::lines(Hearth::Identity::Security::current($store, {}))), qr/app passwords required .* every account with a second factor; the main password still works there for 30 days/, 'in words';
    Hearth::Identity::Security::apply($store, {}, { app_passwords_enforce => undef, app_passwords_grace_days => undef }, by => { account_id => $root, email => 'root@example.com' });
    like join("\n", Hearth::Identity::Security::lines(Hearth::Identity::Security::current($store, {}))), qr/app passwords required .* no account but those that opt in \(the default\)/, 'the default in words';
    # from here on the realm asks it of every account with a factor (what the rest of this file proves)
    $setting->('app_passwords_enforce', 'second_factor');
}

# ---- create, check, rename, revoke ----------------------------------------------------------------------------------------
my ($annpw, $annrow);
{
    my $r = Hearth::Identity::AppPasswords::create($store, $ann, name => 'Thunderbird', scopes => [qw(mail contacts)], via => 'test');
    ($annpw, $annrow) = ($r->{password}, $r->{row});
    like $annpw, qr/^[a-z2-9]{4}(-[a-z2-9]{4}){3}$/, 'the password, once';
    is_deeply $annrow->{scopes}, [qw(mail contacts)];
    my $raw = $dbh->selectrow_hashref('SELECT lookup, secret_hash FROM identity.app_passwords WHERE id = ?', undef, $annrow->{id});
    is $raw->{lookup}, substr($annpw, 0, 4), 'the four first characters in the clear';
    like $raw->{secret_hash}, qr/^\$6\$rounds=100000\$/, 'the rest only as the account password is kept: SHA-512 crypt';
    unlike $raw->{secret_hash}, qr/\Q$annpw\E/;
    ok !exists Hearth::Identity::AppPasswords::row_out($annrow)->{secret_hash} && !exists Hearth::Identity::AppPasswords::row_out($annrow)->{lookup}, 'never in an answer';
    is $n->("SELECT count(*) FROM identity.audit WHERE account_id = ? AND event = 'app_password.created'", $ann), 1, 'audited';
    is $n->("SELECT count(*) FROM identity.security_events WHERE account_id = ? AND kind = 'app_password_created'", $ann), 1, 'a security notice queued';
    ok Hearth::Identity::AppPasswords::check($store, $ann, $annpw, 'mail', client => '192.0.2.5'), 'it opens mail';
    ok Hearth::Identity::AppPasswords::check($store, $ann, uc($annpw =~ tr/-//dr), 'mail'), 'typed in capitals without dashes: the same';
    ok Hearth::Identity::AppPasswords::check($store, $ann, $annpw, 'calendar'), 'contacts in its scopes: calendar.<bd> opens (one server serves both)';
    ok !Hearth::Identity::AppPasswords::check($store, $ann, $annpw, 'files'), 'files are not in its scopes';
    ok !Hearth::Identity::AppPasswords::check($store, $bob, $annpw, 'mail'), 'another account: nothing';
    ok !Hearth::Identity::AppPasswords::check($store, $ann, $pw, 'mail'), 'the main password is no app password';
    my $wrong = substr($annpw, 0, 5) . ($annpw =~ /^.{5}a/ ? 'b' : 'a') . substr($annpw, 6);
    ok !Hearth::Identity::AppPasswords::check($store, $ann, $wrong, 'mail'), 'one letter wrong';
    my $row = Hearth::Identity::AppPasswords::get($store, $ann, $annrow->{id});
    is $row->{last_used_addr}, '192.0.2.5', 'the last use noted'; ok defined $row->{last_used_at};
    is Hearth::Identity::AppPasswords::set_name($store, $ann, $annrow->{id}, '  Thunderbird   at work ')->{name}, 'Thunderbird at work', 'renamed, the spaces tidied';
    ok !Hearth::Identity::AppPasswords::set_name($store, $bob, $annrow->{id}, 'x'), 'not bob\'s to rename';
    eval { Hearth::Identity::AppPasswords::create($store, $ann, name => '  ') }; like $@, qr/needs a name/, 'a name is needed';
    eval { Hearth::Identity::AppPasswords::create($store, $ann, name => 'x', device => '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d') }; like $@, qr/no such device of yours/, 'a device that is not the account\'s';
    local $Hearth::Identity::AppPasswords::MAX_PER_ACCOUNT = 2;
    my $two = Hearth::Identity::AppPasswords::create($store, $ann, name => 'second');
    eval { Hearth::Identity::AppPasswords::create($store, $ann, name => 'third') }; like $@, qr/has 2 app passwords already/, 'the limit';
    my $rv = Hearth::Identity::AppPasswords::revoke($store, $ann, $two->{row}{id}, via => 'test');
    ok defined $rv->{revoked_at}, 'revoked';
    ok !Hearth::Identity::AppPasswords::check($store, $ann, $two->{password}, 'mail'), 'a revoked one opens nothing';
    is $n->("SELECT count(*) FROM identity.security_events WHERE account_id = ? AND kind = 'app_password_revoked'", $ann), 1, 'a notice for the revocation';
    is scalar(Hearth::Identity::AppPasswords::list($store, $ann)), 1, 'the list: the live one'; is scalar(Hearth::Identity::AppPasswords::list($store, $ann, all => 1)), 2, 'all: the revoked one too';
    # the same four characters can come back once the first is revoked (the unique index is over the live ones)
    $dbh->do('UPDATE identity.app_passwords SET lookup = ? WHERE id = ?', undef, substr($annpw, 0, 4), $two->{row}{id});
    ok Hearth::Identity::AppPasswords::check($store, $ann, $annpw, 'mail'), 'a revoked row with the same four characters is not in the way';
}

# ---- a device's removal revokes its own ----------------------------------------------------------------------------------
{
    my $U = '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d';
    my $d = Hearth::Identity::Devices::register($store, $bob, uuid => $U, name => 'Laptop', kind => 'cli');
    my $r = Hearth::Identity::AppPasswords::create($store, $bob, name => 'davfs2', scopes => 'files', device => $U);
    is $r->{row}{device_uuid}, $U, 'tied to the device'; is Hearth::Identity::AppPasswords::row_out($r->{row})->{device}{name}, 'Laptop';
    my $other = Hearth::Identity::AppPasswords::create($store, $bob, name => 'no device', scopes => 'mail');
    Hearth::Identity::Devices::remove($store, $bob, $U, via => 'test');
    my $after = Hearth::Identity::AppPasswords::get($store, $bob, $r->{row}{id});
    ok defined $after->{revoked_at}, 'the device removed: its app password revoked'; is $after->{revoked_why}, 'device removed';
    ok !defined Hearth::Identity::AppPasswords::get($store, $bob, $other->{row}{id})->{revoked_at}, 'one of no device stays';
    is $n->("SELECT count(*) FROM identity.audit WHERE account_id = ? AND event = 'app_password.revoked' AND details->>'why' = 'device removed'", $bob), 1, 'audited with why';
    is $n->("SELECT count(*) FROM identity.security_events WHERE account_id = ? AND kind = 'app_password_revoked'", $bob), 1, 'a notice';
    Hearth::Identity::AppPasswords::revoke($store, $bob, $other->{row}{id});
}

# ---- a lock, a reset or "also disconnect" revokes them with the personal tokens -------------------------------------------
{
    my $fay = $mk->('fay');
    my $r = Hearth::Identity::AppPasswords::create($store, $fay, name => 'intruder\'s phone');
    require Hearth::Identity::Lock;
    Hearth::Identity::Lock::lock($store, $fay, how => 'cli', by => 'test');
    my $after = Hearth::Identity::AppPasswords::get($store, $fay, $r->{row}{id});
    ok defined $after->{revoked_at}, 'the lock revokes the account\'s app passwords'; like $after->{revoked_why}, qr/lock/;
    Hearth::Identity::Lock::unlock($store, $fay, how => 'cli');
    ok !Hearth::Identity::AppPasswords::check($store, $fay, $r->{password}, 'mail'), 'unlocked: it stays revoked';
    my $r2 = Hearth::Identity::AppPasswords::create($store, $fay, name => 'kept');
    is $store->revoke_access($fay, keep => '', reason => 'reset', tokens => 0)->{app_passwords}, undef, 'a reset that keeps the personal tokens keeps them too';
    ok Hearth::Identity::AppPasswords::check($store, $fay, $r2->{password}, 'mail');
    is $store->revoke_access($fay, keep => '', reason => 'reset')->{app_passwords}, 1, 'one that revokes the tokens revokes them';
    is Hearth::Identity::Store::revoked_words({ app_passwords => 2 }, all => 1), '2 app passwords revoked', 'in words';
}

# ---- the functions Dovecot's passdb calls, as the mail role -----------------------------------------------------------------
{
    $dbh->do("CREATE ROLE mail LOGIN PASSWORD 'mail'");
    $dbh->do('GRANT USAGE ON SCHEMA identity TO mail');
    $dbh->do('GRANT EXECUTE ON FUNCTION identity.app_password_lookup(text, text, text, text), identity.main_password_allowed(bigint), identity.app_password_main_used(text, text, text) TO mail');
    my $m = $pg->{connect}->(user => 'mail', password => 'mail');
    my $look = sub (@a) { return $m->selectrow_hashref('SELECT * FROM identity.app_password_lookup(?, ?, ?, ?)', undef, @a) };
    my $hit = $look->('ANN@example.com', uc substr($annpw, 0, 4), 'mail', '198.51.100.7');
    is $hit->{username}, 'ann@example.com', 'the user, lower-case'; like $hit->{password}, qr/^\$6\$/, 'the hash for Dovecot to check';
    ok Hearth::Identity::Password::verify($annpw, $hit->{password}), 'which the password matches';
    is $n->('SELECT last_used_service FROM identity.app_passwords WHERE lookup = ? AND revoked_at IS NULL AND account_id = ?', substr($annpw, 0, 4), $ann), 'mail', 'the use noted';
    ok !$look->('ann@example.com', substr($annpw, 0, 4), 'files', ''), 'a service out of its scopes: no row';
    ok !$look->('ann@example.com', 'zzzz', 'mail', ''), 'other characters: no row';
    ok !$look->('ann@example.com', "a'; --", 'mail', ''), 'anything but four letters: no row';
    ok !eval { $m->selectrow_array('SELECT count(*) FROM identity.app_passwords') }, 'the mail role reads no table of them';
    # the main password: allowed while off or in the grace, not once on
    ok $m->selectrow_array('SELECT identity.main_password_allowed(?)', undef, $ann), 'in the grace: allowed';
    $ago->($ann, 15);
    ok !$m->selectrow_array('SELECT identity.main_password_allowed(?)', undef, $ann), 'after the grace: refused';
    ok $m->selectrow_array('SELECT identity.main_password_allowed(?)', undef, $bob), 'an account without the requirement: allowed';
    $ago->($ann, 2);
    ok $m->selectrow_array('SELECT identity.app_password_main_used(?, ?, ?)', undef, 'ann@example.com', 'mail', '198.51.100.7'), 'a use in the grace: a notice';
    ok !$m->selectrow_array('SELECT identity.app_password_main_used(?, ?, ?)', undef, 'ann@example.com', 'mail', '198.51.100.7'), 'again the same day: none';
    ok !$m->selectrow_array('SELECT identity.app_password_main_used(?, ?, ?)', undef, 'bob@example.com', 'mail', ''), 'no requirement: none';
    my $ev = $dbh->selectrow_hashref("SELECT info FROM identity.security_events WHERE account_id = ? AND kind = 'app_password_needed'", undef, $ann);
    my $info = JSON::PP->new->decode($ev->{info});
    is $info->{service}, 'mail'; is $info->{client}, '198.51.100.7'; like $info->{until}, qr/^\d{4}-\d\d-\d\dT/, 'the date it stops';
    like Hearth::Security::Notice::words({ kind => 'app_password_needed', info => $info }), qr/^The main password was used by a mail, calendar or file program for mail \(IMAP or sending\) from 198\.51\.100\.7\. Make an app password .*stops working there on \d{4}-\d\d-\d\d/, 'the notice in words';
    # a locked account: the app password opens nothing either
    $dbh->do('UPDATE identity.accounts SET locked_at = now() WHERE account_id = ?', undef, $ann);
    ok !$look->('ann@example.com', substr($annpw, 0, 4), 'mail', ''), 'a locked account: no row';
    $dbh->do('UPDATE identity.accounts SET locked_at = NULL WHERE account_id = ?', undef, $ann);
    $m->disconnect;
}

# ---- the login's /auth over HTTP Basic --------------------------------------------------------------------------------------
require Hearth::Login::App; require Mojo::Util;
my $L = Test::Mojo->new('Hearth::Login::App');
$L->app->hearth({ base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false }, identity => {}, web => {} } });
$L->app->store($store);
my $basic = sub ($user, $secret, $svc = undef, $ip = '203.0.113.9') {
    return { Authorization => 'Basic ' . Mojo::Util::b64_encode("$user:$secret", ''), 'X-Forwarded-For' => $ip, (defined $svc ? ('X-Hearth-Service' => $svc) : ()) };
};
{
    # ann is in her grace (two days in): the main password works on the service doors and a notice a day is queued
    $dbh->do("DELETE FROM identity.security_events WHERE kind = 'app_password_needed'");
    $L->get_ok('/auth' => $basic->('ann@example.com', $annpw, 'calendar'))->status_is(200, 'an app password of scope contacts at calendar.<bd>')->json_is('/credential' => 'app_password');
    $L->get_ok('/auth' => $basic->('ann@example.com', $annpw, 'files'))->status_is(401, 'not at the files door: files are not in its scopes');
    $L->get_ok('/auth' => $basic->('ann@example.com', $annpw))->status_is(401, 'a site that is no service door never takes an app password');
    $L->get_ok('/auth' => $basic->('ann@example.com', $pw, 'calendar'))->status_is(200, 'the main password in the grace')->json_is('/credential' => 'password');
    is $n->("SELECT count(*) FROM identity.security_events WHERE account_id = ? AND kind = 'app_password_needed'", $ann), 1, 'one notice queued';
    is $n->("SELECT info->>'service' FROM identity.security_events WHERE account_id = ? AND kind = 'app_password_needed'", $ann), 'calendar';
    $L->get_ok('/auth' => $basic->('ann@example.com', $pw, 'files', '203.0.113.10'))->status_is(200);
    is $n->("SELECT count(*) FROM identity.security_events WHERE account_id = ? AND kind = 'app_password_needed'", $ann), 1, 'still one: a notice a day';
    # the grace over: the main password is refused on the service doors, with words, counted as a failure
    $ago->($ann, 15);
    my $failed = $n->("SELECT count(*) FROM identity.audit WHERE event = 'login.failed'");
    $L->get_ok('/auth' => $basic->('ann@example.com', $pw, 'calendar', '203.0.113.11'))->status_is(401, 'after the grace: the main password refused at calendar.<bd>')
      ->json_like('/error' => qr/requires an app password here: the main password does not work/)->header_like('WWW-Authenticate' => qr/^Basic/);
    $L->get_ok('/auth' => $basic->('ann@example.com', $pw, 'files', '203.0.113.11'))->status_is(401, 'and at the files door');
    is $n->("SELECT count(*) FROM identity.audit WHERE event = 'login.failed'"), $failed + 2, 'each counted as a failure (the throttle)';
    $L->get_ok('/auth' => $basic->('ann@example.com', $annpw, 'calendar', '203.0.113.11'))->status_is(200, 'the app password still works');
    $L->get_ok('/auth' => $basic->('ann@example.com', $pw, undef, '203.0.113.12'))->status_is(200, 'a site that is no service door: the main password as before');
    $L->get_ok('/auth' => $basic->('ann@example.com', $pw, 'mail', '203.0.113.12'))->status_is(200, 'a service word nginx never sends: as no service');
    # the sign-in page never takes an app password
    $L->post_ok('/login' => { 'X-Forwarded-For' => '203.0.113.13' } => form => { email => 'ann@example.com', password => $annpw });
    unlike $L->tx->res->headers->location // '', qr{/account|second-factor}, 'the sign-in page: an app password signs nobody in';
    ok !$L->tx->res->cookie('hearth_session'), 'no session';
    # throttled like any failure: ten from one client
    for (1 .. 10) { $L->get_ok('/auth' => $basic->('bob@example.com', "wrong guess $_ xyz", 'files', '203.0.113.50')) }
    $L->get_ok('/auth' => $basic->('bob@example.com', $pw, 'files', '203.0.113.50'))->status_is(429, 'the client\'s tenth failure: throttled at the files door too');
    $ago->($ann, 2);
}

# ---- the API ------------------------------------------------------------------------------------------------------------------
require Hearth::API::App;
my $t = Test::Mojo->new('Hearth::API::App');
$t->app->hearth({ base_domain => 'example.com', features => { api => {}, login => { admin_second_factor => JSON::PP::false }, identity => {}, web => {} } });
$t->app->identity($store);
my $H = sub ($tok) { return { Authorization => "Bearer $tok" } };
my $tok_of = sub ($id, $email) { return $store->api_session({ account_id => $id, email => $email }, ip => '192.0.2.1', ua => 'test')->{token} };
{
    my $cat = $mk->('cat');                     # no factor: no code asked -- the current password instead (the review of 2026-12-31, S1b)
    my $tok = $tok_of->($cat, 'cat@example.com');
    $t->get_ok('/api/v1/app-passwords' => $H->($tok))->status_is(200)->json_is('/total' => 0)->json_is('/policy/state' => 'off')->json_like('/policy/words' => qr/main password works/);
    $t->post_ok('/api/v1/app-passwords' => $H->($tok) => json => { name => 'Thunderbird', scopes => ['mail'] })->status_is(400)->json_like('/error' => qr/needs your current password \(current_password\)/, 'a token alone makes none');
    $t->post_ok('/api/v1/app-passwords' => $H->($tok) => json => { name => 'Thunderbird', scopes => ['mail'], current_password => 'not it' })->status_is(403)->json_like('/error' => qr/current password is not right/);
    is $n->("SELECT count(*) FROM identity.audit WHERE event = 'login.failed' AND details->>'email' = 'cat\@example.com'"), 1, 'a wrong one counts as a failed sign-in (the throttle)';
    $t->post_ok('/api/v1/app-passwords' => $H->($tok) => json => { name => 'Thunderbird', scopes => ['mail'], current_password => $pw })->status_is(201)
      ->json_like('/password' => qr/^[a-z2-9]{4}(-[a-z2-9]{4}){3}$/)->json_is('/scopes' => ['mail'])->json_like('/said' => qr/cat\@example\.com as the user name/);
    is $t->tx->res->headers->cache_control, 'no-store', 'the answer with the password is never cached';
    my $id = $t->tx->res->json->{id};
    $t->get_ok('/api/v1/app-passwords' => $H->($tok))->status_is(200)->json_is('/total' => 1)->json_is('/items/0/name' => 'Thunderbird')->json_hasnt('/items/0/password')->json_hasnt('/items/0/secret_hash');
    unlike $t->tx->res->body, qr/\$6\$/, 'no hash anywhere in a list';
    $t->post_ok('/api/v1/app-passwords' => $H->($tok) => json => { name => '' })->status_is(400)->json_like('/error' => qr/name is required/);
    $t->post_ok('/api/v1/app-passwords' => $H->($tok) => json => { name => 'x', scopes => ['admin'] })->status_is(400)->json_like('/error' => qr/no such service/);
    $t->post_ok('/api/v1/app-passwords' => $H->($tok) => json => { name => 'x', device => 'nope' })->status_is(400)->json_like('/error' => qr/device is the uuid/);
    $t->patch_ok("/api/v1/app-passwords/$id" => $H->($tok) => json => { name => 'Thunderbird 2' })->status_is(200)->json_is('/name' => 'Thunderbird 2');
    $t->delete_ok("/api/v1/app-passwords/$id" => $H->($tok))->status_is(200)->json_has('/revoked_at');
    $t->delete_ok("/api/v1/app-passwords/99999" => $H->($tok))->status_is(404);
    $t->put_ok('/api/v1/app-passwords/required' => $H->($tok) => json => { required => JSON::PP::true })->status_is(400)->json_like('/error' => qr/current_password/, 'the rule too: the password');
    $t->put_ok('/api/v1/app-passwords/required' => $H->($tok) => json => { required => JSON::PP::true, current_password => $pw })->status_is(200)->json_is('/state' => 'on')->json_is('/why' => 'opted_in')->json_is('/opted_in' => JSON::PP::true);
    $t->put_ok('/api/v1/app-passwords/required' => $H->($tok) => json => { required => 'maybe', current_password => $pw })->status_is(400);
    $t->put_ok('/api/v1/app-passwords/required' => $H->($tok) => json => { required => JSON::PP::false, current_password => $pw })->status_is(200)->json_is('/state' => 'off');
    # a second factor: a fresh code for a change
    my $dan = $mk->('dan');
    my $e = $store->enrol_totp($dan);
    require Hearth::Identity::TOTP;
    ok $store->confirm_totp($dan, Hearth::Identity::TOTP::code($e->{secret})), 'dan enrols an authenticator';
    my $dtok = $tok_of->($dan, 'dan@example.com');
    $t->post_ok('/api/v1/app-passwords' => $H->($dtok) => json => { name => 'Phone' })->status_is(400)->json_like('/error' => qr/making an app password needs a fresh second-factor code/);
    $t->post_ok('/api/v1/app-passwords' => $H->($dtok) => json => { name => 'Phone', code => '000000' })->status_is(403);
    $t->post_ok('/api/v1/app-passwords' => $H->($dtok) => json => { name => 'Phone', code => $e->{recovery_codes}[0] })->status_is(201, 'a recovery code does');
    is $n->("SELECT count(*) FROM identity.audit WHERE account_id = ? AND event = 'step_up.confirmed' AND details->>'purpose' = 'app_passwords'", $dan), 1, 'the step-up audited with its purpose';
    $t->get_ok('/api/v1/app-passwords' => $H->($dtok))->json_is('/policy/state' => 'grace')->json_is('/policy/why' => 'second_factor')->json_has('/policy/main_password_until');
    # an app's token may not make, rename or revoke one
    require Hearth::API::Abilities;
    for my $id (qw(app-password-create app-password-revoke app-password-rename app-passwords-require)) {
        my ($a) = grep { $_->{id} eq $id } Hearth::API::Abilities::all();
        ok Hearth::API::Abilities::not_for_apps($a), "$id is not for apps";
    }
    my ($list) = grep { $_->{id} eq 'app-passwords' } Hearth::API::Abilities::all();
    ok !Hearth::API::Abilities::not_for_apps($list), 'listing them is';
    my ($create) = grep { $_->{id} eq 'app-password-create' } Hearth::API::Abilities::all();
    ok !$create->{mcp}, 'making one is no MCP tool';
    ok !(grep { $_->{in} ne 'path' && $_->{name} ne 'current_password' && "$_->{name} $_->{about}" =~ /password/i && ($_->{type} // '') ne 'code' } map { @{ $_->{params} } } Hearth::API::Abilities::app_passwords()),
       'no body or query parameter\'s words name a password but current_password, which hearth-cli asks for at a prompt';
    # the administrator's
    my $adm_in = $store->api_session({ account_id => $root, email => 'root@example.com' }, ip => '192.0.2.1', ua => 'test');
    my $adm = $store->admin_step_up($root, $store->api_token_resolve($adm_in->{token})->{session_id})->{token};
    $t->get_ok('/api/v1/admin/accounts/dan@example.com/app-passwords' => $H->($adm))->status_is(200)->json_is('/email' => 'dan@example.com')->json_is('/total' => 1)->json_hasnt('/items/0/password');
    my $pid = $t->tx->res->json->{items}[0]{id};
    $t->get_ok('/api/v1/admin/accounts/dan@example.com/app-passwords' => $H->($dtok))->status_is(403, 'a plain account: no');
    $t->delete_ok("/api/v1/admin/accounts/dan\@example.com/app-passwords/$pid" => $H->($adm))->status_is(200)->json_is('/revoked_why' => 'revoked by an administrator');
    is $n->("SELECT count(*) FROM identity.audit WHERE account_id = ? AND event = 'app_password.revoked' AND details->>'by' = 'root\@example.com'", $dan), 1, 'audited on the account, by whom';
}

# ---- the mail feature's Dovecot configuration ---------------------------------------------------------------------------------
{
    require Hearth::Mail;
    my $d = tempdir(CLEANUP => 1);
    spew_atomic("$d/hearth.conf", "base_domain: example.com\ndatabase:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\nfeatures:\n  mail:\n    enabled: true\n");
    local $ENV{HEARTH_CONF} = "$d/hearth.conf";
    require Hearth::Config;
    my $mail = Hearth::Mail->new(name => 'mail', config => Hearth::Config->new(conf_path => "$d/hearth.conf"), dry_run => 1);
    $mail->{dovecot_version} = '2.4';
    @$mail{qw(standing_ready lock_ready app_pw_ready)} = (1, 1, 0);
    my $before = $mail->dovecot_conf('pw');
    unlike $before, qr/hearth_app|main_password_allowed/, 'before identity 031\'s grants: the passdb as it was';
    like $before, qr/^  result_success = return-ok$/m, 'the main passdb ends the lookup';
    $mail->{app_pw_ready} = 1;
    my $c24 = $mail->dovecot_conf('pw');
    my ($app, $main, $grace) = map { index $c24, $_ } ('passdb hearth_app {', 'passdb sql {', 'passdb hearth_grace {');
    ok $app >= 0 && $main > $app && $grace > $main, '2.4: the app passwords first, the main password, the grace\'s note';
    like $c24, qr/sql_query = SELECT username AS user, password FROM identity\.app_password_lookup\('%\{user\}', '%\{password \| substr\(0, 4\)\}', 'mail', '%\{remote_ip\}'\)/, 'the first four characters only';
    like $c24, qr/AND identity\.main_password_allowed\(a\.account_id\)\n  result_success = continue-ok/, 'the main one asks the rule, and goes on to the note';
    like $c24, qr/passdb hearth_grace \{\n  driver = sql\n  sql_query = SELECT '%\{user\}' AS user, NULL AS password, 'Y' AS nopassword FROM identity\.app_password_main_used\('%\{user\}', 'mail', '%\{remote_ip\}'\)\n  skip = unauthenticated\n/, 'the note runs only after a checked main password';
    like $c24, qr/passdb hearth_app \{(?:\n[^\n]*){3}\n  result_success = return-ok\n  result_failure = continue\n  result_internalfail = continue\n  mechanisms_filter = plain login\n\}/, 'an app password that fails goes on to the main one';
    $mail->{dovecot_version} = '2.3';
    my $c23 = $mail->dovecot_conf_23;
    like $c23, qr/passdb \{\n  driver = sql\n  args = \S+hearth-sql-app\.conf\.ext\n(?:  mechanisms = plain login\n)?  result_success = return-ok\n  result_failure = continue\n  result_internalfail = continue\n\}\npassdb \{\n  driver = sql\n  args = \S+hearth-sql\.conf\.ext\n(?:  mechanisms = plain login\n)?  result_success = continue-ok\n  result_failure = return-fail\n\}\npassdb \{\n  driver = sql\n  args = \S+hearth-sql-grace\.conf\.ext\n(?:  mechanisms = plain login\n)?  skip = unauthenticated\n/, '2.3: the same three in order';
    like $mail->dovecot_sql_ext_extra('pw', 'app'), qr/^password_query = SELECT username AS user, password FROM identity\.app_password_lookup\('%u', '%4w', 'mail', '%r'\)$/m, '2.3: %4w, the first four characters';
    like $mail->dovecot_sql_ext_extra('pw', 'grace'), qr/^password_query = SELECT '%u' AS user, NULL AS password, 'Y' AS nopassword FROM identity\.app_password_main_used\('%u', 'mail', '%r'\)$/m;
    like $mail->dovecot_sql_ext('pw'), qr/AND identity\.main_password_allowed\(a\.account_id\)$/m, '2.3: the main query asks the rule';
    $mail->{app_pw_ready} = 0;
    unlike $mail->dovecot_conf_23, qr/hearth-sql-app/, '2.3 before the grants: as it was';
}

# (the web feature's X-Hearth-Service line in the auth location: t/08-web.t)

# ---- the account page's block ----------------------------------------------------------------------------------------------
{
    my $eve = $mk->('eve');
    my $P = Test::Mojo->new('Hearth::Login::App');
    $P->app->hearth({ base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false }, identity => {}, web => {} } });
    $P->app->store($store);
    $P->ua->max_redirects(0);
    my %origin = (Origin => 'https://account.example.com');
    $P->post_ok('/login' => form => { email => 'eve@example.com', password => $pw, next => '/account' })->status_is(302);
    $P->get_ok('/account')->status_is(200)->element_exists('section#app-passwords form[action="/account/app-passwords/create"] input[name=name]', 'the block and its form')
      ->element_exists('a.sidenav__item[href="#app-passwords"]', 'an item in the bar at the left')
      ->element_exists_not('#app-passwords-banner', 'no requirement: no banner')
      ->element_exists_not('section#app-passwords input[name=code]', 'no factor: no code asked')
      ->element_exists('section#app-passwords form[action="/account/app-passwords/create"] input[name=current][type=password]', 'the current password is (the review of 2026-12-31, S1b)');
    $P->post_ok('/account/app-passwords/create' => \%origin => form => { name => 'Thunderbird', scopes => ['mail', 'calendar'] })->status_is(400)->content_like(qr/That needs your current password/, 'a session alone makes none');
    $P->post_ok('/account/app-passwords/create' => \%origin => form => { name => 'Thunderbird', scopes => ['mail', 'calendar'], current => 'not it' })->status_is(400)->content_like(qr/That needs your current password/);
    $P->post_ok('/account/app-passwords/create' => \%origin => form => { name => 'Thunderbird', scopes => ['mail', 'calendar'], current => $pw })->status_is(200)
      ->content_like(qr/The app password &quot;Thunderbird&quot; is made/);
    my $shown = $P->tx->res->dom->at('section#app-passwords .copyrow input')->attr('value');
    like $shown, qr/^[a-z2-9]{4}(-[a-z2-9]{4}){3}$/, 'shown once, in a box with Copy';
    is $P->tx->res->headers->cache_control, 'no-store', 'that page is never cached';
    ok Hearth::Identity::AppPasswords::check($store, $eve, $shown, 'mail'), 'and it works';
    ok !Hearth::Identity::AppPasswords::check($store, $eve, $shown, 'files'), 'for the services ticked only';
    $P->get_ok('/account')->status_is(200)->content_unlike(qr/\Q$shown\E/, 'the next view does not show it')->text_like('section#app-passwords .rows .addr' => qr/Thunderbird/);
    $P->post_ok('/account/app-passwords/create' => \%origin => form => { name => 'x', current => $pw })->status_is(400)->content_like(qr/Tick at least one service/);
    my ($id) = $dbh->selectrow_array('SELECT id FROM identity.app_passwords WHERE account_id = ? AND revoked_at IS NULL', undef, $eve);
    $P->post_ok('/account/app-passwords/revoke' => \%origin => form => { id => $id })->status_is(302);
    ok !Hearth::Identity::AppPasswords::check($store, $eve, $shown, 'mail'), 'revoked from the page';
    $P->post_ok('/account/app-passwords/require' => \%origin => form => { on => 1 })->status_is(400)->content_like(qr/That needs your current password/, 'the rule too');
    $P->post_ok('/account/app-passwords/require' => \%origin => form => { on => 1, current => $pw })->status_is(302);
    is $state->($eve)->{state}, 'on', 'required by the owner from the page';
    $P->get_ok('/account')->element_exists('#app-passwords-banner', 'on with no app password: the banner says so');
    $P->post_ok('/account/app-passwords/require' => \%origin => form => { on => 0, current => $pw })->status_is(302);
    is $state->($eve)->{state}, 'off', 'withdrawn';
    # a factor: the grace's banner, and a code is asked
    require Hearth::Identity::TOTP;
    my $e = $store->enrol_totp($eve);
    ok $store->confirm_totp($eve, Hearth::Identity::TOTP::code($e->{secret})), 'eve enrols an authenticator';
    $P->get_ok('/account')->status_is(200)->element_exists('#app-passwords-banner')->text_like('#app-passwords-banner' => qr/stops working for mail, calendars, contacts and files on \d{4}-\d\d-\d\d/)
      ->element_exists('section#app-passwords input[name=code]', 'a factor: a code is asked');
    $P->post_ok('/account/app-passwords/create' => \%origin => form => { name => 'Phone', scopes => ['mail'] })->status_is(400)->content_like(qr/needs a fresh code/);
    $P->post_ok('/account/app-passwords/create' => \%origin => form => { name => 'Phone', scopes => ['mail'], code => '000000' })->status_is(400)->content_like(qr/That code is not right/);
    is scalar(Hearth::Identity::AppPasswords::list($store, $eve)), 0, 'nothing made without the code';
    $P->post_ok('/account/app-passwords/create' => \%origin => form => { name => 'Phone', scopes => ['mail'], code => $e->{recovery_codes}[0] })->status_is(200)->element_exists('section#app-passwords .copyrow input', 'with a recovery code: made, shown once');
}

# ---- the root verb ----------------------------------------------------------------------------------------------------------------
{
    my $d = tempdir(CLEANUP => 1);
    mkdir "$d/$_" for qw(features config.d etc);
    spew_atomic("$d/features/identity.yml", slurp("$FindBin::Bin/../features/identity.yml"));
    spew_atomic("$d/hearth.conf", "base_domain: example.com\ninclude: $d/config.d/\n");
    spew_atomic("$d/config.d/identity.yml", "features:\n  identity:\n    enabled: true\n");
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
    local $ENV{HEARTH_CONF} = "$d/hearth.conf"; local $ENV{HEARTH_FEATURES_DIR} = "$d/features"; local $ENV{HEARTH_STATE} = "$d/state.yml";
    local $ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; local $ENV{HEARTH_PROC} = "$d/noproc"; local $ENV{HEARTH_LOCK} = "$d/lock"; local $ENV{HEARTH_NO_ROOT_CHECK} = 1;
    require Hearth::CLI;
    no warnings 'redefine';
    my $orig = \&Hearth::CLI::module;
    local *Hearth::CLI::module = sub ($self, $name) { my $m = $orig->($self, $name); if ($m->isa('Hearth::Identity')) { $m->{dbh} = $dbh } $m };
    my $run = sub (@argv) {
        my ($out, $err) = ('', '');
        open my $o, '>', \$out; open my $e, '>', \$err;
        my $rc; { local *STDOUT = $o; local *STDERR = $e; $rc = Hearth::CLI->run(@argv) }
        return ($rc, $out, $err);
    };
    my ($rc, $out, $err) = $run->('account', 'app-passwords', 'ann@example.com');
    is $rc, 0, 'ls' or diag $err;
    like $out, qr/^ann\@example\.com: 1 app password$/m; like $out, qr/^  \d+ +Thunderbird at work · mail, contacts · made /m, 'one line each';
    like $out, qr/App passwords are required \(the account has a second factor\): your main password stops working/, 'and the rule';
    unlike $out, qr/\Q$annpw\E|\$6\$/, 'never a secret';
    ($rc, $out, $err) = $run->('account', 'app-passwords', 'ann@example.com', '--json');
    is $rc, 0; is JSON::PP->new->decode($out)->{policy}{state}, 'grace';
    ($rc, $out, $err) = $run->('account', 'app-passwords', 'ann@example.com', 'revoke', $annrow->{id});
    is $rc, 0, 'revoke' or diag $err; like $out, qr/is revoked/;
    ok !Hearth::Identity::AppPasswords::check($store, $ann, $annpw, 'mail'), 'it opens nothing now';
    ($rc, $out, $err) = $run->('account', 'app-passwords', 'bob@example.com', 'require', 'on');
    is $rc, 0, 'require' or diag $err; like $out, qr/you asked for it/;
    ($rc, $out, $err) = $run->('account', 'app-passwords', 'bob@example.com', 'require', 'maybe');
    isnt $rc, 0, 'a bad word'; like $err, qr/usage: hearth account app-passwords/;
}

$pg->{stop}->();
done_testing;
