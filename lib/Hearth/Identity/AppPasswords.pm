package Hearth::Identity::AppPasswords;
use v5.36;
use Crypt::PRNG ();
use JSON::PP ();
use Scalar::Util ();
use Hearth::Util ();
use Hearth::Identity::Password ();
use Hearth::Identity::Devices ();

# App passwords (docs/login.md "App passwords"; identity 031; security review 2026-12-30, #3): a password Hearth makes for
# one mail program, calendar app or file manager, shown once, revocable on its own, that opens ONLY the services named in its
# scopes -- mail (IMAP and SMTP submission, through Dovecot's passdb), calendar and contacts (CalDAV/CardDAV at calendar.<bd>,
# through the login's /auth), files (WebDAV, through the login's /auth from the webdav daemon) -- and NEVER the sign-in page,
# the account page, the admin page, the API's sign-in, OAuth or any ability: those read identity.credentials alone.
#
# The account's MAIN password on those services follows the rule of identity 031's app_password_state(): refused once the
# account requires app passwords (the owner opted in, or the realm's app_passwords_enforce: off -- the default since
# identity 032: nobody but those who opt in --, second_factor -- every account with a factor --, all) and the grace (app_passwords_grace_days, 14) is over; during the grace it still
# works and each use queues a security notice (app_password_needed, one a day).
#
# Functions, each taking the identity store (Hearth::Identity::Store) or a DBI handle:
#
#   ready($s)                                 1 when identity 031 is in the database
#   generate()                                a new password in its shown form: xxxx-xxxx-xxxx-xxxx (80 bits)
#   normalize($typed)                         the shown form of what was typed (any case, dashes or spaces anywhere), or undef
#                                             when it cannot be an app password
#   parse_scopes($in)                         [ scopes ] from a list or "mail,files" ("all" or nothing: every one); dies
#   create($s, $account_id, name =>, scopes =>, device => <uuid>|device_id =>, via =>, client =>, by =>)
#                                             { row => ..., password => <shown once> }; audited app_password.created (a
#                                             security notice); dies with the reason in words
#   list($s, $account_id, all => 0|1)         the rows (with the device's uuid and name), live first, newest first
#   get($s, $account_id, $id)                 one row (revoked too), or undef
#   set_name($s, $account_id, $id, $name, %o)   the row, or undef; audited
#   revoke($s, $account_id, $id, %o)          the row (revoked now, or before), or undef; audited app_password.revoked
#   revoke_all($s, $account_id, %o)           how many were revoked
#   check($s, $account_id, $typed, $service, client => )   (candidate + the hash + touch, below)
#                                             the live row whose password this is and whose scopes take the service
#                                             (calendar takes calendar or contacts: one server serves both), or undef; one
#                                             hash spent, only when the four first characters match a live row; the use noted
#   policy($s, $account_id)                   { required, why, since, until, state => off|grace|on } (state off before 031)
#   main_used($s, $email, $service, $client)  the main password opened a service: during the grace one notice a day
#   set_opt_in($s, $account_id, 0|1, %o)      the owner's own choice (audited app_password.policy)
#   row_out($row)                             the row as the API answers it (never the hash, never the lookup)
#   policy_out($policy)                       the policy as the API answers it
#   purge($s)                                 revoked rows older than REVOKED_DAYS deleted

use constant SCOPES   => qw(mail calendar contacts files);
use constant ALPHABET => 'abcdefghijkmnpqrstuvwxyz23456789';     # 32 letters: no l, no o (nor 0, 1): 16 of them = 80 bits
use constant LENGTH   => 16;
our $MAX_PER_ACCOUNT = 50;     # live app passwords per account (a variable: a test lowers it)
use constant REVOKED_DAYS => 90;
use constant COLS => 'p.id, p.account_id, p.name, p.scopes, p.created_at, p.last_used_at, p.last_used_addr, p.last_used_service, p.revoked_at, p.revoked_why, p.device_id, d.device_uuid::text AS device_uuid, d.name AS device_name';
use constant SERVICE_WORDS => { mail => 'mail (IMAP and sending)', calendar => 'calendars (CalDAV)', contacts => 'contacts (CardDAV)', files => 'files (WebDAV)' };

sub _dbh ($s) { return (Scalar::Util::blessed($s) && !$s->isa('DBI::db') && $s->can('dbh')) ? $s->dbh : $s }
sub _audit ($s, $id, $event, $d) {
    return $s->audit($id, $event, $d) if Scalar::Util::blessed($s) && $s->can('audit');
    _dbh($s)->do('INSERT INTO identity.audit (account_id, event, details) VALUES (?, ?, ?::jsonb)', undef, $id, $event, JSON::PP->new->canonical->encode($d));
}

my %READY;
sub ready ($s) {
    my $dbh = _dbh($s) or return 0;
    my $k = Scalar::Util::refaddr($dbh) // 0;
    return 1 if $READY{$k};
    my ($ok) = eval { $dbh->selectrow_array("SELECT to_regclass('identity.app_passwords') IS NOT NULL AND to_regprocedure('identity.app_password_state(bigint)') IS NOT NULL") };
    return $READY{$k} = $ok ? 1 : 0;
}

sub generate () { return join '-', (Crypt::PRNG::random_string_from(ALPHABET, LENGTH) =~ /(.{4})/g) }
sub normalize ($typed) {
    return undef unless defined $typed && !ref $typed;
    my $t = lc $typed;
    $t =~ s/[\s-]+//g;
    my $a = ALPHABET;
    return undef unless length $t == LENGTH && $t =~ /^[\Q$a\E]+$/;
    return join '-', ($t =~ /(.{4})/g);
}
sub looks_like ($typed) { return defined normalize($typed) ? 1 : 0 }

sub parse_scopes ($in = undef) {
    my @s = !defined $in ? () : ref $in eq 'ARRAY' ? @$in : !ref $in ? split(/[\s,]+/, $in) : die "scopes is a list of: " . join(', ', SCOPES) . "\n";
    @s = grep { defined && length } map { ref $_ ? die("scopes is a list of words\n") : lc s/^\s+|\s+$//gr } @s;
    return [ SCOPES ] if !@s || (@s == 1 && $s[0] eq 'all');
    my %ok = map { $_ => 1 } SCOPES;
    for (@s) { die "no such service: '$_' (one of " . join(', ', SCOPES) . ")\n" unless $ok{$_} }
    my %want = map { $_ => 1 } @s;
    return [ grep { $want{$_} } SCOPES ];
}
sub clean_name ($n) { return Hearth::Identity::Devices::clean_name($n) }

sub _row ($s, $where, @b) {
    return _dbh($s)->selectrow_hashref('SELECT ' . COLS . " FROM identity.app_passwords p LEFT JOIN identity.devices d ON d.device_id = p.device_id WHERE $where", undef, @b);
}
sub _fix ($r) { return undef unless $r; $r->{scopes} = [ grep { length } @{ ref $r->{scopes} eq 'ARRAY' ? $r->{scopes} : [ ($r->{scopes} // '') =~ /([a-z]+)/g ] } ]; return $r }

sub create ($s, $account_id, %o) {
    die "app passwords are not in the realm's database yet (identity 031): an administrator runs sudo hearth apply on an identity node\n" unless ready($s);
    my $name = clean_name($o{name});
    die "an app password needs a name: the program or the device it is for (\"Thunderbird on the laptop\")\n" unless length $name;
    die "the name is at most 100 characters\n" if length($o{name} // '') > 100;
    my $scopes = parse_scopes($o{scopes});
    my $dbh = _dbh($s);
    my $device_id;
    if (defined $o{device} && length $o{device}) {
        my $d = Hearth::Identity::Devices::valid_uuid($o{device}) ? Hearth::Identity::Devices::get($s, $account_id, $o{device}) : undef;
        die "no such device of yours: $o{device}\n" unless $d && !defined $d->{revoked_at};
        $device_id = $d->{device_id};
    }
    elsif (defined $o{device_id}) { $device_id = $o{device_id} }
    my ($n) = $dbh->selectrow_array('SELECT count(*) FROM identity.app_passwords WHERE account_id = ? AND revoked_at IS NULL', undef, $account_id);
    die "the account has $MAX_PER_ACCOUNT app passwords already: revoke one first\n" if $n >= $MAX_PER_ACCOUNT;
    my ($pw, $id);
    for (1 .. 20) {      # the four first characters are unique among the account's live ones: another draw when they are taken
        $pw = generate();
        my $lookup = substr($pw, 0, 4);
        my ($taken) = $dbh->selectrow_array('SELECT 1 FROM identity.app_passwords WHERE account_id = ? AND lookup = ? AND revoked_at IS NULL', undef, $account_id, $lookup);
        next if $taken;
        ($id) = eval { $dbh->selectrow_array('INSERT INTO identity.app_passwords (account_id, name, lookup, secret_hash, scopes, device_id) VALUES (?, ?, ?, ?, ?, ?) RETURNING id', undef,
                                             $account_id, $name, $lookup, Hearth::Identity::Password::hash($pw), $scopes, $device_id) };
        last if $id;
        die Hearth::Util::errmsg($@) . "\n" unless ($@ // '') =~ /app_passwords_live_lookup/;
    }
    die "no app password could be made (try again)\n" unless $id;
    my $row = get($s, $account_id, $id);
    _audit($s, $account_id, 'app_password.created', { id => $id + 0, name => $name, scopes => $scopes, (defined $row->{device_uuid} ? (device => $row->{device_name} // $row->{device_uuid}) : ()),
                                                      _ctx(%o) });
    return { row => $row, password => $pw };
}
sub _ctx (%o) { return map { defined $o{$_} && length $o{$_} ? ($_ => $o{$_}) : () } qw(via by client token) }

sub list ($s, $account_id, %o) {
    return () unless ready($s);
    return map { _fix($_) } @{ _dbh($s)->selectall_arrayref('SELECT ' . COLS . ' FROM identity.app_passwords p LEFT JOIN identity.devices d ON d.device_id = p.device_id WHERE p.account_id = ?'
                                                             . ($o{all} ? '' : ' AND p.revoked_at IS NULL') . ' ORDER BY p.revoked_at IS NOT NULL, p.created_at DESC, p.id DESC', { Slice => {} }, $account_id) };
}
sub live_count ($s, $account_id) {
    return 0 unless ready($s);
    my ($n) = _dbh($s)->selectrow_array('SELECT count(*) FROM identity.app_passwords WHERE account_id = ? AND revoked_at IS NULL', undef, $account_id);
    return $n + 0;
}
sub get ($s, $account_id, $id) {
    return undef unless defined $id && !ref $id && $id =~ /^\d{1,18}$/ && ready($s);
    return _fix(_row($s, 'p.account_id = ? AND p.id = ?', $account_id, $id));
}
sub set_name ($s, $account_id, $id, $name, %o) {
    my $n = clean_name($name);
    die "an app password needs a name\n" unless length $n;
    die "the name is at most 100 characters\n" if length($name // '') > 100;
    my $r = get($s, $account_id, $id) or return undef;
    die "that app password is revoked\n" if defined $r->{revoked_at};
    _dbh($s)->do('UPDATE identity.app_passwords SET name = ? WHERE id = ?', undef, $n, $r->{id});
    _audit($s, $account_id, 'app_password.renamed', { id => $r->{id} + 0, from => $r->{name}, to => $n, _ctx(%o) });
    return get($s, $account_id, $id);
}
# the account's stamp moves with a revocation: a daemon that remembers an answer about a credential (the webdav daemon's
# 60 s; Hearth::Identity::Store::touch_access) asks again at once (the review of 2026-12-31, L12)
sub _touch ($dbh, $account_id) { $dbh->do('UPDATE identity.accounts SET updated_at = now() WHERE account_id = ?', undef, $account_id); 1 }
sub revoke ($s, $account_id, $id, %o) {
    my $r = get($s, $account_id, $id) or return undef;
    return $r if defined $r->{revoked_at};
    _dbh($s)->do('UPDATE identity.app_passwords SET revoked_at = now(), revoked_why = ? WHERE id = ? AND revoked_at IS NULL', undef, $o{why} // 'revoked', $r->{id});
    _touch(_dbh($s), $account_id);
    _audit($s, $account_id, 'app_password.revoked', { id => $r->{id} + 0, name => $r->{name}, ($o{why} ? (why => $o{why}) : ()), _ctx(%o) });
    return get($s, $account_id, $id);
}
sub revoke_all ($s, $account_id, %o) {
    my $n = 0;
    for my $r (list($s, $account_id)) { $n++ if revoke($s, $account_id, $r->{id}, %o) }
    return $n;
}

# the device's app passwords go with it (Hearth::Identity::Devices::remove, inside its transaction): revoked, audited, one
# notice each (they fold into one mail with the removal's)
sub revoke_for_device ($dbh, $device) {
    return 0 unless ready($dbh);
    my $rows = $dbh->selectall_arrayref('UPDATE identity.app_passwords SET revoked_at = now(), revoked_why = ? WHERE device_id = ? AND revoked_at IS NULL RETURNING id, account_id, name', { Slice => {} }, 'device removed', $device->{device_id});
    _touch($dbh, $_) for do { my %u = map { $_->{account_id} => 1 } @$rows; keys %u };
    for my $r (@$rows) {
        my $d = { id => $r->{id} + 0, name => $r->{name}, why => 'device removed', device => $device->{name} // $device->{uuid} };
        $dbh->do('INSERT INTO identity.audit (account_id, event, details) VALUES (?, ?, ?::jsonb)', undef, $r->{account_id}, 'app_password.revoked', JSON::PP->new->canonical->encode($d));
        eval { require Hearth::Security::Notice; Hearth::Security::Notice::event($dbh, $r->{account_id}, 'app_password_revoked', name => $r->{name}, why => 'device removed') };
    }
    return scalar @$rows;
}
Hearth::Identity::Devices::on_remove(\&revoke_for_device);

# Is this an app password of the account for the service? The row, or undef. Only text shaped like an app password is looked
# at, and only a live row with the same four first characters costs a hash: a wrong guess at an account without app
# passwords costs nothing here. calendar.<bd> serves calendars and contacts from one server: either scope opens it.
sub check ($s, $account_id, $typed, $service, %o) {
    my $pw = normalize($typed) // return undef;
    my $r = candidate($s, $account_id, $pw, $service) or return undef;
    return undef unless Hearth::Identity::Password::verify($pw, $r->{secret_hash});
    touch($s, $r->{id}, $o{client}, $service);
    return get($s, $account_id, $r->{id});
}
# the one live row whose four first characters these are and whose scopes take the service: { id, secret_hash }, or undef
sub candidate ($s, $account_id, $pw, $service) {
    return undef unless defined $pw && length $pw >= 4 && ready($s);
    my @want = ($service // '') eq 'calendar' ? ('calendar', 'contacts') : ($service // '');
    my $r = _dbh($s)->selectrow_hashref('SELECT id, secret_hash, scopes FROM identity.app_passwords WHERE account_id = ? AND lookup = ? AND revoked_at IS NULL', undef, $account_id, lc substr($pw, 0, 4));
    return undef unless $r;
    my %has = map { $_ => 1 } @{ _fix({ scopes => $r->{scopes} })->{scopes} };
    return undef unless grep { $has{$_} } @want;
    return { id => $r->{id}, secret_hash => $r->{secret_hash} };
}
# the row's last use, at most once a minute
sub touch ($s, $id, $client, $service) {
    return _dbh($s)->do("UPDATE identity.app_passwords SET last_used_at = now(), last_used_addr = ?, last_used_service = ? WHERE id = ? AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')",
                        undef, $client, $service, $id) + 0;
}

sub policy ($s, $account_id) {
    return { required => 0, why => undef, since => undef, until => undef, state => 'off' } unless defined $account_id && ready($s);
    my $r = eval { _dbh($s)->selectrow_hashref('SELECT required, why, since, until, state FROM identity.app_password_state(?)', undef, $account_id) };
    return { required => 0, why => undef, since => undef, until => undef, state => 'off', error => Hearth::Util::errmsg($@) } unless $r;
    $r->{required} = $r->{required} ? 1 : 0;
    return $r;
}
sub main_used ($s, $email, $service, $client = undef) {
    return 0 unless ready($s);
    my ($q) = eval { _dbh($s)->selectrow_array('SELECT identity.app_password_main_used(?, ?, ?)', undef, $email, $service, $client // '') };
    return $q ? 1 : 0;
}
sub set_opt_in ($s, $account_id, $on, %o) {
    die "app passwords are not in the realm's database yet (identity 031): an administrator runs sudo hearth apply on an identity node\n" unless ready($s);
    $on = $on ? 1 : 0;
    my $dbh = _dbh($s);
    my ($was) = $dbh->selectrow_array('SELECT opted_in FROM identity.app_password_policy WHERE account_id = ?', undef, $account_id);
    $dbh->do('INSERT INTO identity.app_password_policy (account_id, opted_in) VALUES (?, ?) ON CONFLICT (account_id) DO UPDATE SET opted_in = EXCLUDED.opted_in, updated_at = now()', undef, $account_id, $on ? 1 : 0);
    _audit($s, $account_id, 'app_password.policy', { opted_in => ($on ? JSON::PP::true : JSON::PP::false), _ctx(%o) }) if ($was ? 1 : 0) != $on;
    return policy($s, $account_id);
}
sub opted_in ($s, $account_id) {
    return 0 unless ready($s);
    my ($v) = _dbh($s)->selectrow_array('SELECT opted_in FROM identity.app_password_policy WHERE account_id = ?', undef, $account_id);
    return $v ? 1 : 0;
}
sub purge ($s) {
    return 0 unless ready($s);
    return _dbh($s)->do('DELETE FROM identity.app_passwords WHERE revoked_at < now() - make_interval(days => ?)', undef, REVOKED_DAYS) + 0;
}

sub row_out ($r) {
    return undef unless $r;
    my $iso = \&Hearth::Util::iso_time;
    return { id => $r->{id} + 0, name => $r->{name}, scopes => [ @{ $r->{scopes} // [] } ],
             device => (defined $r->{device_uuid} ? { uuid => $r->{device_uuid}, name => $r->{device_name} } : undef),
             created_at => $iso->($r->{created_at}), last_used_at => $iso->($r->{last_used_at}), last_used_addr => $r->{last_used_addr}, last_used_service => $r->{last_used_service},
             revoked_at => $iso->($r->{revoked_at}), revoked_why => (defined $r->{revoked_at} ? $r->{revoked_why} : undef) };
}
sub policy_out ($st, %o) {
    my $iso = \&Hearth::Util::iso_time;
    return { state => $st->{state}, required => ($st->{required} ? \1 : \0), why => $st->{why}, since => $iso->($st->{since}), main_password_until => $iso->($st->{until}),
             opted_in => ($o{opted_in} ? \1 : \0) };
}
# the policy in one sentence for a person (the page, hearth-cli, a refusal)
sub policy_words ($st, %o) {
    my $until = defined $st->{until} ? Hearth::Util::iso_time($st->{until}) // "$st->{until}" : undef;
    $until = substr($until, 0, 10) if defined $until;
    my $why = { opted_in => 'you asked for it', second_factor => 'the account has a second factor', realm => 'this realm requires it of every account' }->{ $st->{why} // '' } // '';
    return 'Your main password works for mail, calendars, contacts and files; app passwords work beside it.' if $st->{state} eq 'off';
    return "App passwords are required ($why): your main password stops working for mail, calendars, contacts and files on $until. Make an app password for each program before then." if $st->{state} eq 'grace';
    return "App passwords are required ($why): mail programs, calendar and contact apps and file managers sign in with an app password; your main password no longer works there.";
}

1;
