# The second factor and the admin step-up (docs/login.md "The second factor", docs/api.md "Tokens"): the TOTP arithmetic
# against RFC 6238's vectors and the sealing of the app's key (Hearth::Identity::TOTP); the identity store's functions
# against a fake database that answers the statements they write (enrol, confirm, verify with drift and never twice, the
# recovery codes spent once, the step-up minting the admin token, the throttle's count, the operator's reset); the
# migration's promises; and Hearth::API::Auth's abilities under Test::Mojo over a fake store -- the step-up's answers,
# the 403 with `how`, a wrong code, five wrong codes, personal tokens capped at write, the admin token on an admin ability.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Digest::SHA qw(sha256_hex);
use JSON::PP ();
use Hearth::Identity::TOTP;
use Hearth::Identity::Store;

sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }

# ---- the arithmetic: RFC 6238 appendix B (SHA1, the 20-byte key '12345678901234567890', eight digits), then our six
my $rfc_key = Crypt::Misc::encode_b32r('12345678901234567890');
is $rfc_key, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 'the key as base32, RFC 4648, uppercase, no padding';
for my $v ([ 59, '94287082' ], [ 1111111109, '07081804' ], [ 1111111111, '14050471' ], [ 1234567890, '89005924' ], [ 2000000000, '69279037' ], [ 20000000000, '65353130' ]) {
    is Hearth::Identity::TOTP::code($rfc_key, $v->[0], digits => 8), $v->[1], "RFC 6238 vector at T=$v->[0]";
}
is Hearth::Identity::TOTP::code($rfc_key, 59), '287082', 'six digits: the last six of the eight';
is Hearth::Identity::TOTP::code($rfc_key, 1111111109), '081804', 'with its leading zero kept';
my $secret = Hearth::Identity::TOTP::new_secret();
like $secret, qr/^[A-Z2-7]{32}$/, 'a new key: 160 bits as 32 base32 letters';
isnt Hearth::Identity::TOTP::new_secret(), $secret, 'random';
my $now = 1_800_000_000;
my $code = Hearth::Identity::TOTP::code($secret, $now);
like $code, qr/^\d{6}$/, 'a six-digit code';
is Hearth::Identity::TOTP::verify($secret, $code, $now), int($now / 30), 'verify: the step the code belongs to';
is Hearth::Identity::TOTP::verify($secret, "$code", $now + 29), int($now / 30), 'good for the step\'s thirty seconds';
is Hearth::Identity::TOTP::verify($secret, $code, $now + 30), int($now / 30), 'one step of drift either way (a phone half a minute behind)';
is Hearth::Identity::TOTP::verify($secret, $code, $now - 30), int($now / 30), '... or ahead';
is Hearth::Identity::TOTP::verify($secret, $code, $now + 60), undef, 'two steps: refused';
is Hearth::Identity::TOTP::verify($secret, $code, $now, int($now / 30)), undef, 'a code of a step already accepted: refused (never twice)';
is Hearth::Identity::TOTP::verify($secret, $code, $now, int($now / 30) - 1), int($now / 30), 'a later step than the last accepted: fine';
is Hearth::Identity::TOTP::verify($secret, substr($code, 0, 3) . ' ' . substr($code, 3), $now), int($now / 30), 'spaces as the apps show them are ignored';
is Hearth::Identity::TOTP::verify($secret, '12345', $now), undef, 'five digits: not a code'; is Hearth::Identity::TOTP::verify($secret, '', $now), undef; is Hearth::Identity::TOTP::verify($secret, undef, $now), undef;
is Hearth::Identity::TOTP::verify($secret, sprintf('%06d', ($code + 1) % 1000000), $now), undef, 'a wrong code';
is Hearth::Identity::TOTP::otpauth('JBSWY3DPEHPK3PXP', 'you@example.com', 'example.com'), 'otpauth://totp/example.com:you@example.com?secret=JBSWY3DPEHPK3PXP&issuer=example.com&algorithm=SHA1&digits=6&period=30', 'the otpauth link';
is Hearth::Identity::TOTP::otpauth('JBSWY3DPEHPK3PXP', 'you+tag@example.com', 'my suite.example'), 'otpauth://totp/my%20suite.example:you%2Btag@example.com?secret=JBSWY3DPEHPK3PXP&issuer=my%20suite.example&algorithm=SHA1&digits=6&period=30', 'escaped where it must be';
my $rc = Hearth::Identity::TOTP::recovery_code();
like $rc, qr/^[A-HJ-NP-Z2-9]{5}-[A-HJ-NP-Z2-9]{5}$/, 'a recovery code: two groups of five, no look-alikes';
is Hearth::Identity::TOTP::normalize_recovery(lc(" $rc ") =~ s/-/ /r), $rc =~ s/-//r, 'typed back in any case, with or without the dash';
# sealing: round trip, a fresh nonce each time, the wrong key refused, a mangled blob refused, no key refused
my $sealed = Hearth::Identity::TOTP::seal($secret, 'the login secret');
like $sealed, qr/^v1:[A-Za-z0-9+\/=]+$/, 'sealed: v1 and base64';
is Hearth::Identity::TOTP::unseal($sealed, 'the login secret'), $secret, 'unseals with the same key';
isnt Hearth::Identity::TOTP::seal($secret, 'the login secret'), $sealed, 'a fresh nonce every time';
like exception(sub { Hearth::Identity::TOTP::unseal($sealed, 'another secret') }), qr/does not open with this node's login secret/, 'the wrong key: refused, and the message says what to look at';
like exception(sub { Hearth::Identity::TOTP::unseal($sealed =~ s/.$/ $& eq 'x' ? 'y' : 'x' /er, 'the login secret') }), qr/does not open/, 'a changed byte: refused (one that differs: the blob may already end in x)';
like exception(sub { Hearth::Identity::TOTP::unseal('plain', 'the login secret') }), qr/not in a form this hearthd reads/;
like exception(sub { Hearth::Identity::TOTP::seal($secret, '') }), qr/no login secret to seal/, 'no key: refused plainly';

# ---- the migration: what it promises
{
    my $sql = do { local (@ARGV, $/) = ("$FindBin::Bin/../schema/identity/011_second_factor.sql"); <> };
    like $sql, qr/^-- identity 011:/, 'a comment header like the other migrations';
    like $sql, qr/CREATE TABLE IF NOT EXISTS identity\.second_factors \(/, 'second_factors'; like $sql, qr/kind\s+text\s+NOT NULL CHECK \(kind IN \('totp'\)\)/, 'kind totp';
    like $sql, qr/last_code_at\s+bigint/, 'the step of the last accepted code'; like $sql, qr/PRIMARY KEY \(account_id, kind\)/, 'one factor of a kind per account';
    like $sql, qr/CREATE TABLE IF NOT EXISTS identity\.recovery_codes \(\n\s+code_hash\s+text\s+PRIMARY KEY/, 'recovery codes by hash';
    like $sql, qr/ALTER TABLE identity\.sessions ADD COLUMN IF NOT EXISTS second_factor_at timestamptz/, 'sessions.second_factor_at';
    like $sql, qr/CHECK \(kind IN \('access', 'refresh', 'personal', 'admin'\)\)/, 'the kind admin';
    like $sql, qr/INSERT INTO identity\.audit .*?WHERE kind = 'personal' AND scope = 'admin';\nDELETE FROM identity\.oauth_tokens WHERE kind = 'personal' AND scope = 'admin';/s, 'personal tokens of scope admin: an audit row each, then gone';
    like $sql, qr/ON DELETE CASCADE/, 'cascades from the account';
}

# ---- the store against a fake database: the statements the functions write, with a clock
{
    package FakeDBH;
    sub new ($class) {
        return bless { now => 1_800_000_000, in_tx => 0, sql => [], factors => {}, codes => {}, tokens => {}, audit => [],
                       sessions => { ('s' x 48) => { account_id => 1, expires => 1_900_000_000, sf_at => undef } },
                       accounts => { 1 => { email => 'ann@example.com', display_name => 'Ann', status => 'active', roles => 'admin,user' } } }, $class;
    }
    sub ping ($self) { 1 }
    sub now ($self, @set) { $self->{now} = $set[0] if @set; return $self->{now} }
    sub begin_work ($self) { die "already in a transaction\n" if $self->{in_tx}; $self->{in_tx} = 1; 1 }
    sub commit ($self) { die "commit outside a transaction\n" unless $self->{in_tx}; $self->{in_tx} = 0; $self->{commits}++; 1 }
    sub rollback ($self) { $self->{in_tx} = 0; $self->{rollbacks}++; 1 }
    sub selectrow_array ($self, $sql, $attr = undef, @b) {
        push @{ $self->{sql} }, $sql;
        return (1) if $sql =~ /information_schema\.columns/;
        if ($sql =~ /SELECT secret FROM identity\.second_factors WHERE account_id = \? AND kind = 'totp' AND confirmed_at IS NULL/) { my $f = $self->{factors}{ $b[0] }; return ($f && !defined $f->{confirmed_at}) ? ($f->{secret}) : () }
        if ($sql =~ /SELECT count\(\*\) FROM identity\.recovery_codes WHERE account_id = \? AND used_at IS NULL/) { return (scalar grep { $_->{account_id} == $b[0] && !defined $_->{used_at} } values %{ $self->{codes} }) }
        if ($sql =~ /SELECT count\(\*\) FROM identity\.audit WHERE event = 'second_factor\.failed' AND account_id = \? AND at > now\(\) - make_interval\(mins => \?\)/) {
            return (scalar grep { $_->{event} eq 'second_factor.failed' && ($_->{account_id} // 0) == $b[0] && $_->{at} > $self->{now} - $b[1] * 60 } @{ $self->{audit} });
        }
        die "unexpected selectrow_array: $sql";
    }
    sub selectrow_hashref ($self, $sql, $attr = undef, @b) {
        push @{ $self->{sql} }, $sql;
        if ($sql =~ /SELECT kind, enrolled_at, confirmed_at, last_used_at FROM identity\.second_factors WHERE account_id = \? AND kind = 'totp'/) { my $f = $self->{factors}{ $b[0] } or return undef; return { kind => 'totp', map { $_ => $f->{$_} } qw(enrolled_at confirmed_at last_used_at) } }
        if ($sql =~ /SELECT secret FROM identity\.second_factors WHERE account_id = \? AND kind = 'totp' AND confirmed_at IS NULL/) { my $f = $self->{factors}{ $b[0] }; return ($f && !defined $f->{confirmed_at}) ? { secret => $f->{secret} } : undef }
        if ($sql =~ /SELECT secret, last_code_at FROM identity\.second_factors WHERE account_id = \? AND kind = 'totp' AND confirmed_at IS NOT NULL/) { my $f = $self->{factors}{ $b[0] }; return ($f && defined $f->{confirmed_at}) ? { secret => $f->{secret}, last_code_at => $f->{last_code_at} } : undef }
        # the API's resolver (t/61 has the full one): an admin token here
        if ($sql =~ /WHERE t\.token_hash = \? AND \(\(t\.client_id = \? AND t\.kind IN \('access', 'personal', 'admin'\)\) OR t\.kind = 'app'\) AND t\.expires_at > now\(\)/) {
            my $t = $self->{tokens}{ $b[0] } or return undef; return undef unless $t->{client_id} eq $b[1] && $t->{expires} > $self->{now};
            return undef unless $t->{kind} eq 'personal' || ($self->{sessions}{ $t->{session_id} } && $self->{sessions}{ $t->{session_id} }{expires} > $self->{now});
            my $a = $self->{accounts}{ $t->{account_id} };
            return { token_hash => $b[0], kind => $t->{kind}, scope => $t->{scope}, name => undef, session_id => $t->{session_id}, account_id => $t->{account_id}, expires_at => $t->{expires}, email => $a->{email}, display_name => $a->{display_name}, status => $a->{status}, roles => $a->{roles} };
        }
        die "unexpected selectrow_hashref: $sql";
    }
    sub selectall_arrayref ($self, $sql, $attr = undef, @b) {
        push @{ $self->{sql} }, $sql;
        if ($sql =~ /FROM identity\.audit a LEFT JOIN identity\.accounts acc USING \(account_id\) WHERE .*a\.event = \?.*ORDER BY a\.at DESC, a\.audit_id DESC LIMIT \?/s) {
            my ($email, $email2, $event, $limit) = @b;
            my @r = grep { $_->{event} eq $event && defined $_->{account_id} && lc $self->{accounts}{ $_->{account_id} }{email} eq lc $email } reverse @{ $self->{audit} };
            splice @r, $limit if @r > $limit;
            return [ map { { audit_id => $_->{id}, at => $_->{at}, event => $_->{event}, account_id => $_->{account_id}, details => $_->{details}, email => $self->{accounts}{ $_->{account_id} }{email} } } @r ];
        }
        die "unexpected selectall_arrayref: $sql";
    }
    sub do ($self, $sql, $attr = undef, @b) {
        push @{ $self->{sql} }, $sql;
        if ($sql =~ /^INSERT INTO identity\.second_factors \(account_id, kind, secret, enrolled_at, confirmed_at, last_used_at, last_code_at\) VALUES \(\?, 'totp', \?, now\(\), NULL, NULL, NULL\)\nON CONFLICT \(account_id, kind\) DO UPDATE SET secret = EXCLUDED\.secret, enrolled_at = now\(\), confirmed_at = NULL, last_used_at = NULL, last_code_at = NULL/) {
            die "not in a transaction\n" unless $self->{in_tx};
            $self->{factors}{ $b[0] } = { secret => $b[1], enrolled_at => $self->{now}, confirmed_at => undef, last_used_at => undef, last_code_at => undef }; return 1;
        }
        if ($sql =~ /^DELETE FROM identity\.recovery_codes WHERE account_id = \?/) { my @gone = grep { $self->{codes}{$_}{account_id} == $b[0] } keys %{ $self->{codes} }; delete $self->{codes}{$_} for @gone; return scalar(@gone) || '0E0' }
        if ($sql =~ /^INSERT INTO identity\.recovery_codes \(code_hash, account_id\) VALUES \(\?, \?\)/) { die "duplicate code hash\n" if $self->{codes}{ $b[0] }; $self->{codes}{ $b[0] } = { account_id => $b[1], used_at => undef }; return 1 }
        if ($sql =~ /^UPDATE identity\.second_factors SET confirmed_at = now\(\), last_used_at = now\(\), last_code_at = \? WHERE account_id = \? AND kind = 'totp'/) { my $f = $self->{factors}{ $b[1] } or return '0E0'; @$f{qw(confirmed_at last_used_at last_code_at)} = ($self->{now}, $self->{now}, $b[0]); return 1 }
        if ($sql =~ /^UPDATE identity\.second_factors SET last_used_at = now\(\), last_code_at = \? WHERE account_id = \? AND kind = 'totp' AND \(last_code_at IS NULL OR last_code_at < \?\)/) {
            my $f = $self->{factors}{ $b[1] } or return '0E0'; return '0E0' unless !defined $f->{last_code_at} || $f->{last_code_at} < $b[2]; @$f{qw(last_used_at last_code_at)} = ($self->{now}, $b[0]); return 1;
        }
        if ($sql =~ /^UPDATE identity\.recovery_codes SET used_at = now\(\) WHERE code_hash = \? AND account_id = \? AND used_at IS NULL/) { my $c = $self->{codes}{ $b[0] }; return '0E0' unless $c && $c->{account_id} == $b[1] && !defined $c->{used_at}; $c->{used_at} = $self->{now}; return 1 }
        if ($sql =~ /^DELETE FROM identity\.second_factors WHERE account_id = \?/) { die "not in a transaction\n" unless $self->{in_tx}; return delete $self->{factors}{ $b[0] } ? 1 : '0E0' }
        if ($sql =~ /^UPDATE identity\.sessions SET second_factor_at = NULL WHERE account_id = \?/) { $_->{sf_at} = undef for grep { $_->{account_id} == $b[0] } values %{ $self->{sessions} }; return 1 }
        if ($sql =~ /^UPDATE identity\.sessions SET second_factor_at = now\(\) WHERE session_id = \?/) { die "not in a transaction\n" unless $self->{in_tx}; my $s = $self->{sessions}{ $b[0] } or return '0E0'; $s->{sf_at} = $self->{now}; return 1 }
        if ($sql =~ /^INSERT INTO identity\.oauth_tokens \(token_hash, kind, client_id, session_id, account_id, expires_at, scope\) VALUES \(\?, \?, \?, \?, \?, now\(\) \+ make_interval\(secs => \?\), \?\)/) {
            die "not in a transaction\n" unless $self->{in_tx}; die "no such session $b[3]\n" unless $self->{sessions}{ $b[3] };
            $self->{tokens}{ $b[0] } = { kind => $b[1], client_id => $b[2], session_id => $b[3], account_id => $b[4], expires => $self->{now} + $b[5], scope => $b[6] }; return 1;
        }
        if ($sql =~ /UPDATE identity\.oauth_tokens SET last_used_at = now\(\)/) { return 1 }
        if ($sql =~ /UPDATE identity\.sessions SET last_seen_at = now\(\)/) { return 1 }
        if ($sql =~ /^INSERT INTO identity\.audit \(account_id, event, details\) VALUES \(\?, \?, \?::jsonb\)/) { push @{ $self->{audit} }, { id => scalar @{ $self->{audit} }, at => $self->{now}, account_id => $b[0], event => $b[1], details => $b[2] }; return 1 }
        die "unexpected do: $sql";
    }
}
my $dbh = FakeDBH->new;
my $st = Hearth::Identity::Store->new(dbh => $dbh, key => 'the login secret');
sub last_event { my $e = $dbh->{audit}[-1]; return { account_id => $e->{account_id}, event => $e->{event}, details => JSON::PP->new->decode($e->{details}) } }
is $st->second_factor_of(1), undef, 'nothing enrolled';
is $st->pending_totp(1), undef, 'nothing pending';
is $st->recovery_codes_left(1), 0, 'no codes';
is $st->verify_totp(1, '123456'), 0, 'no app: no code is right'; is $st->spend_recovery_code(1, 'AAAAA-BBBBB'), 0, 'nor a recovery code';
is $st->second_factor_ok(1, '123456'), undef, 'the one door says no';
# enrol
my $e = $st->enrol_totp(1);
is_deeply [ sort keys %$e ], [qw(recovery_codes secret)], 'enrol: the key and the codes';
like $e->{secret}, qr/^[A-Z2-7]{32}$/, 'the key as the app takes it'; is scalar @{ $e->{recovery_codes} }, 10, 'ten codes'; like $_, qr/^[A-HJ-NP-Z2-9]{5}-[A-HJ-NP-Z2-9]{5}$/ for @{ $e->{recovery_codes} };
my $row = $dbh->{factors}{1};
isnt $row->{secret}, $e->{secret}, 'the row holds not the key itself'; like $row->{secret}, qr/^v1:/, 'but the sealed form';
is Hearth::Identity::TOTP::unseal($row->{secret}, 'the login secret'), $e->{secret}, 'which opens with the login secret';
is scalar keys %{ $dbh->{codes} }, 10, 'ten hashes'; ok !(grep { $dbh->{codes}{$_} } map { Hearth::Identity::TOTP::normalize_recovery($_) } @{ $e->{recovery_codes} }), 'none of them the code itself';
is $dbh->{commits}, 1, 'one transaction';
is_deeply $st->second_factor_of(1), { kind => 'totp', enrolled_at => $dbh->now, confirmed_at => undef, last_used_at => undef, confirmed => 0 }, 'pending: enrolled, not confirmed';
is $st->pending_totp(1), $e->{secret}, 'the pending key, for the QR again';
is $st->verify_totp(1, Hearth::Identity::TOTP::code($e->{secret}, $dbh->now), time => $dbh->now), 0, 'a pending app verifies nothing: it counts only once confirmed';
is $st->recovery_codes_left(1), 10, 'the codes are there'; is $st->spend_recovery_code(1, $e->{recovery_codes}[0]), 0, 'but spend nothing before the app is confirmed';
my $e2 = $st->enrol_totp(1);
isnt $e2->{secret}, $e->{secret}, 'enrolling again replaces the pending key'; ok !(grep { $_ eq $e->{recovery_codes}[0] } @{ $e2->{recovery_codes} }), 'and the codes';
is scalar keys %{ $dbh->{codes} }, 10, 'still ten';
# confirm
is $st->confirm_totp(1, '000000'), 0, 'a wrong first code: not confirmed'; ok !defined $dbh->{factors}{1}{confirmed_at};
is $st->confirm_totp(1, Hearth::Identity::TOTP::code($e2->{secret}, $dbh->now), time => $dbh->now, via => 'api'), 1, 'the right one confirms';
is_deeply last_event(), { account_id => 1, event => 'second_factor.enrolled', details => { kind => 'totp', via => 'api' } }, 'audited';
ok $st->second_factor_of(1)->{confirmed}, 'confirmed now'; is $st->pending_totp(1), undef, 'nothing pending';
is $dbh->{factors}{1}{last_code_at}, int($dbh->now / 30), 'the confirming code\'s step is remembered';
is $st->confirm_totp(1, Hearth::Identity::TOTP::code($e2->{secret}, $dbh->now), time => $dbh->now), 0, 'nothing to confirm any more';
like exception(sub { $st->enrol_totp(1) }), qr/^a second factor is enrolled already: turn it off first$/, 'no enrolling over a confirmed app';
# verify: drift, never twice, the row moves
is $st->verify_totp(1, Hearth::Identity::TOTP::code($e2->{secret}, $dbh->now), time => $dbh->now), 0, 'the code that confirmed: spent (same step)';
$dbh->now($dbh->now + 30);
my $c1 = Hearth::Identity::TOTP::code($e2->{secret}, $dbh->now);
is $st->verify_totp(1, $c1, time => $dbh->now), 1, 'the next step\'s code: right'; is $dbh->{factors}{1}{last_code_at}, int($dbh->now / 30), 'the row moved to its step'; is $dbh->{factors}{1}{last_used_at}, $dbh->now;
is $st->verify_totp(1, $c1, time => $dbh->now), 0, 'the same code again: refused';
is $st->verify_totp(1, Hearth::Identity::TOTP::code($e2->{secret}, $dbh->now - 30), time => $dbh->now), 0, 'an earlier step than the last accepted: refused even within the drift';
is $st->verify_totp(1, Hearth::Identity::TOTP::code($e2->{secret}, $dbh->now + 30), time => $dbh->now), 1, 'one step ahead (the phone\'s clock): taken';
is $st->verify_totp(1, 'nonsense'), 0, 'not a code';
is $st->second_factor_ok(1, Hearth::Identity::TOTP::code($e2->{secret}, $dbh->now + 60), time => $dbh->now), undef, 'two steps ahead through the one door: no';
$dbh->now($dbh->now + 120);
is $st->second_factor_ok(1, Hearth::Identity::TOTP::code($e2->{secret}, $dbh->now), time => $dbh->now), 'totp', 'the one door: six digits are the app\'s';
# recovery codes
is $st->recovery_codes_left(1), 10;
is $st->second_factor_ok(1, lc($e2->{recovery_codes}[3]) =~ s/-/ /r, time => $dbh->now, via => 'api'), 'recovery', 'anything else is a recovery code: taken in any case, with or without the dash';
is_deeply last_event(), { account_id => 1, event => 'recovery_code.used', details => { left => 9, via => 'api' } }, 'audited with how many are left';
is $st->recovery_codes_left(1), 9; is $st->spend_recovery_code(1, $e2->{recovery_codes}[3]), 0, 'spent once'; is $st->spend_recovery_code(1, 'AAAAA-AAAAA'), 0, 'an unknown code'; is $st->spend_recovery_code(1, ''), 0, 'nothing';
is $st->spend_recovery_code(1, $e2->{recovery_codes}[4]), 1, 'another one'; is $st->recovery_codes_left(1), 8;
# the step-up: the session's proof and the admin token
is $dbh->{sessions}{ 's' x 48 }{sf_at}, undef, 'the session has not proved it';
my $up = $st->admin_step_up(1, 's' x 48, method => 'totp', via => 'api', client => '203.0.113.9');
is_deeply [ sort keys %$up ], [qw(expires_at expires_in token)], 'the step-up: a token, its life, when it ends';
like $up->{token}, qr/^[A-Za-z0-9]{48}$/, 'the admin token'; is $up->{expires_in}, 3600, 'an hour';
is $dbh->{sessions}{ 's' x 48 }{sf_at}, $dbh->now, 'the session\'s proof is now';
my $trow = $dbh->{tokens}{ sha256_hex($up->{token}) };
is_deeply [ @$trow{qw(kind client_id session_id account_id scope)} ], [ 'admin', 'hearth-api', 's' x 48, 1, 'admin' ], 'the row: kind admin, scope admin, the API\'s client, the same session'; is $trow->{expires}, $dbh->now + 3600;
is_deeply last_event(), { account_id => 1, event => 'admin.step_up', details => { method => 'totp', via => 'api', client => '203.0.113.9', token => 'admin', seconds => 3600 } }, 'audited';
my $me = $st->api_token_resolve($up->{token});
is_deeply [ @$me{qw(kind scope account_id session_id)} ], [ 'admin', 'admin', 1, 's' x 48 ], 'the resolver names it kind admin'; is_deeply $me->{roles}, [qw(admin user)];
$dbh->{sessions}{ 's' x 48 }{sf_at} = undef;
my $page = $st->admin_step_up(1, 's' x 48, token => 0, method => 'recovery', via => 'page');
is $page->{token}, undef, 'the page asks for no token'; is $dbh->{sessions}{ 's' x 48 }{sf_at}, $dbh->now, 'but the proof is set'; is last_event()->{details}{method}, 'recovery'; ok !exists last_event()->{details}{token};
is scalar(grep { $_->{kind} eq 'admin' } values %{ $dbh->{tokens} }), 1, 'no second token minted';
is_deeply [ map { $_->{event} } $st->step_ups('ann@example.com', 5) ], [ 'admin.step_up', 'admin.step_up' ], 'step_ups: the account\'s, newest first';
is scalar($st->step_ups('ann@example.com', 1)), 1, 'limited';
# the throttle's count, over the audit
is $st->second_factor_tries(1), 0, 'no wrong codes yet';
$st->second_factor_failed(1, client => '203.0.113.9', via => 'api') for 1 .. 3;
is $st->second_factor_tries(1), 3, 'three wrong codes'; is_deeply last_event(), { account_id => 1, event => 'second_factor.failed', details => { client => '203.0.113.9', via => 'api' } };
$dbh->now($dbh->now + 601); is $st->second_factor_tries(1, 10), 0, 'aged out after ten minutes';
# the operator's reset, and a person turning it off
is $st->remove_second_factor(1, reset => 1, via => 'cli'), 1, 'reset'; is_deeply last_event(), { account_id => 1, event => 'second_factor.reset', details => { via => 'cli' } }, 'audited as a reset';
is $st->second_factor_of(1), undef, 'gone'; is $st->recovery_codes_left(1), 0, 'the codes with it'; is $dbh->{sessions}{ 's' x 48 }{sf_at}, undef, 'and the sessions\' proofs';
is $st->remove_second_factor(1), 0, 'nothing to remove: 0, no audit row'; is last_event()->{event}, 'second_factor.reset';
my $e3 = $st->enrol_totp(1); $st->confirm_totp(1, Hearth::Identity::TOTP::code($e3->{secret}, $dbh->now), time => $dbh->now, via => 'page');
is $st->remove_second_factor(1, via => 'page'), 1; is_deeply last_event(), { account_id => 1, event => 'second_factor.removed', details => { via => 'page' } }, 'a person turning it off: removed';
# the key: a store without one reads the login secret's file; none there is a plain error
{
    local $ENV{HEARTH_SECRETS_DIR} = '/nonexistent/for/this/test';
    my $bare = Hearth::Identity::Store->new(dbh => $dbh);
    like exception(sub { $bare->enrol_totp(1) }), qr{secret file /nonexistent/for/this/test/login\.secret does not exist}, 'no login secret on the node: the error names the file';
}

# ---- the API: Hearth::API::Auth's abilities over a fake store (the SQL half is above)
SKIP: {
    skip 'Mojolicious is not installed (apt install libmojolicious-perl)', 1 unless eval { require Test::Mojo; 1 };
    $ENV{MOJO_REVERSE_PROXY} = 1; $ENV{MOJO_LOG_LEVEL} = 'fatal';
    require Hearth::API::App; require Mojo::JSON;
    {
        package FakeStore;
        # tokens by their raw value; the factor's key plain; a clock of its own
        sub new ($class) {
            return bless { now => 1_900_000_000, factors => {}, fails => {}, audit => [],
                           accounts => { 1 => { account_id => 1, email => 'ann@example.com', display_name => 'Ann', status => 'active', roles => [qw(admin user)] },
                                         2 => { account_id => 2, email => 'bob@example.com', display_name => 'Bob', status => 'active', roles => ['user'] } },
                           sessions => { s1 => { account_id => 1 }, s2 => { account_id => 2 } },
                           tokens => { ('a' x 48) => { kind => 'access', account_id => 1, session_id => 's1', scope => 'write' },      # ann's sign-in token
                                       ('p' x 48) => { kind => 'personal', account_id => 1, session_id => undef, scope => 'write', name => 'script' },
                                       ('b' x 48) => { kind => 'access', account_id => 2, session_id => 's2', scope => 'write' } } }, $class;   # bob's
        }
        sub count_sessions ($self) { 1 }
        sub _audit ($self, $id, $event, $details) { push @{ $self->{audit} }, { account_id => $id, event => $event, details => { %$details } }; 1 }
        sub api_token_resolve ($self, $raw) { my $t = $self->{tokens}{ $raw // '' } or return undef; return undef if $t->{expires} && $t->{expires} <= $self->{now}; my $a = $self->{accounts}{ $t->{account_id} };
                                              return { %$a, roles => [ @{ $a->{roles} } ], kind => ($t->{kind} eq 'access' ? 'session' : $t->{kind}), scope => $t->{scope}, session_id => $t->{session_id}, name => $t->{name}, expires_at => $t->{expires}, token_hash => Digest::SHA::sha256_hex($raw) } }
        sub second_factor_of ($self, $id) { my $f = $self->{factors}{$id} or return undef; return { kind => 'totp', enrolled_at => 'e', confirmed_at => $f->{confirmed}, last_used_at => undef, confirmed => $f->{confirmed} ? 1 : 0 } }
        sub enrol_totp ($self, $id) { my $cur = $self->{factors}{$id}; die "a second factor is enrolled already: turn it off first\n" if $cur && $cur->{confirmed};
                                      my @codes = map { Hearth::Identity::TOTP::recovery_code() } 1 .. 10; $self->{factors}{$id} = { secret => Hearth::Identity::TOTP::new_secret(), confirmed => 0, last => undef, codes => { map { Hearth::Identity::TOTP::normalize_recovery($_) => 0 } @codes } };
                                      return { secret => $self->{factors}{$id}{secret}, recovery_codes => \@codes } }
        sub confirm_totp ($self, $id, $code, %o) { my $f = $self->{factors}{$id}; return 0 unless $f && !$f->{confirmed}; my $step = Hearth::Identity::TOTP::verify($f->{secret}, $code, $self->{now}) // return 0; @$f{qw(confirmed last)} = (1, $step); $self->_audit($id, 'second_factor.enrolled', { kind => 'totp', %o }); 1 }
        sub verify_totp ($self, $id, $code, %o) { my $f = $self->{factors}{$id}; return 0 unless $f && $f->{confirmed}; my $step = Hearth::Identity::TOTP::verify($f->{secret}, $code, $self->{now}, $f->{last}) // return 0; $f->{last} = $step; 1 }
        sub spend_recovery_code ($self, $id, $code, %o) { my $f = $self->{factors}{$id}; return 0 unless $f && $f->{confirmed}; my $k = Hearth::Identity::TOTP::normalize_recovery($code); return 0 unless exists $f->{codes}{$k} && !$f->{codes}{$k}; $f->{codes}{$k} = 1; $self->_audit($id, 'recovery_code.used', { left => $self->recovery_codes_left($id), %o }); 1 }
        sub recovery_codes_left ($self, $id) { my $f = $self->{factors}{$id} or return 0; return scalar grep { !$_ } values %{ $f->{codes} } }
        sub remove_second_factor ($self, $id, %o) { delete $self->{factors}{$id} or return 0; $self->_audit($id, 'second_factor.removed', { %o }); 1 }
        sub admin_step_up ($self, $id, $sid, %o) { my $raw = 'adm' . Hearth::Util::random_token(45, 'alnum'); $self->{tokens}{$raw} = { kind => 'admin', account_id => $id, session_id => $sid, scope => 'admin', expires => $self->{now} + 3600 }; $self->{sessions}{$sid}{sf_at} = $self->{now};
                                                  $self->_audit($id, 'admin.step_up', { %o }); return { token => $raw, expires_in => 3600, expires_at => $self->{now} + 3600 } }
        sub second_factor_tries ($self, $id, $minutes = 10) { return scalar grep { $_ > $self->{now} - $minutes * 60 } @{ $self->{fails}{$id} // [] } }
        sub second_factor_failed ($self, $id, %o) { push @{ $self->{fails}{$id} }, $self->{now}; $self->_audit($id, 'second_factor.failed', { %o }); 1 }
    }
    require Hearth::Util;
    my $fs = FakeStore->new;
    my $t = Test::Mojo->new('Hearth::API::App');
    $t->app->hearth({ base_domain => 'example.com', features => { api => {}, login => {}, identity => {}, web => {} } });
    $t->app->identity($fs);
    my @warned; $t->app->log->level('warn')->unsubscribe('message')->on(message => sub ($log, $level, @lines) { push @warned, join(' ', @lines) if $level eq 'warn' });
    my $T = Mojo::JSON->true; my $F = Mojo::JSON->false;
    my %from = ('X-Forwarded-For' => '203.0.113.9');
    my $auth = sub ($tok) { return { Authorization => "Bearer $tok", %from } };
    my ($ANN, $PERS, $BOB) = ('a' x 48, 'p' x 48, 'b' x 48);
    my $needed = 'needs the one-hour admin token: POST /auth/admin-token with a code from your authenticator app (or a recovery code), then send that token';
    # the index names the five abilities
    my %idx = map { $_->{id} => $_ } @{ $t->get_ok('/api/v1' => $auth->($ANN))->status_is(200)->tx->res->json->{abilities} };   # the index is behind the token too
    is_deeply [ map { [ @{ $idx{$_} }{qw(method path who scope)} ] } qw(admin-token second-factor enrol-totp confirm-totp remove-totp) ],
        [ [ 'POST', '/api/v1/auth/admin-token', 'signed-in', 'write' ], [ 'GET', '/api/v1/auth/second-factor', 'signed-in', 'write' ], [ 'POST', '/api/v1/auth/second-factor/totp', 'signed-in', 'write' ],
          [ 'POST', '/api/v1/auth/second-factor/totp/confirm', 'signed-in', 'write' ], [ 'DELETE', '/api/v1/auth/second-factor/totp', 'signed-in', 'write' ] ], 'the five abilities: method, path, who, scope';
    # an admin ability: ann's sign-in token is told where to get the admin token; bob lacks the role
    $t->app->ability(id => 'admin-probe', title => 'Probe', method => 'GET', path => '/test/admin', who => 'admin', summary => 'A probe.', response => '{}', handler => sub ($c) { $c->render(json => { by => $c->api_current->{email}, kind => $c->api_current->{kind} }) });
    $t->get_ok('/api/v1/test/admin' => $auth->($ANN))->status_is(403)->json_is('/error', $needed)->json_is('/how', '/auth/admin-token', 'an administrator\'s sign-in token: not enough, and how says where');
    $t->get_ok('/api/v1/test/admin' => $auth->($PERS))->status_is(403)->json_is('/error', $needed, 'her personal token: the same');
    $t->get_ok('/api/v1/test/admin' => $auth->($BOB))->status_is(403)->json_is('/error', 'needs the admin role', 'a plain account: the role first');
    # the step-up without a factor: 403 and how
    $t->get_ok('/api/v1/auth/second-factor' => $auth->($ANN))->status_is(200)->json_is('/required', $T)->json_is('/enrolled', [])->json_is('/pending', $F)->json_is('/recovery_codes_left', 0, 'an administrator: required, nothing enrolled');
    $t->get_ok('/api/v1/auth/second-factor' => $auth->($BOB))->status_is(200)->json_is('/required', $F, 'a plain account: not required');
    $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => { code => '123456' })->status_is(403)
      ->json_is('/error', 'an administrator needs a second factor: enrol one on the account page (or POST /auth/second-factor/totp)')->json_is('/how', '/auth/second-factor', 'no factor: 403 with how');
    $t->post_ok('/api/v1/auth/admin-token' => $auth->($BOB) => json => { code => '123456' })->status_is(403)->json_is('/error', 'needs the admin role', 'a plain account cannot step up');
    $t->post_ok('/api/v1/auth/admin-token' => $auth->($PERS) => json => { code => '123456' })->status_is(400)->json_is('/error', 'the step-up starts from a sign-in token: a personal or an app\'s token cannot become an admin token');
    # personal tokens cap at write
    { package FakeStore; sub create_personal_token ($self, $id, %o) { die "not reached\n" } }
    $t->post_ok('/api/v1/auth/tokens' => $auth->($ANN) => json => { name => 'ops', scope => 'admin' })->status_is(400)->json_is('/error', 'admin abilities run on a one-hour admin token from /auth/admin-token, never on a personal token', 'scope admin: 400');
    # enrol: the key, the otpauth link, the codes -- once
    $t->post_ok('/api/v1/auth/second-factor/totp/confirm' => $auth->($ANN) => json => { code => '123456' })->status_is(400)->json_is('/error', 'nothing to confirm: enrol first (POST /auth/second-factor/totp)');
    my $en = $t->post_ok('/api/v1/auth/second-factor/totp' => $auth->($ANN))->status_is(200)->tx->res->json;
    is_deeply [ sort keys %$en ], [qw(confirm otpauth recovery_codes secret)], 'enrol: the key, the link, the codes, where to confirm';
    like $en->{secret}, qr/^[A-Z2-7]{32}$/; is $en->{otpauth}, "otpauth://totp/example.com:ann\@example.com?secret=$en->{secret}&issuer=example.com&algorithm=SHA1&digits=6&period=30", 'the otpauth link names the suite and the account';
    is scalar @{ $en->{recovery_codes} }, 10; is $en->{confirm}, '/auth/second-factor/totp/confirm';
    $t->get_ok('/api/v1/auth/second-factor' => $auth->($ANN))->json_is('/enrolled', [])->json_is('/pending', $T)->json_is('/recovery_codes_left', 0, 'pending: not enrolled yet, no codes count');
    $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => { code => Hearth::Identity::TOTP::code($en->{secret}, $fs->{now}) })->status_is(403)->json_is('/how', '/auth/second-factor', 'a pending app does not step up');
    # confirm: wrong, then right
    $t->post_ok('/api/v1/auth/second-factor/totp/confirm' => $auth->($ANN) => json => {})->status_is(400)->json_is('/error', 'code is required: the six digits the app shows');
    $t->post_ok('/api/v1/auth/second-factor/totp/confirm' => $auth->($ANN) => json => { code => '000000' })->status_is(401)->json_is('/error', 'that code is not right');
    is_deeply $fs->{audit}[-1], { account_id => 1, event => 'second_factor.failed', details => { client => '203.0.113.9', via => 'api' } }, 'the wrong code audited, with the client';
    is $warned[-1], 'second-factor code wrong for ann@example.com from 203.0.113.9', 'and one journal line';
    $t->post_ok('/api/v1/auth/second-factor/totp/confirm' => $auth->($ANN) => json => { code => Hearth::Identity::TOTP::code($en->{secret}, $fs->{now}) })->status_is(200)->json_is('/enrolled', $T);
    is_deeply $fs->{audit}[-1], { account_id => 1, event => 'second_factor.enrolled', details => { kind => 'totp', via => 'api' } };
    $t->get_ok('/api/v1/auth/second-factor' => $auth->($ANN))->json_is('/enrolled', ['totp'])->json_is('/pending', $F)->json_is('/recovery_codes_left', 10, 'enrolled, ten codes');
    $t->post_ok('/api/v1/auth/second-factor/totp' => $auth->($ANN))->status_is(409)->json_is('/error', 'a second factor is enrolled already: turn it off first (DELETE /auth/second-factor/totp with a current code)', 'no enrolling over it');
    # the step-up: a wrong code, the throttle, the right code, the token
    $fs->{fails} = {}; $fs->{now} += 60;
    $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => {})->status_is(400)->json_is('/error', 'code (from the authenticator app) or recovery_code is required');
    $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => { code => '000000' })->status_is(401)->json_is('/error', 'that code is not right')->header_is('Cache-Control', 'no-store');
    is scalar(grep { $_->{event} eq 'second_factor.failed' } @{ $fs->{audit} }), 2, 'counted';
    $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => { code => '000000' })->status_is(401) for 1 .. 4;
    $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => { code => Hearth::Identity::TOTP::code($en->{secret}, $fs->{now}) })->status_is(429)->header_is('Retry-After', 600)
      ->json_is('/error', 'too many wrong codes for this account; wait ten minutes', 'the sixth try: refused before the code is looked at, right or not');
    is $warned[-1], 'second-factor code refused for ann@example.com from 203.0.113.9: too many wrong codes', 'the throttle\'s journal line';
    $fs->{now} += 601;
    my $up = $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => { code => Hearth::Identity::TOTP::code($en->{secret}, $fs->{now}) })->status_is(200)->json_is('/expires_in', 3600)->json_is('/scope', 'admin')->json_is('/token_type', 'Bearer')->tx->res->json;
    is_deeply [ sort keys %$up ], [qw(expires_at expires_in scope token token_type)], 'the step-up\'s answer';
    like $up->{token}, qr/^[A-Za-z0-9]{48}$/, 'the admin token'; like $up->{expires_at}, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'ISO';
    is_deeply $fs->{audit}[-1], { account_id => 1, event => 'admin.step_up', details => { method => 'totp', via => 'api', client => '203.0.113.9' } }, 'audited';
    is $fs->{sessions}{s1}{sf_at}, $fs->{now}, 'the session proved it';
    $t->get_ok('/api/v1/test/admin' => $auth->($up->{token}))->status_is(200)->json_is('/by', 'ann@example.com')->json_is('/kind', 'admin', 'the admin token runs the admin ability');
    $t->get_ok('/api/v1/auth/introspect' => $auth->($up->{token}))->status_is(200)->json_is('/kind', 'admin')->json_is('/scope', 'admin')->json_like('/expires_at', qr/^\d{4}-\d\d-\d\dT/, 'introspect: kind admin, the hour');
    $t->get_ok('/api/v1/test/admin' => $auth->($ANN))->status_is(403, 'the sign-in token stays what it was');
    $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => { code => Hearth::Identity::TOTP::code($en->{secret}, $fs->{now}) })->status_is(401, 'the same code again: refused');
    # a recovery code steps up too, once
    my ($rc1, $rc2) = @{ $en->{recovery_codes} };
    $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => { recovery_code => lc $rc1 })->status_is(200)->json_is('/scope', 'admin', 'a recovery code, in any case');
    is $fs->{audit}[-1]{details}{method}, 'recovery'; is $fs->{audit}[-2]{event}, 'recovery_code.used'; is $fs->{audit}[-2]{details}{left}, 9;
    $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => { recovery_code => $rc1 })->status_is(401, 'spent');
    $t->get_ok('/api/v1/auth/second-factor' => $auth->($ANN))->json_is('/recovery_codes_left', 9);
    # the admin token expires with its hour
    $fs->{now} += 3601;
    $t->get_ok('/api/v1/test/admin' => $auth->($up->{token}))->status_is(401, 'an hour on: the admin token is dead');
    # turn it off: a code is needed unless the admin token is sent; the codes go with it
    $t->delete_ok('/api/v1/auth/second-factor/totp' => $auth->($BOB))->status_is(404)->json_is('/error', 'no second factor is enrolled');
    $t->delete_ok('/api/v1/auth/second-factor/totp' => $auth->($ANN) => json => {})->status_is(400)->json_is('/error', 'code (from the authenticator app) or recovery_code is required');
    $t->delete_ok('/api/v1/auth/second-factor/totp' => $auth->($ANN) => json => { code => '000000' })->status_is(401)->json_is('/error', 'that code is not right');
    $t->delete_ok('/api/v1/auth/second-factor/totp' => $auth->($PERS) => json => { recovery_code => $rc2 })->status_is(200)->json_is('/enrolled', $F, 'a write token with a recovery code turns it off');
    is_deeply $fs->{audit}[-1], { account_id => 1, event => 'second_factor.removed', details => { via => 'api', token => 'script' } }, 'audited, naming the personal token';
    $t->get_ok('/api/v1/auth/second-factor' => $auth->($ANN))->json_is('/enrolled', [])->json_is('/recovery_codes_left', 0);
    $t->get_ok('/api/v1/test/admin' => $auth->($ANN))->status_is(403)->json_is('/error', $needed);
    # ... and with the admin token alone
    my $en2 = $t->post_ok('/api/v1/auth/second-factor/totp' => $auth->($ANN))->status_is(200)->tx->res->json;
    $t->post_ok('/api/v1/auth/second-factor/totp/confirm' => $auth->($ANN) => json => { code => Hearth::Identity::TOTP::code($en2->{secret}, $fs->{now}) })->status_is(200);
    $fs->{now} += 30;
    my $up2 = $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => { code => Hearth::Identity::TOTP::code($en2->{secret}, $fs->{now}) })->status_is(200)->tx->res->json;
    $t->delete_ok('/api/v1/auth/second-factor/totp' => $auth->($up2->{token}))->status_is(200)->json_is('/enrolled', $F, 'the admin token needs no code');
    # a suite that switched the factor off: the admin token on the sign-in token alone
    {
        local $t->app->hearth->{features}{login}{admin_second_factor} = 'false';
        my $up3 = $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => {})->status_is(200)->json_is('/scope', 'admin', 'switched off: minted with no code')->tx->res->json;
        is $fs->{audit}[-1]{details}{method}, 'none', 'audited as such';
        $t->get_ok('/api/v1/test/admin' => $auth->($up3->{token}))->status_is(200);
        $t->get_ok('/api/v1/auth/second-factor' => $auth->($ANN))->json_is('/required', $F, 'and not required');
        $t->post_ok('/api/v1/auth/admin-token' => $auth->($BOB) => json => {})->status_is(403)->json_is('/error', 'needs the admin role', 'the role still');
    }
}

done_testing;
