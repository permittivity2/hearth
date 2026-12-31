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
                       accounts => { 1 => { email => 'ann@example.com', display_name => 'Ann', status => 'active', roles => 'admin,user' } },
                       # identity 013: the mail factor rows, the challenges, the trusted browsers, the one-time links (identity.tokens)
                       mail => {}, challenges => {}, ncid => 0, browsers => {}, links => {} }, $class;
    }
    # a challenge row as the store's column list reads it (the computed columns included)
    sub _challenge_row ($self, $c) {
        return { challenge_id => $c->{id}, account_id => $c->{account_id}, kind => $c->{kind}, session_id => $c->{session_id}, client => $c->{client}, user_agent => $c->{user_agent}, next_path => $c->{next_path},
                 sent_to => $c->{sent_to}, tries => $c->{tries}, approved_via => $c->{approved_via}, created_epoch => $c->{created}, expires_epoch => $c->{expires}, sent_epoch => $c->{sent},
                 approved => (defined $c->{approved} ? 1 : 0), refused => (defined $c->{refused} ? 1 : 0), used => (defined $c->{used} ? 1 : 0), sent => (defined $c->{code_hash} ? 1 : 0), alive => ($c->{expires} > $self->{now} ? 1 : 0),
                 expires_in => ($c->{expires} > $self->{now} ? $c->{expires} - $self->{now} : 0) };
    }
    sub _browser_row ($self, $h, $b) { return { id => substr($h, 0, 12), token_hash => $h, account_id => $b->{account_id}, name => $b->{name}, client => $b->{client}, user_agent => $b->{user_agent}, created_at => $b->{created}, last_seen_at => $b->{last_seen}, expires_at => $b->{expires} } }
    sub ping ($self) { 1 }
    sub now ($self, @set) { $self->{now} = $set[0] if @set; return $self->{now} }
    sub begin_work ($self) { die "already in a transaction\n" if $self->{in_tx}; $self->{in_tx} = 1; 1 }
    sub commit ($self) { die "commit outside a transaction\n" unless $self->{in_tx}; $self->{in_tx} = 0; $self->{commits}++; 1 }
    sub rollback ($self) { $self->{in_tx} = 0; $self->{rollbacks}++; 1 }
    sub selectrow_array ($self, $sql, $attr = undef, @b) {
        push @{ $self->{sql} }, $sql;
        return (1) if $sql =~ /information_schema\.columns/;
        return () if $sql =~ /^SELECT value FROM identity\.settings WHERE name = \?/;   # the realm's settings (identity 019): none set, the defaults
        if ($sql =~ /SELECT secret FROM identity\.second_factors WHERE account_id = \? AND kind = 'totp' AND confirmed_at IS NULL/) { my $f = $self->{factors}{ $b[0] }; return ($f && !defined $f->{confirmed_at}) ? ($f->{secret}) : () }
        if ($sql =~ /SELECT count\(\*\) FROM identity\.recovery_codes WHERE account_id = \? AND used_at IS NULL/) { return (scalar grep { $_->{account_id} == $b[0] && !defined $_->{used_at} } values %{ $self->{codes} }) }
        if ($sql =~ /SELECT count\(\*\) FROM identity\.audit WHERE event = 'second_factor\.failed' AND account_id = \? AND at > now\(\) - make_interval\(mins => \?\)/) {
            return (scalar grep { $_->{event} eq 'second_factor.failed' && ($_->{account_id} // 0) == $b[0] && $_->{at} > $self->{now} - $b[1] * 60 } @{ $self->{audit} });
        }
        # identity 013
        if ($sql =~ /SELECT lower\(email\) FROM identity\.accounts WHERE account_id = \?/) { my $a = $self->{accounts}{ $b[0] }; return $a ? (lc $a->{email}) : () }
        if ($sql =~ /^INSERT INTO identity\.second_factor_challenges \(account_id, kind, attempt_hash, session_id, client, user_agent, next_path, expires_at\)\nVALUES \(\?, \?, \?, \?, \?, \?, \?, now\(\) \+ make_interval\(mins => \?\)\) RETURNING challenge_id/) {
            my $id = ++$self->{ncid};
            $self->{challenges}{$id} = { id => $id, account_id => $b[0], kind => $b[1], attempt_hash => $b[2], session_id => $b[3], client => $b[4], user_agent => $b[5], next_path => $b[6], created => $self->{now}, expires => $self->{now} + $b[7] * 60, tries => 0 };
            return ($id);
        }
        if ($sql =~ /SELECT count\(\*\) FROM identity\.audit WHERE event = 'second_factor\.mailed' AND account_id = \? AND at > now\(\) - make_interval\(mins => \?\)/) {
            return (scalar grep { $_->{event} eq 'second_factor.mailed' && ($_->{account_id} // 0) == $b[0] && $_->{at} > $self->{now} - $b[1] * 60 } @{ $self->{audit} });
        }
        if ($sql =~ /SELECT ceil\(\? - extract\(epoch FROM now\(\) - max\(at\)\)\)::int FROM identity\.audit WHERE event = 'second_factor\.mailed' AND account_id = \? AND at > now\(\) - make_interval\(secs => \?\)/) {
            my ($last) = sort { $b <=> $a } map { $_->{at} } grep { $_->{event} eq 'second_factor.mailed' && ($_->{account_id} // 0) == $b[1] && $_->{at} > $self->{now} - $b[2] } @{ $self->{audit} };
            return defined $last ? (int($b[0] - ($self->{now} - $last) + 0.999)) : (undef);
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
        # identity 013
        if ($sql =~ /^SELECT recovery_email(, recovery_email_confirmed_at)?(, \(recovery_email_confirmed_at <= now\(\) - make_interval\(days => 7\)\) AS settled)? FROM identity\.accounts WHERE account_id = \?/) { my $a = $self->{accounts}{ $b[0] } or return undef; return { recovery_email => $a->{recovery_email}, recovery_email_confirmed_at => $a->{recovery_confirmed}, ($2 ? (settled => (defined $a->{recovery_confirmed} && $a->{recovery_confirmed} <= $self->{now} - 7 * 86400 ? 1 : 0)) : ()) } }
        if ($sql =~ /FROM identity\.second_factor_challenges WHERE attempt_hash = \?/) { my ($c) = grep { ($_->{attempt_hash} // '') eq $b[0] } values %{ $self->{challenges} }; return $c ? $self->_challenge_row($c) : undef }
        if ($sql =~ /FROM identity\.second_factor_challenges WHERE session_id = \? AND used_at IS NULL ORDER BY created_at DESC LIMIT 1/) { my ($c) = sort { $b->{id} <=> $a->{id} } grep { ($_->{session_id} // '') eq $b[0] && !defined $_->{used} } values %{ $self->{challenges} }; return $c ? $self->_challenge_row($c) : undef }
        if ($sql =~ /FROM identity\.second_factor_challenges WHERE link_hash = \?/) { my ($c) = grep { ($_->{link_hash} // '') eq $b[0] } values %{ $self->{challenges} }; return $c ? $self->_challenge_row($c) : undef }
        if ($sql =~ /FROM identity\.second_factor_challenges WHERE challenge_id = \?/) { my $c = $self->{challenges}{ $b[0] }; return $c ? $self->_challenge_row($c) : undef }
        if ($sql =~ /^UPDATE identity\.second_factor_challenges SET approved_at = now\(\), approved_via = 'link', link_hash = NULL, expires_at = greatest\(expires_at, now\(\) \+ interval '3 minutes'\)\n WHERE link_hash = \? AND approved_at IS NULL AND refused_at IS NULL AND used_at IS NULL AND expires_at > now\(\) RETURNING challenge_id, account_id, kind, client/) {
            my ($c) = grep { ($_->{link_hash} // '') eq $b[0] && !defined $_->{approved} && !defined $_->{refused} && !defined $_->{used} && $_->{expires} > $self->{now} } values %{ $self->{challenges} } or return undef;
            @$c{qw(approved approved_via link_hash)} = ($self->{now}, 'link', undef); $c->{expires} = $self->{now} + 180 if $c->{expires} < $self->{now} + 180;
            return { challenge_id => $c->{id}, account_id => $c->{account_id}, kind => $c->{kind}, client => $c->{client} };
        }
        if ($sql =~ /^UPDATE identity\.second_factor_challenges SET refused_at = now\(\), link_hash = NULL WHERE link_hash = \? AND refused_at IS NULL AND used_at IS NULL RETURNING challenge_id, account_id, kind, client/) {
            my ($c) = grep { ($_->{link_hash} // '') eq $b[0] && !defined $_->{refused} && !defined $_->{used} } values %{ $self->{challenges} } or return undef;
            @$c{qw(refused link_hash)} = ($self->{now}, undef);
            return { challenge_id => $c->{id}, account_id => $c->{account_id}, kind => $c->{kind}, client => $c->{client} };
        }
        if ($sql =~ /FROM identity\.trusted_browsers WHERE token_hash = \? AND account_id = \? AND expires_at > now\(\)/) { my $br = $self->{browsers}{ $b[0] }; return ($br && $br->{account_id} == $b[1] && $br->{expires} > $self->{now}) ? $self->_browser_row($b[0], $br) : undef }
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
        # identity 013
        if ($sql =~ /^SELECT kind, secret, enrolled_at, confirmed_at, last_used_at FROM identity\.second_factors WHERE account_id = \? ORDER BY kind/) {
            my @r;
            if (my $m = $self->{mail}{ $b[0] }) { push @r, { kind => 'mail', secret => $m->{address}, enrolled_at => $m->{enrolled_at}, confirmed_at => $m->{enrolled_at}, last_used_at => $m->{last_used_at} } }
            if (my $f = $self->{factors}{ $b[0] }) { push @r, { kind => 'totp', secret => $f->{secret}, enrolled_at => $f->{enrolled_at}, confirmed_at => $f->{confirmed_at}, last_used_at => $f->{last_used_at} } }
            return \@r;
        }
        if ($sql =~ /FROM identity\.trusted_browsers WHERE account_id = \? AND expires_at > now\(\) ORDER BY last_seen_at DESC, token_hash/) {
            return [ map { $self->_browser_row($_, $self->{browsers}{$_}) } sort { $self->{browsers}{$b}{last_seen} <=> $self->{browsers}{$a}{last_seen} || $a cmp $b } grep { $self->{browsers}{$_}{account_id} == $b[0] && $self->{browsers}{$_}{expires} > $self->{now} } keys %{ $self->{browsers} } ];
        }
        # identity 014: the administrators not marked yet (the login's apply)
        if ($sql =~ /^SELECT a\.account_id, a\.email FROM identity\.accounts a\n WHERE NOT a\.second_factor_required AND a\.status <> 'deleted'\n   AND EXISTS \(SELECT 1 FROM identity\.account_roles r WHERE r\.account_id = a\.account_id AND r\.role = 'admin'\)\n ORDER BY lower\(a\.email\)/) {
            return [ map { { account_id => $_, email => $self->{accounts}{$_}{email} } } sort { lc $self->{accounts}{$a}{email} cmp lc $self->{accounts}{$b}{email} } grep { my $a = $self->{accounts}{$_}; !$a->{required} && ($a->{status} // 'active') ne 'deleted' && grep { $_ eq 'admin' } split /,/, ($a->{roles} // '') } keys %{ $self->{accounts} } ];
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
        if ($sql =~ /^DELETE FROM identity\.second_factors WHERE account_id = \?$/) { die "not in a transaction\n" unless $self->{in_tx}; my $n = (delete $self->{factors}{ $b[0] } ? 1 : 0) + (delete $self->{mail}{ $b[0] } ? 1 : 0); return $n || '0E0' }
        if ($sql =~ /^UPDATE identity\.sessions SET second_factor_at = NULL WHERE account_id = \?/) { $_->{sf_at} = undef for grep { $_->{account_id} == $b[0] } values %{ $self->{sessions} }; return 1 }
        if ($sql =~ /^UPDATE identity\.sessions SET second_factor_at = now\(\)(?:, second_factor_until = now\(\) \+ make_interval\(secs => \d+\))? WHERE session_id (?:= \?|IN \(\?, \?\))/) { die "not in a transaction\n" unless $self->{in_tx}; my ($sid) = grep { defined && $self->{sessions}{$_} } @b; my $s = defined $sid ? $self->{sessions}{$sid} : undef or return '0E0'; $s->{sf_at} = $self->{now}; return 1 }
        if ($sql =~ /^INSERT INTO identity\.oauth_tokens \(token_hash, kind, client_id, session_id, account_id, expires_at, scope\) VALUES \(\?, \?, \?, \?, \?, now\(\) \+ make_interval\(secs => \?\), \?\)/) {
            die "not in a transaction\n" unless $self->{in_tx}; die "no such session $b[3]\n" unless $self->{sessions}{ $b[3] };
            $self->{tokens}{ $b[0] } = { kind => $b[1], client_id => $b[2], session_id => $b[3], account_id => $b[4], expires => $self->{now} + $b[5], scope => $b[6] }; return 1;
        }
        if ($sql =~ /UPDATE identity\.oauth_tokens SET last_used_at = now\(\)/) { return 1 }
        if ($sql =~ /UPDATE identity\.sessions SET last_seen_at = now\(\)/) { return 1 }
        if ($sql =~ /^INSERT INTO identity\.audit \(account_id, event, details\) VALUES \(\?, \?, \?::jsonb\)/) { push @{ $self->{audit} }, { id => scalar @{ $self->{audit} }, at => $self->{now}, account_id => $b[0], event => $b[1], details => $b[2] }; return 1 }
        # identity 013: the recovery address and its confirmation, the one-time links, the mail factor, the challenges, the trusted browsers
        if ($sql =~ /^UPDATE identity\.accounts SET recovery_email = \?, updated_at = now\(\) WHERE account_id = \?/) { $self->{accounts}{ $b[1] }{recovery_email} = $b[0]; return 1 }
        if ($sql =~ /^UPDATE identity\.accounts SET recovery_email_confirmed_at = NULL WHERE account_id = \?/) { delete $self->{accounts}{ $b[0] }{recovery_confirmed}; return 1 }
        if ($sql =~ /^UPDATE identity\.accounts SET recovery_email_confirmed_at = now\(\), updated_at = now\(\) WHERE account_id = \? AND recovery_email IS NOT NULL/) { my $a = $self->{accounts}{ $b[0] }; return '0E0' unless defined $a->{recovery_email}; $a->{recovery_confirmed} = $self->{now}; return 1 }
        if ($sql =~ /^UPDATE identity\.accounts SET second_factor_required = \?, updated_at = now\(\) WHERE account_id = \?/) { $self->{accounts}{ $b[1] }{required} = $b[0]; return 1 }
        # identity 014: the mark with its clock (set once, kept while on, cleared when off), the admin role's mark (only where off), the enrolment-only session
        if ($sql =~ /^UPDATE identity\.accounts SET second_factor_required = true, second_factor_required_since = coalesce\(CASE WHEN second_factor_required THEN second_factor_required_since END, now\(\)\), updated_at = now\(\) WHERE account_id = \?/) {
            my $a = $self->{accounts}{ $b[0] } or return '0E0'; $a->{since} = $self->{now} unless $a->{required}; $a->{required} = 1; return 1;
        }
        if ($sql =~ /^UPDATE identity\.accounts SET second_factor_required = false, second_factor_required_since = NULL, updated_at = now\(\) WHERE account_id = \?/) { my $a = $self->{accounts}{ $b[0] } or return '0E0'; @$a{qw(required since)} = (0, undef); return 1 }
        if ($sql =~ /^UPDATE identity\.accounts SET second_factor_required = true, second_factor_required_since = now\(\), updated_at = now\(\) WHERE account_id = \? AND NOT second_factor_required/) {
            my $a = $self->{accounts}{ $b[0] } or return '0E0'; return '0E0' if $a->{required}; @$a{qw(required since)} = (1, $self->{now}); return 1;
        }
        if ($sql =~ /^INSERT INTO identity\.account_roles \(account_id, role\) VALUES \(\?, \?\) ON CONFLICT DO NOTHING/) { my $a = $self->{accounts}{ $b[0] } or die "no account $b[0]\n"; my %r = map { $_ => 1 } split /,/, ($a->{roles} // ''); $r{ $b[1] } = 1; $a->{roles} = join(',', sort keys %r); return 1 }
        if ($sql =~ /^DELETE FROM identity\.account_roles WHERE account_id = \? AND role = \?/) { my $a = $self->{accounts}{ $b[0] } or return '0E0'; $a->{roles} = join(',', grep { $_ ne $b[1] } split /,/, ($a->{roles} // '')); return 1 }
        if ($sql =~ /^UPDATE identity\.sessions SET enrol_only = false WHERE session_id IN \(\?, \?\) AND enrol_only/) { my ($sid) = grep { $self->{sessions}{$_} } @b[0, 1]; my $s = defined $sid ? $self->{sessions}{$sid} : undef or return '0E0'; return '0E0' unless $s->{enrol_only}; $s->{enrol_only} = 0; return 1 }
        if ($sql =~ /^INSERT INTO identity\.sessions \(session_id, account_id, expires_at, client(, via, user_agent)?(, enrol_only)?\) VALUES/) {
            $self->{sessions}{ $b[0] } = { account_id => $b[1], expires => $self->{now} + $b[2] * 86400, sf_at => undef, client => $b[3], enrol_only => ($2 ? 1 : 0) }; return 1;
        }
        if ($sql =~ /^UPDATE identity\.tokens SET used_at = now\(\) WHERE account_id = \? AND kind = (\?|'confirm') AND used_at IS NULL/) { my $kind = $1 eq '?' ? $b[1] : 'confirm'; $_->{used} = $self->{now} for grep { $_->{account_id} == $b[0] && $_->{kind} eq $kind && !defined $_->{used} } values %{ $self->{links} }; return 1 }
        if ($sql =~ /^INSERT INTO identity\.tokens \(token_hash, account_id, kind, expires_at\) VALUES \(\?, \?, \?, now\(\) \+ make_interval\(hours => \?\)\)/) { die "a link's kind is reset, invite or confirm\n" unless $b[2] =~ /^(?:reset|invite|confirm)$/; $self->{links}{ $b[0] } = { account_id => $b[1], kind => $b[2], expires => $self->{now} + $b[3] * 3600 }; return 1 }
        if ($sql =~ /^INSERT INTO identity\.second_factors \(account_id, kind, secret, enrolled_at, confirmed_at, last_used_at, last_code_at\) VALUES \(\?, 'mail', \?, now\(\), now\(\), NULL, NULL\)\nON CONFLICT \(account_id, kind\) DO UPDATE SET secret = EXCLUDED\.secret, enrolled_at = now\(\), confirmed_at = now\(\), last_used_at = NULL, last_code_at = NULL/) {
            $self->{mail}{ $b[0] } = { address => $b[1], enrolled_at => $self->{now} }; return 1;
        }
        if ($sql =~ /^DELETE FROM identity\.second_factors WHERE account_id = \? AND kind = 'mail'/) { return delete $self->{mail}{ $b[0] } ? 1 : '0E0' }
        if ($sql =~ /^DELETE FROM identity\.second_factors WHERE account_id = \? AND kind = 'totp'/) { die "not in a transaction\n" unless $self->{in_tx}; return delete $self->{factors}{ $b[0] } ? 1 : '0E0' }
        if ($sql =~ /^DELETE FROM identity\.second_factor_challenges WHERE session_id = \? AND used_at IS NULL/) { my @g = grep { ($self->{challenges}{$_}{session_id} // '') eq $b[0] && !defined $self->{challenges}{$_}{used} } keys %{ $self->{challenges} }; delete $self->{challenges}{$_} for @g; return scalar(@g) || '0E0' }
        if ($sql =~ /^DELETE FROM identity\.second_factor_challenges WHERE challenge_id = \?/) { return delete $self->{challenges}{ $b[0] } ? 1 : '0E0' }
        if ($sql =~ /^DELETE FROM identity\.second_factor_challenges WHERE account_id = \?/) { my @g = grep { $self->{challenges}{$_}{account_id} == $b[0] } keys %{ $self->{challenges} }; delete $self->{challenges}{$_} for @g; return scalar(@g) || '0E0' }
        if ($sql =~ /^UPDATE identity\.second_factor_challenges SET code_hash = \?, link_hash = \?, sent_to = \?, sent_at = now\(\), tries = 0, expires_at = now\(\) \+ make_interval\(mins => \?\) WHERE challenge_id = \?/) {
            my $c = $self->{challenges}{ $b[4] } or return '0E0'; @$c{qw(code_hash link_hash sent_to sent tries expires)} = ($b[0], $b[1], $b[2], $self->{now}, 0, $self->{now} + $b[3] * 60); return 1;
        }
        if ($sql =~ /^UPDATE identity\.second_factor_challenges SET approved_at = now\(\), approved_via = 'code' WHERE challenge_id = \? AND code_hash = \? AND approved_at IS NULL AND refused_at IS NULL AND used_at IS NULL AND expires_at > now\(\) AND tries < \?/) {
            my $c = $self->{challenges}{ $b[0] } or return '0E0'; return '0E0' unless ($c->{code_hash} // '') eq $b[1] && !defined $c->{approved} && !defined $c->{refused} && !defined $c->{used} && $c->{expires} > $self->{now} && $c->{tries} < $b[2];
            @$c{qw(approved approved_via)} = ($self->{now}, 'code'); return 1;
        }
        if ($sql =~ /^UPDATE identity\.second_factor_challenges SET tries = tries \+ 1 WHERE challenge_id = \?/) { my $c = $self->{challenges}{ $b[0] } or return '0E0'; $c->{tries}++; return 1 }
        if ($sql =~ /^UPDATE identity\.second_factor_challenges SET approved_at = now\(\), approved_via = \? WHERE challenge_id = \? AND approved_at IS NULL AND refused_at IS NULL AND used_at IS NULL/) {
            my $c = $self->{challenges}{ $b[1] } or return '0E0'; return '0E0' if defined $c->{approved} || defined $c->{refused} || defined $c->{used}; @$c{qw(approved approved_via)} = ($self->{now}, $b[0]); return 1;
        }
        if ($sql =~ /^UPDATE identity\.second_factor_challenges SET used_at = now\(\) WHERE challenge_id = \? AND approved_at IS NOT NULL AND refused_at IS NULL AND used_at IS NULL AND expires_at > now\(\)/) {
            my $c = $self->{challenges}{ $b[0] } or return '0E0'; return '0E0' unless defined $c->{approved} && !defined $c->{refused} && !defined $c->{used} && $c->{expires} > $self->{now}; $c->{used} = $self->{now}; return 1;
        }
        if ($sql =~ /^INSERT INTO identity\.trusted_browsers \(token_hash, account_id, name, client, user_agent, expires_at\) VALUES \(\?, \?, \?, \?, \?, now\(\) \+ make_interval\(days => \?\)\)/) {
            die "duplicate browser token\n" if $self->{browsers}{ $b[0] }; $self->{browsers}{ $b[0] } = { account_id => $b[1], name => $b[2], client => $b[3], user_agent => $b[4], expires => $self->{now} + $b[5] * 86400, created => $self->{now}, last_seen => $self->{now} }; return 1;
        }
        if ($sql =~ /^UPDATE identity\.trusted_browsers SET last_seen_at = now\(\) WHERE token_hash = \? AND last_seen_at < now\(\) - interval '5 minutes'/) { my $br = $self->{browsers}{ $b[0] } or return '0E0'; return '0E0' unless $br->{last_seen} < $self->{now} - 300; $br->{last_seen} = $self->{now}; return 1 }
        if ($sql =~ /^DELETE FROM identity\.trusted_browsers WHERE account_id = \? AND left\(token_hash, 12\) = \?/) { my @g = grep { $self->{browsers}{$_}{account_id} == $b[0] && substr($_, 0, 12) eq $b[1] } keys %{ $self->{browsers} }; delete $self->{browsers}{$_} for @g; return scalar(@g) || '0E0' }
        if ($sql =~ /^DELETE FROM identity\.trusted_browsers WHERE account_id = \?/) { my @g = grep { $self->{browsers}{$_}{account_id} == $b[0] } keys %{ $self->{browsers} }; delete $self->{browsers}{$_} for @g; return scalar(@g) || '0E0' }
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

# ---- identity 013 in the store: the recovery address's confirmation, the mail factor, the challenge, trusted browsers, the operator's mark
{
    my $sql = do { local (@ARGV, $/) = ("$FindBin::Bin/../schema/identity/013_mail_factor_and_trusted_browsers.sql"); <> };
    like $sql, qr/^-- identity 013:/, 'a comment header like the other migrations';
    like $sql, qr/ADD CONSTRAINT second_factors_kind_check CHECK \(kind IN \('totp', 'mail'\)\)/, 'the kind mail'; like $sql, qr/ADD CONSTRAINT tokens_kind_check CHECK \(kind IN \('reset', 'invite', 'confirm'\)\)/, 'the kind confirm';
    like $sql, qr/ALTER TABLE identity\.accounts ADD COLUMN IF NOT EXISTS recovery_email_confirmed_at timestamptz/; like $sql, qr/ADD COLUMN IF NOT EXISTS second_factor_required boolean NOT NULL DEFAULT false/;
    like $sql, qr/CREATE TABLE IF NOT EXISTS identity\.second_factor_challenges \(/; like $sql, qr/kind\s+text\s+NOT NULL CHECK \(kind IN \('login', 'step-up'\)\)/; like $sql, qr/attempt_hash\s+text,/; like $sql, qr/link_hash\s+text,/; like $sql, qr/code_hash\s+text,/;
    like $sql, qr/CREATE UNIQUE INDEX IF NOT EXISTS second_factor_challenges_attempt_idx ON identity\.second_factor_challenges \(attempt_hash\) WHERE attempt_hash IS NOT NULL/, 'one row per attempt';
    like $sql, qr/CREATE TABLE IF NOT EXISTS identity\.trusted_browsers \(\n\s+token_hash\s+text\s+PRIMARY KEY/, 'trusted browsers by hash'; like $sql, qr/session_id\s+text\s+REFERENCES identity\.sessions \(session_id\) ON DELETE CASCADE/, 'a step-up dies with its session';
    is scalar(() = $sql =~ /ON DELETE CASCADE/g), 3, 'the new tables cascade from the account';

    $dbh = FakeDBH->new; $st = Hearth::Identity::Store->new(dbh => $dbh, key => 'the login secret');
    my $suite = [qw(example.com mail.example.net)];
    is $st->recovery_address(1), undef, 'no recovery address'; is_deeply [ $st->factors_of(1) ], [], 'no factors'; ok !$st->has_factor(1); is_deeply [ $st->factor_kinds(1) ], [];
    like exception(sub { $st->enrol_mail_factor(1, domains => $suite) }), qr/^set a recovery address first/, 'the mail factor wants an address';
    like exception(sub { $st->recovery_confirm_token(1) }), qr/^no recovery address is set$/;
    ok $st->set_recovery_email(1, 'Ann.Backup@Elsewhere.Example'); is_deeply $st->recovery_address(1), { address => 'ann.backup@elsewhere.example', confirmed_at => undef, confirmed => 0, settled => 0 }, 'set, unconfirmed';
    like exception(sub { $st->enrol_mail_factor(1, domains => $suite) }), qr/^confirm the recovery address first/, 'unconfirmed: refused';
    my $ctok = $st->recovery_confirm_token(1); like $ctok, qr/^[A-Za-z0-9]{48}$/, 'a confirmation link token'; is $dbh->{links}{ sha256_hex($ctok) }{kind}, 'confirm', 'kind confirm, hashed'; is $dbh->{links}{ sha256_hex($ctok) }{expires}, $dbh->now + 86400, 'a day';
    is last_event()->{event}, 'token.confirm';
    is $st->confirm_recovery_email(1, via => 'page'), 1, 'confirmed'; is_deeply last_event(), { account_id => 1, event => 'recovery.confirmed', details => { via => 'page' } }; ok $st->recovery_address(1)->{confirmed};
    ok Hearth::Identity::Store::in_suite('x@example.com', $suite); ok Hearth::Identity::Store::in_suite('x@ann.example.com', $suite), 'an own domain'; ok Hearth::Identity::Store::in_suite('x@MAIL.example.net', $suite); ok !Hearth::Identity::Store::in_suite('x@elsewhere.example', $suite);
    is Hearth::Identity::Store::mask_address('ann.backup@elsewhere.example'), 'a***@elsewhere.example';
    { local $dbh->{accounts}{1}{recovery_email} = 'ann.two@example.com'; like exception(sub { $st->enrol_mail_factor(1, domains => $suite) }), qr/is inside this realm's own domains: a mailbox the password opens cannot be the second factor/, 'an address in the realm: refused as a factor' }
    is_deeply $st->enrol_mail_factor(1, domains => $suite, via => 'page'), { address => 'ann.backup@elsewhere.example' }, 'the mail factor on';
    is_deeply last_event(), { account_id => 1, event => 'second_factor.enrolled', details => { kind => 'mail', address => 'ann.backup@elsewhere.example', via => 'page' } };
    is_deeply [ map { $_->{kind} } $st->factors_of(1) ], ['mail']; ok $st->has_factor(1); is $st->mail_factor_of(1)->{address}, 'ann.backup@elsewhere.example'; is $st->mail_factor_of(1)->{confirmed}, 1;
    is $st->second_factor_of(1), undef, 'the app alone is second_factor_of';
    # the app beside it, then the two kinds; the totp alone goes with remove_totp, everything with remove_second_factor
    my $e = $st->enrol_totp(1); $st->confirm_totp(1, Hearth::Identity::TOTP::code($e->{secret}, $dbh->now), time => $dbh->now);
    is_deeply [ $st->factor_kinds(1) ], [qw(mail totp)], 'both kinds';
    # a challenge for a sign-in: the attempt token, the code mailed (three an hour), a wrong code counted, the right one approves, the completion spends it
    my $ch = $st->create_challenge(1, kind => 'login', client => '203.0.113.9', user_agent => 'curl/8.5.0', next => '/account');
    like $ch->{attempt}, qr/^[A-Za-z0-9]{48}$/, 'an attempt token'; ok $ch->{challenge_id};
    my $row = $st->challenge_by_attempt($ch->{attempt}); is $row->{status}, 'open'; is $row->{kind}, 'login'; is $row->{next_path}, '/account'; is $row->{expires_in}, 600, 'ten minutes';
    is $st->challenge_by_attempt('nonsense'), undef; is $st->challenge_by_attempt(undef), undef;
    is $dbh->{challenges}{ $ch->{challenge_id} }{attempt_hash}, sha256_hex($ch->{attempt}), 'the attempt is kept hashed';
    is $st->check_mail_code($ch->{challenge_id}, '1234567890'), 0, 'no code mailed yet: nothing checks'; is $dbh->{challenges}{ $ch->{challenge_id} }{tries}, 1, 'but the try counts';
    my $m = $st->mail_code_for($ch->{challenge_id}, client => '203.0.113.9', via => 'page');
    like $m->{code}, qr/^\d{10}$/, 'ten digits'; like $m->{link}, qr/^[A-Za-z0-9]{48}$/, 'the link token'; is $m->{to}, 'ann.backup@elsewhere.example', 'to the recovery address';
    is $dbh->{challenges}{ $ch->{challenge_id} }{code_hash}, sha256_hex("$ch->{challenge_id}\n$m->{code}"), 'the code hashed with the challenge id'; is $dbh->{challenges}{ $ch->{challenge_id} }{tries}, 0, 'the tries start over';
    is_deeply last_event(), { account_id => 1, event => 'second_factor.mailed', details => { kind => 'login', to => 'a***@elsewhere.example', client => '203.0.113.9', via => 'page' } }, 'audited, the address masked';
    is $st->challenge_by_attempt($ch->{attempt})->{status}, 'sent';
    is $st->check_mail_code($ch->{challenge_id}, '0000000000'), 0, 'a wrong code'; is $dbh->{challenges}{ $ch->{challenge_id} }{tries}, 1;
    is $st->check_mail_code($ch->{challenge_id}, '12345'), 0, 'not ten digits: not looked at';
    is $st->complete_challenge($ch->{challenge_id}), 0, 'not approved: nothing completes';
    is $st->check_mail_code($ch->{challenge_id}, "$m->{code}" =~ s/(\d{4})(\d{3})/$1 $2 /r), 1, 'the mailed code, spaces and all'; is $st->challenge_by_attempt($ch->{attempt})->{status}, 'approved'; is $st->challenge($ch->{challenge_id})->{approved_via}, 'code';
    is $st->check_mail_code($ch->{challenge_id}, $m->{code}), 0, 'once';
    is $st->complete_challenge($ch->{challenge_id}), 1, 'completed'; is $st->complete_challenge($ch->{challenge_id}), 0, 'once'; is $st->challenge_by_attempt($ch->{attempt})->{status}, 'used';
    like exception(sub { $st->mail_code_for($ch->{challenge_id}) }), qr/^this attempt is used: sign in again$/, 'a spent challenge takes no mail';
    # the approve link: approved once, the link spent, a few minutes added; "This wasn't me" refuses
    like exception(sub { $st->mail_code_for($st->create_challenge(1, kind => 'login')->{challenge_id}) }), qr/^a code was just mailed: wait \d+ seconds before asking for another$/, 'a second mail within 30 seconds: asked to wait';
    $dbh->now($dbh->now + 31);
    my $c2 = $st->create_challenge(1, kind => 'login', client => '203.0.113.10'); my $m2 = $st->mail_code_for($c2->{challenge_id});
    is $st->approve_challenge('nonsense'), undef; is $st->refuse_challenge(undef), undef;
    $dbh->now($dbh->now + 540);
    my $ap = $st->approve_challenge($m2->{link}, client => '198.51.100.7'); is_deeply [ @$ap{qw(account_id kind client)} ], [ 1, 'login', '203.0.113.10' ], 'approved: the row says whose attempt it was';
    is_deeply last_event(), { account_id => 1, event => 'second_factor.approved', details => { kind => 'login', via => 'link', client => '198.51.100.7' } };
    is $st->challenge_by_link($m2->{link}), undef, 'the link is spent'; my $r2 = $st->challenge($c2->{challenge_id}); is $r2->{status}, 'approved'; is $r2->{approved_via}, 'link'; ok $r2->{expires_in} >= 170, 'three minutes added for the page that waits';
    is $st->approve_challenge($m2->{link}), undef, 'once';
    $dbh->now($dbh->now + 31);
    my $c3 = $st->create_challenge(1, kind => 'login'); my $m3 = $st->mail_code_for($c3->{challenge_id});
    like exception(sub { $st->mail_code_for($st->create_challenge(1, kind => 'login')->{challenge_id}) }), qr/^three codes an hour: wait before asking for another$/, 'the fourth mail in an hour: refused';
    my $rf = $st->refuse_challenge($m3->{link}, client => '198.51.100.7'); is $rf->{kind}, 'login'; is $st->challenge($c3->{challenge_id})->{status}, 'refused';
    is_deeply last_event(), { account_id => 1, event => 'second_factor.refused', details => { kind => 'login', client => '198.51.100.7' } }, 'audited (no attempt address: that challenge named none)';
    is $st->check_mail_code($c3->{challenge_id}, $m3->{code}), 0, 'a refused challenge takes no code'; is $st->complete_challenge($c3->{challenge_id}), 0;
    $dbh->now($dbh->now + 3600); is $st->challenge($c3->{challenge_id})->{status}, 'refused', 'refused stays refused when expired'; is $st->challenge($c2->{challenge_id})->{status}, 'expired', 'an approved one never completed: expired';
    is $st->complete_challenge($c2->{challenge_id}), 0, 'too late';
    # the app's code settles a login challenge too: marked approved, then completed; cancel drops one
    my $c4 = $st->create_challenge(1, kind => 'login'); is $st->mark_challenge_approved($c4->{challenge_id}, 'totp'), 1; is $st->challenge($c4->{challenge_id})->{approved_via}, 'totp'; is $st->mark_challenge_approved($c4->{challenge_id}, 'totp'), 0, 'once';
    is $st->complete_challenge($c4->{challenge_id}), 1; is $st->cancel_challenge($c4->{challenge_id}), 1; is $st->challenge($c4->{challenge_id}), undef;
    # a step-up's challenge belongs to the session: one open per session, found by the session, a step-up by mail in the API's or the page's hands
    my $s1 = $st->create_challenge(1, kind => 'step-up', session_id => 's' x 48, client => '203.0.113.9'); ok !defined $s1->{attempt}, 'no attempt token for a step-up';
    is $st->challenge_of_session('s' x 48)->{challenge_id}, $s1->{challenge_id};
    my $s2 = $st->create_challenge(1, kind => 'step-up', session_id => 's' x 48); is $st->challenge($s1->{challenge_id}), undef, 'the earlier open one of the session went'; is $st->challenge_of_session('s' x 48)->{challenge_id}, $s2->{challenge_id};
    is $st->challenge_of_session(undef), undef;
    # trusted browsers: a token, hashed, bound to the account, named; found for its account alone; forgotten by handle or all
    my $raw = $st->trust_browser(1, client => '203.0.113.9', user_agent => 'Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0', via => 'page');
    like $raw, qr/^[A-Za-z0-9]{48}$/, 'the browser token'; ok $dbh->{browsers}{ sha256_hex($raw) }, 'kept hashed'; is $dbh->{browsers}{ sha256_hex($raw) }{name}, 'Firefox on Linux'; is $dbh->{browsers}{ sha256_hex($raw) }{expires}, $dbh->now + 30 * 86400, '30 days';
    is_deeply last_event(), { account_id => 1, event => 'browser.trusted', details => { name => 'Firefox on Linux', client => '203.0.113.9', via => 'page' } };
    my $br = $st->trusted_browser($raw, 1); is $br->{name}, 'Firefox on Linux'; is $br->{id}, substr(sha256_hex($raw), 0, 12), 'the handle'; ok !exists $br->{token_hash}, 'never the hash itself'; is Hearth::Identity::Store::browser_handle($raw), $br->{id};
    is $st->trusted_browser($raw, 2), undef, 'another account: not theirs'; is $st->trusted_browser('nonsense', 1), undef;
    $dbh->now($dbh->now + 400); $st->trusted_browser($raw, 1); is $dbh->{browsers}{ sha256_hex($raw) }{last_seen}, $dbh->now, 'last seen moves';
    $dbh->now($dbh->now + 10);
    my $raw2 = $st->trust_browser(1, client => '203.0.113.11', user_agent => 'hearth-cli/0.103.0 (Linux 6.8.0)', via => 'api');
    is_deeply [ map { $_->{name} } $st->trusted_browsers_of(1) ], [ 'hearth-cli on Linux', 'Firefox on Linux' ], 'the list, most recently seen first';
    is $st->forget_browser(1, 'nonsense'), 0; is $st->forget_browser(2, $br->{id}), 0, 'not theirs'; is $st->forget_browser(1, $br->{id}, via => 'page'), 1, 'forgotten by handle'; is_deeply last_event(), { account_id => 1, event => 'browser.forgotten', details => { id => $br->{id}, via => 'page' } };
    is $st->trusted_browser($raw, 1), undef, 'gone'; is scalar($st->trusted_browsers_of(1)), 1;
    is $st->forget_browsers(1, via => 'api'), 1, 'forget all: how many went'; is_deeply last_event(), { account_id => 1, event => 'browsers.forgotten', details => { count => 1, via => 'api' } }; is $st->forget_browsers(1), 0, 'none left: no audit row'; is last_event()->{event}, 'browsers.forgotten';
    # new recovery codes, the operator's mark, the mail factor off, a changed recovery address takes the factor with it
    my $codes = $st->new_recovery_codes(1, via => 'api'); is scalar @$codes, 10; is $st->recovery_codes_left(1), 10; is $st->spend_recovery_code(1, $e->{recovery_codes}[0]), 0, 'the old codes are void'; is $st->spend_recovery_code(1, $codes->[0]), 1, 'a new one works';
    is_deeply [ map { $_->{event} } @{ $dbh->{audit} }[-2, -1] ], [qw(recovery_codes.renewed recovery_code.used)];
    ok $st->set_second_factor_required(1, 1, via => 'cli'); is $dbh->{accounts}{1}{required}, 1; is last_event()->{event}, 'second_factor.required'; ok $st->set_second_factor_required(1, 0); is last_event()->{event}, 'second_factor.optional';
    # identity 014: the mark's clock, the admin role's mark, the administrators marked at apply, the grace arithmetic, the enrolment-only session
    is $dbh->{accounts}{1}{since}, undef, 'off: no clock';
    ok $st->set_second_factor_required(1, 1, via => 'cli'); is $dbh->{accounts}{1}{since}, $dbh->now, 'the mark starts the clock';
    $dbh->{accounts}{1}{since} = 123; ok $st->set_second_factor_required(1, 1, via => 'cli'); is $dbh->{accounts}{1}{since}, 123, 'marked again: the clock is kept (a second require does not restart the grace)';
    ok $st->set_second_factor_required(1, 0); is $dbh->{accounts}{1}{required}, 0; is $dbh->{accounts}{1}{since}, undef, 'off: the clock is cleared';
    is $st->require_second_factor(1, reason => 'the admin role', via => 'apply'), 1, 'the role marks an unmarked account'; is $dbh->{accounts}{1}{since}, $dbh->now; is_deeply last_event(), { account_id => 1, event => 'second_factor.required', details => { reason => 'the admin role', via => 'apply' } }, 'audited with the reason';
    my $n_audit = scalar @{ $dbh->{audit} };
    is $st->require_second_factor(1, reason => 'the admin role'), 0, 'marked already: nothing happens'; is scalar @{ $dbh->{audit} }, $n_audit, 'and no audit row';
    $dbh->{accounts}{2} = { email => 'bob@example.com', display_name => 'Bob', status => 'active', roles => 'user' };
    ok $st->grant(2, 'user', via => 'api'); is $dbh->{accounts}{2}{required} // 0, 0, 'the user role brings no mark'; is_deeply last_event()->{details}, { role => 'user', via => 'api' }, 'the grant is audited with via';
    ok $st->grant(2, 'admin', via => 'api'); is $dbh->{accounts}{2}{roles}, 'admin,user'; is $dbh->{accounts}{2}{required}, 1, 'the admin role brings the mark'; is $dbh->{accounts}{2}{since}, $dbh->now;
    is_deeply [ map { $_->{event} } @{ $dbh->{audit} }[-2, -1] ], [qw(role.granted second_factor.required)], 'audited: the role, then the mark'; is last_event()->{details}{reason}, 'the admin role';
    ok $st->revoke(2, 'admin', via => 'api'); is $dbh->{accounts}{2}{required}, 1, 'revoking the role leaves the mark (2fa require --off lifts it)';
    $dbh->{accounts}{3} = { email => 'cat@example.com', display_name => 'Cat', status => 'active', roles => 'user' };
    ok $st->grant(3, 'admin', admin_second_factor => 0); is $dbh->{accounts}{3}{required} // 0, 0, 'a realm that asks its administrators for no factor: no mark';
    $dbh->{accounts}{4} = { email => 'dan@example.com', display_name => 'Dan', status => 'deleted', roles => 'admin' };
    is_deeply [ $st->require_admins(dry_run => 1) ], ['cat@example.com'], 'the apply\'s sweep, dry: the administrators without the mark (cat; dan is deleted, ann and bob are marked)';
    is $dbh->{accounts}{3}{required} // 0, 0, 'and marked nothing';
    is_deeply [ $st->require_admins(via => 'apply') ], ['cat@example.com'], 'the sweep marks cat'; is $dbh->{accounts}{3}{required}, 1; is_deeply last_event()->{details}, { reason => 'the admin role', via => 'apply' };
    is_deeply [ $st->require_admins(via => 'apply') ], [], 'the second sweep finds nothing: idempotent';
    my $now = 1_800_000_000;
    is Hearth::Identity::Store::second_factor_grace({ second_factor_required => 0 }, 7, $now), undef, 'nothing required: no grace';
    is_deeply Hearth::Identity::Store::second_factor_grace({ second_factor_required => 1 }, 7, $now), { open => 1, over => 0, days_left => undef, since_epoch => undef, ends_epoch => undef }, 'marked before the clock existed: open, never over';
    is_deeply Hearth::Identity::Store::second_factor_grace({ second_factor_required => 1, second_factor_required_epoch => $now - 86400 }, 7, $now), { since_epoch => $now - 86400, ends_epoch => $now + 6 * 86400, days_left => 6, over => 0, open => 0 }, 'a day in: six left';
    is Hearth::Identity::Store::second_factor_grace({ second_factor_required => 1, second_factor_required_epoch => $now - 86400 - 1 }, 7, $now)->{days_left}, 6, 'a second past the day: still six (whole days, rounded up)';
    is_deeply [ @{ Hearth::Identity::Store::second_factor_grace({ second_factor_required => 1, second_factor_required_epoch => $now - 7 * 86400 }, 7, $now) }{qw(over days_left)} ], [ 1, 0 ], 'seven days in: over';
    is Hearth::Identity::Store::second_factor_grace({ second_factor_required => 1, second_factor_required_epoch => $now }, 0, $now)->{over}, 1, 'no grace: over at once';
    is Hearth::Identity::Store::second_factor_grace({ second_factor_required => 1, second_factor_required_epoch => $now }, 'soon', $now)->{ends_epoch}, $now + 7 * 86400, 'a grace that is not a number: the default seven';
    ok $st->create_session(session_id => 'e' x 48, account_id => 2, days => 7, client => '203.0.113.9', enrol_only => 1); is $dbh->{sessions}{'e' x 48}{enrol_only}, 1, 'an enrolment-only session: written when asked for'; is last_event()->{details}{enrol_only}, 1, 'and the login.ok row says so';
    ok $st->create_session(session_id => 'f' x 48, account_id => 2, days => 7, client => '203.0.113.9'); is $dbh->{sessions}{'f' x 48}{enrol_only}, 0, 'a plain session is not'; ok !exists last_event()->{details}{enrol_only};
    is $st->clear_enrol_only('e' x 48), 1, 'cleared'; is $dbh->{sessions}{'e' x 48}{enrol_only}, 0; is $st->clear_enrol_only('e' x 48), 0, 'once'; is $st->clear_enrol_only('f' x 48), 0, 'a plain session: nothing to clear';
    delete $dbh->{sessions}{$_} for 'e' x 48, 'f' x 48; delete $dbh->{accounts}{$_} for 2, 3, 4; ok $st->set_second_factor_required(1, 0);
    is $st->remove_mail_factor(1, via => 'api'), 1; is_deeply last_event(), { account_id => 1, event => 'second_factor.removed', details => { kind => 'mail', via => 'api' } }; is $st->remove_mail_factor(1), 0, 'once'; is_deeply [ $st->factor_kinds(1) ], ['totp'], 'the app stays';
    $st->enrol_mail_factor(1, domains => $suite);
    is $st->remove_totp(1, via => 'page'), 1; is_deeply last_event(), { account_id => 1, event => 'second_factor.removed', details => { kind => 'totp', via => 'page' } }; is_deeply [ $st->factor_kinds(1) ], ['mail'], 'the mail factor stays'; is $st->recovery_codes_left(1), 0, 'the codes went with the app';
    like exception(sub { $st->new_recovery_codes(1) }), qr/^no authenticator app is enrolled: the recovery codes belong to one$/;
    ok $st->set_recovery_email(1, 'ann.other@elsewhere.example'), 'another recovery address';
    ok !$st->recovery_address(1)->{confirmed}, 'unconfirmed again'; is_deeply [ $st->factor_kinds(1) ], [], 'the mail factor went with the old address';
    is_deeply [ map { $_->{event} } @{ $dbh->{audit} }[-2, -1] ], [qw(second_factor.removed recovery.set)]; is JSON::PP::decode_json($dbh->{audit}[-2]{details})->{reason}, 'the recovery address changed';
    ok $st->set_recovery_email(1, 'ann.other@elsewhere.example'), 'the same address again: still nothing confirmed, no factor';
    # the operator's reset takes the browsers and the open challenges too
    $st->trust_browser(1, client => 'c', user_agent => 'curl/8.5.0'); $st->create_challenge(1, kind => 'login');
    ok $st->forget_all_proofs(1); is scalar($st->trusted_browsers_of(1)), 0; is scalar(grep { $_->{account_id} == 1 } values %{ $dbh->{challenges} }), 0;
    # the sign-in's two halves: the credentials, then the session with how the factor was proved
    is $st->check_credentials('ann@example.com', 'wrong'), undef, 'a wrong password: nothing' if $dbh->can('x');     # (t/61 has the credential checks against its own fake; the fake here keeps no passwords)
    $dbh->{sessions}{ 't' x 48 } = { account_id => 1, expires => 2_000_000_000 };
    $st->create_session(session_id => 'u' x 48, account_id => 1, days => 1, client => '203.0.113.9', via => 'api', user_agent => 'curl', factor => 'mail') if $dbh->can('x');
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
        # the current password (the review of 2026-12-31, S1: a new recovery address without a factor asks for it): 'open sesame' for everyone
        sub password_hash ($self, $id) { return Hearth::Identity::Password::hash('open sesame') }
        sub login_failed ($self, @a) { 1 }
        sub _audit ($self, $id, $event, $details) { push @{ $self->{audit} }, { account_id => $id, event => $event, details => { %$details } }; 1 }
        sub audit ($self, $id, $event, $details = {}) { $self->_audit($id, $event, $details); 1 }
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
        # identity 013: the credentials and the session apart, the recovery address and its confirmation, the mail factor, the challenge a
        # sign-in or a step-up waits in (codes and links kept plain here), trusted devices
        sub check_credentials ($self, $email, $pw) { my ($a) = grep { lc $_->{email} eq lc($email // '') } values %{ $self->{accounts} }; return ($a && $a->{status} eq 'active' && ($pw // '') eq 'open sesame') ? { %$a } : undef }
        sub api_session ($self, $a, %o) { my $raw = 'ses' . Hearth::Util::random_token(45, 'alnum'); my $sid = 'sid' . Hearth::Util::random_token(20, 'alnum'); $self->{sessions}{$sid} = { account_id => $a->{account_id}, proved => $o{proved} ? 1 : 0 };
                                          $self->{tokens}{$raw} = { kind => 'access', account_id => $a->{account_id}, session_id => $sid, scope => 'write' }; $self->_audit($a->{account_id}, 'login.ok', { client => $o{ip}, via => 'api', (defined $o{factor} ? (factor => $o{factor}) : ()) });
                                          return { token => $raw, refresh_token => 'r' x 48, expires_in => 86400, account_id => $a->{account_id}, email => $a->{email}, roles => [ @{ $a->{roles} } ], scope => 'write' } }
        sub _row ($a) { return { %$a, recovery_email_confirmed_at => ($a->{recovery_confirmed} ? '2026-12-25 10:00:00+00' : undef) } }
        sub find ($self, $email) { my ($a) = grep { lc $_->{email} eq lc($email // '') } values %{ $self->{accounts} }; return $a ? _row($a) : undef }
        sub find_by_id ($self, $id) { my $a = $self->{accounts}{$id // ''} or return undef; return _row($a) }
        sub set_display_name ($self, $id, $name) { $self->{accounts}{$id}{display_name} = $name; 1 }
        sub recovery_address ($self, $id) { my $a = $self->{accounts}{$id}; return undef unless defined $a->{recovery_email} && length $a->{recovery_email}; return { address => $a->{recovery_email}, confirmed_at => $a->{recovery_confirmed}, confirmed => $a->{recovery_confirmed} ? 1 : 0 } }
        sub recovery_confirm_token ($self, $id) { $self->recovery_address($id) or die "no recovery address is set\n"; return 'cnf' . Hearth::Util::random_token(45, 'alnum') }
        sub set_recovery_email ($self, $id, $email) { my $a = $self->{accounts}{$id}; $a->{recovery_email} = $email; delete $a->{recovery_confirmed}; delete $self->{mail}{$id}; $self->_audit($id, defined $email ? 'recovery.set' : 'recovery.cleared', {}); 1 }
        sub factors_of ($self, $id) { my @f; if (my $t = $self->{factors}{$id}) { push @f, { kind => 'totp', confirmed => $t->{confirmed} ? 1 : 0 } } if (my $m = $self->{mail}{$id}) { push @f, { kind => 'mail', confirmed => 1, address => $m->{address}, enrolled_at => 'e' } } return @f }
        sub mail_factor_of ($self, $id) { my ($m) = grep { $_->{kind} eq 'mail' } $self->factors_of($id); return $m }
        sub has_factor ($self, $id) { return (grep { $_->{confirmed} } $self->factors_of($id)) ? 1 : 0 }
        sub factor_kinds ($self, $id) { return map { $_->{kind} } grep { $_->{confirmed} } $self->factors_of($id) }
        sub enrol_mail_factor ($self, $id, %o) { my $r = $self->recovery_address($id) or die "set a recovery address first (Recovery address on the account page)\n"; die "confirm the recovery address first: a confirmation mail with a link goes to it\n" unless $r->{confirmed};
                                                 die "the recovery address $r->{address} is inside this realm's own domains: a mailbox the password opens cannot be the second factor\n" if Hearth::Identity::Store::in_suite($r->{address}, $o{domains});
                                                 $self->{mail}{$id} = { address => $r->{address} }; my %d = %o; delete $d{domains}; $self->_audit($id, 'second_factor.enrolled', { kind => 'mail', %d }); return { address => $r->{address} } }
        sub remove_mail_factor ($self, $id, %o) { delete $self->{mail}{$id} or return 0; $self->_audit($id, 'second_factor.removed', { kind => 'mail', %o }); 1 }
        sub remove_totp ($self, $id, %o) { delete $self->{factors}{$id} or return 0; $self->_audit($id, 'second_factor.removed', { kind => 'totp', %o }); 1 }
        sub new_recovery_codes ($self, $id, %o) { my $f = $self->{factors}{$id}; die "no authenticator app is enrolled: the recovery codes belong to one\n" unless $f && $f->{confirmed}; my @codes = map { Hearth::Identity::TOTP::recovery_code() } 1 .. 10; $f->{codes} = { map { Hearth::Identity::TOTP::normalize_recovery($_) => 0 } @codes }; $self->_audit($id, 'recovery_codes.renewed', { %o }); return \@codes }
        sub create_challenge ($self, $id, %o) { my $kind = $o{kind} // 'login'; my $attempt = $kind eq 'login' ? ('att' . Hearth::Util::random_token(45, 'alnum')) : undef;
                                                if (defined $o{session_id}) { delete $self->{challenges}{$_} for grep { ($self->{challenges}{$_}{session_id} // '') eq $o{session_id} && $self->{challenges}{$_}{status} ne 'used' } keys %{ $self->{challenges} // {} } }
                                                my $cid = ++$self->{nch}; $self->{challenges}{$cid} = { challenge_id => $cid, account_id => $id, kind => $kind, attempt => $attempt, session_id => $o{session_id}, client => $o{client}, user_agent => $o{user_agent}, status => 'open', tries => 0, expires_in => 600, sent_to => undef }; return { challenge_id => $cid, attempt => $attempt } }
        sub challenge ($self, $cid) { my $c = $self->{challenges}{$cid // ''}; return $c ? { %$c } : undef }
        sub challenge_by_attempt ($self, $raw) { my ($c) = grep { defined $_->{attempt} && $_->{attempt} eq ($raw // '') } values %{ $self->{challenges} // {} }; return $c ? { %$c } : undef }
        sub challenge_of_session ($self, $sid) { my ($c) = sort { $b->{challenge_id} <=> $a->{challenge_id} } grep { ($_->{session_id} // '') eq ($sid // '') && $_->{status} ne 'used' } values %{ $self->{challenges} // {} }; return $c ? { %$c } : undef }
        sub mail_code_for ($self, $cid, %o) { my $c = $self->{challenges}{$cid} or die "no such sign-in attempt\n"; die "this attempt is $c->{status}: sign in again\n" if $c->{status} =~ /^(?:approved|refused|used|expired)$/; my $m = $self->mail_factor_of($c->{account_id}) or die "the mail factor is not enrolled for this account\n";
                                              my $n = grep { $_->{event} eq 'second_factor.mailed' && ($_->{account_id} // 0) == $c->{account_id} } @{ $self->{audit} }; die "three codes an hour: wait before asking for another\n" if $n >= 3;
                                              $c->{code} = sprintf('%010d', ++$self->{ncode} * 7654321); $c->{link} = 'lnk' . Hearth::Util::random_token(45, 'alnum'); @$c{qw(status sent_to tries)} = ('sent', $m->{address}, 0);
                                              $self->_audit($c->{account_id}, 'second_factor.mailed', { kind => $c->{kind}, to => Hearth::Identity::Store::mask_address($m->{address}), %o }); return { code => $c->{code}, link => $c->{link}, to => $m->{address} } }
        sub check_mail_code ($self, $cid, $code) { my $c = $self->{challenges}{$cid} or return 0; my $d = ($code // '') =~ s/\D//gr; if ($c->{status} eq 'sent' && $c->{tries} < 5 && $d eq ($c->{code} // '')) { @$c{qw(status approved_via)} = ('approved', 'code'); return 1 } $c->{tries}++; return 0 }
        sub mark_challenge_approved ($self, $cid, $via) { my $c = $self->{challenges}{$cid} or return 0; return 0 if $c->{status} =~ /^(?:approved|refused|used)$/; @$c{qw(status approved_via)} = ('approved', $via); 1 }
        sub approve_by_link ($self, $raw) { my ($c) = grep { ($_->{link} // '') eq ($raw // '') } values %{ $self->{challenges} }; die "no such link\n" unless $c; @$c{qw(status approved_via)} = ('approved', 'link'); 1 }     # the approve page's button (t/09 has the page)
        sub complete_challenge ($self, $cid) { my $c = $self->{challenges}{$cid} or return 0; return 0 unless $c->{status} eq 'approved'; $c->{status} = 'used'; 1 }
        sub trust_browser ($self, $id, %o) { my $raw = 'brw' . Hearth::Util::random_token(45, 'alnum'); my $name = Hearth::Identity::Store::browser_name($o{user_agent}); $self->{browsers}{$raw} = { id => substr(Digest::SHA::sha256_hex($raw), 0, 12), account_id => $id, name => $name, client => $o{client}, created_at => 'c', last_seen_at => 'l', expires_at => 'x' }; $self->_audit($id, 'browser.trusted', { name => $name, %o }); return $raw }
        sub trusted_browser ($self, $raw, $id) { my $b = $self->{browsers}{$raw // ''} or return undef; return $b->{account_id} == $id ? { %$b } : undef }
        sub trusted_browsers_of ($self, $id) { return map { { %$_ } } sort { $a->{id} cmp $b->{id} } grep { $_->{account_id} == $id } values %{ $self->{browsers} // {} } }
        sub forget_browser ($self, $id, $handle, %o) { my ($k) = grep { $self->{browsers}{$_}{account_id} == $id && $self->{browsers}{$_}{id} eq ($handle // '') } keys %{ $self->{browsers} // {} }; return 0 unless defined $k; delete $self->{browsers}{$k}; $self->_audit($id, 'browser.forgotten', { id => $handle, %o }); 1 }
        sub forget_browsers ($self, $id, %o) { my @k = grep { $self->{browsers}{$_}{account_id} == $id } keys %{ $self->{browsers} // {} }; delete $self->{browsers}{$_} for @k; $self->_audit($id, 'browsers.forgotten', { count => scalar @k, %o }) if @k; return scalar @k }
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
    like $en->{secret}, qr/^[A-Z2-7]{32}$/; is $en->{otpauth}, "otpauth://totp/example.com:ann\@example.com?secret=$en->{secret}&issuer=example.com&algorithm=SHA1&digits=6&period=30", 'the otpauth link names the realm and the account';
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
    $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => {})->status_is(400)->json_is('/error', 'code (from the authenticator app or the mail), recovery_code, or send: "mail" is required');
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
    $t->delete_ok('/api/v1/auth/second-factor/totp' => $auth->($ANN) => json => {})->status_is(400)->json_is('/error', 'code (from the authenticator app or the mail) or recovery_code is required');
    $t->delete_ok('/api/v1/auth/second-factor/totp' => $auth->($ANN) => json => { code => '000000' })->status_is(401)->json_is('/error', 'that code is not right');
    $t->delete_ok('/api/v1/auth/second-factor/totp' => $auth->($PERS) => json => { recovery_code => $rc2 })->status_is(200)->json_is('/enrolled', $F, 'a write token with a recovery code turns it off');
    is_deeply $fs->{audit}[-1], { account_id => 1, event => 'second_factor.removed', details => { kind => 'totp', via => 'api', token => 'script' } }, 'audited, naming the personal token and the kind';
    $t->get_ok('/api/v1/auth/second-factor' => $auth->($ANN))->json_is('/enrolled', [])->json_is('/recovery_codes_left', 0);
    $t->get_ok('/api/v1/test/admin' => $auth->($ANN))->status_is(403)->json_is('/error', $needed);
    # ... and with the admin token alone
    my $en2 = $t->post_ok('/api/v1/auth/second-factor/totp' => $auth->($ANN))->status_is(200)->tx->res->json;
    $t->post_ok('/api/v1/auth/second-factor/totp/confirm' => $auth->($ANN) => json => { code => Hearth::Identity::TOTP::code($en2->{secret}, $fs->{now}) })->status_is(200);
    $fs->{now} += 30;
    my $up2 = $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => { code => Hearth::Identity::TOTP::code($en2->{secret}, $fs->{now}) })->status_is(200)->tx->res->json;
    $t->delete_ok('/api/v1/auth/second-factor/totp' => $auth->($up2->{token}))->status_is(200)->json_is('/enrolled', $F, 'the admin token needs no code');
    # ---- identity 013 over the API: the recovery address's confirmation, the mail factor, a mailed code for the step-up, the sign-in's second
    # step with its attempt, trusted devices (docs/api.md "Tokens", docs/login.md "The code by mail")
    {
        require Hearth::Mailer;
        my @mails; $t->app->mailer(Hearth::Mailer->new(from => 'noreply@example.com', transport => sub ($from, $to, $msg) { push @mails, { to => $to, msg => $msg }; 1 }));
        $fs->{fails} = {}; $fs->{factors} = {}; $fs->{mail} = {};
        $t->app->hearth({ base_domain => 'example.com', features => { api => {}, login => {}, identity => {}, web => {}, mail => { domains => ['mail.example.net'] } } });
        # bob (a plain user): nothing enrolled, nothing required, no address
        my $sf = $t->get_ok('/api/v1/auth/second-factor' => $auth->($BOB))->status_is(200)->json_is('/required', $F)->json_is('/enrolled', [])->json_is('/recovery_email', undef)->json_is('/recovery_email_confirmed', $F)->json_is('/challenge', undef)->json_is('/trusted_browsers', 0)->tx->res->json;
        is_deeply [ sort keys %$sf ], [qw(challenge enrolled grace_ends_at pending recovery_codes_left recovery_email recovery_email_confirmed required required_since trusted_browsers)], 'the answer\'s keys (mail_to only with the factor)';
        is $sf->{grace_ends_at}, undef, 'nothing required: no grace'; is $sf->{required_since}, undef;
        $t->post_ok('/api/v1/auth/second-factor/mail' => $auth->($BOB))->status_is(400)->json_is('/error', 'set a recovery address first (Recovery address on the account page)');
        $t->post_ok('/api/v1/auth/recovery-address/confirm' => $auth->($BOB))->status_is(400)->json_is('/error', 'no recovery address is set: set-account with recovery_email first');
        # set-account mails the confirmation link and tells the mailbox here; the address is unconfirmed until the link's button
        $t->patch_ok('/api/v1/account' => $auth->($BOB) => json => { recovery_email => 'Bob.Backup@Elsewhere.Example' })->status_is(400)->json_like('/error', qr/needs your current password \(current_password\)/, 'no factor: the password (the review of 2026-12-31, S1)');
        $t->patch_ok('/api/v1/account' => $auth->($BOB) => json => { recovery_email => 'Bob.Backup@Elsewhere.Example', current_password => 'not it' })->status_is(403);
        $t->patch_ok('/api/v1/account' => $auth->($BOB) => json => { recovery_email => 'Bob.Backup@Elsewhere.Example', current_password => 'open sesame' })->status_is(200)->json_is('/recovery_email', 'bob.backup@elsewhere.example')->json_is('/recovery_email_confirmed', $F)->json_is('/changed', [qw(recovery_email confirmation_mailed)]);
        is $mails[-1]{to}, 'bob.backup@elsewhere.example', 'the confirmation mail to the new address'; like $mails[-1]{msg}, qr{^Subject: Confirm your recovery address for example\.com\r$}m; like $mails[-1]{msg}, qr{https://login\.example\.com/confirm/cnf}, 'the link points at the login site';
        is $mails[-2]{to}, 'bob@example.com', 'the mailbox here hears of it'; like $mails[-2]{msg}, qr/The recovery address of bob\@example\.com at example\.com is now bob\.backup\@elsewhere\.example/;
        $t->post_ok('/api/v1/auth/second-factor/mail' => $auth->($BOB))->status_is(400)->json_is('/error', 'confirm the recovery address first: a confirmation mail with a link goes to it');
        $t->post_ok('/api/v1/auth/recovery-address/confirm' => $auth->($BOB))->status_is(202)->json_is('/sent', $T)->json_is('/to', 'b***@elsewhere.example'); is scalar @mails, 3, 'the link mailed again';
        $fs->{accounts}{2}{recovery_confirmed} = 1;     # the page's Confirm button (t/09 has the page)
        $t->post_ok('/api/v1/auth/recovery-address/confirm' => $auth->($BOB))->status_is(200)->json_is('/confirmed', $T, 'confirmed already: nothing mailed'); is scalar @mails, 3;
        $t->get_ok('/api/v1/account' => $auth->($BOB))->status_is(200)->json_is('/recovery_email_confirmed', $T, 'the account says so');
        { local $fs->{accounts}{2}{recovery_email} = 'bob.two@mail.example.net'; $t->post_ok('/api/v1/auth/second-factor/mail' => $auth->($BOB))->status_is(400)->json_like('/error', qr/is inside this realm's own domains: a mailbox the password opens cannot be the second factor/, 'a mail domain of the realm: refused as a factor') }
        $t->post_ok('/api/v1/auth/second-factor/mail' => $auth->($BOB))->status_is(200)->json_is('/enrolled', $T)->json_is('/to', 'b***@elsewhere.example', 'the code by mail on');
        is $mails[-1]{to}, 'bob@example.com'; like $mails[-1]{msg}, qr/now takes a one-time code mailed to bob\.backup\@elsewhere\.example as its second factor\./, 'the mailbox here is told';
        is_deeply $fs->{audit}[-1], { account_id => 2, event => 'second_factor.enrolled', details => { kind => 'mail', via => 'api' } }, 'audited';
        $t->get_ok('/api/v1/auth/second-factor' => $auth->($BOB))->json_is('/enrolled', ['mail'])->json_is('/mail_to', 'b***@elsewhere.example')->json_is('/recovery_email', 'b***@elsewhere.example')->json_is('/recovery_email_confirmed', $T);
        # a mailed code for the session: a session's token alone asks; ten digits in groups and the approve link in the mail; the code is then the current code of a verb that wants one
        $t->post_ok('/api/v1/auth/second-factor/mail/send' => $auth->($PERS))->status_is(400)->json_like('/error', qr/^a mailed code belongs to a sign-in's session/, 'a personal token has no session');
        $t->post_ok('/api/v1/auth/second-factor/mail/send' => $auth->($ANN))->status_is(404)->json_is('/error', 'the code by mail is not on for this account');
        $t->post_ok('/api/v1/auth/second-factor/mail/send' => $auth->($BOB))->status_is(202)->json_is('/sent', $T)->json_is('/to', 'b***@elsewhere.example')->json_is('/expires_in', 600);
        is $mails[-1]{to}, 'bob.backup@elsewhere.example'; like $mails[-1]{msg}, qr/^Subject: Your code for the admin page at example\.com\r$/m; my ($code) = $mails[-1]{msg} =~ /The code: (\d{4} \d{3} \d{3})/; ok $code, 'ten digits in groups'; like $mails[-1]{msg}, qr{https://login\.example\.com/approve/lnk}, 'the approve link';
        $t->get_ok('/api/v1/auth/second-factor' => $auth->($BOB))->json_is('/challenge/status', 'sent')->json_is('/challenge/to', 'b***@elsewhere.example')->json_is('/challenge/expires_in', 600);
        $t->delete_ok('/api/v1/auth/second-factor/mail' => $auth->($BOB) => json => {})->status_is(400)->json_is('/error', 'code (from the authenticator app or the mail) or recovery_code is required');
        $t->delete_ok('/api/v1/auth/second-factor/mail' => $auth->($BOB) => json => { code => '0000000000' })->status_is(401)->json_is('/error', 'that code is not right');
        $t->delete_ok('/api/v1/auth/second-factor/mail' => $auth->($BOB) => json => { code => $code })->status_is(200)->json_is('/enrolled', $F, 'the mailed code, spaces and all, turns the factor off');
        is_deeply $fs->{audit}[-1], { account_id => 2, event => 'second_factor.removed', details => { kind => 'mail', via => 'api' } };
        $t->get_ok('/api/v1/auth/second-factor' => $auth->($BOB))->json_is('/enrolled', [])->json_is('/challenge', undef, 'the challenge is spent');
        $t->delete_ok('/api/v1/auth/second-factor/mail' => $auth->($BOB) => json => { code => $code })->status_is(404)->json_is('/error', 'the code by mail is not on');
        $t->post_ok('/api/v1/auth/second-factor/mail' => $auth->($BOB))->status_is(200, 'on again');
        # the admin step-up by mail: ann's address confirmed and the factor on; send, then the code -- or the mail's Approve button and an empty body; three mails an hour
        @{ $fs->{accounts}{1} }{qw(recovery_email recovery_confirmed)} = ('ann.backup@elsewhere.example', 1); $fs->{mail}{1} = { address => 'ann.backup@elsewhere.example' };
        $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => { send => 'mail' })->status_is(202)->json_is('/sent', $T)->json_is('/to', 'a***@elsewhere.example')->json_is('/poll', '/auth/second-factor');
        ($code) = $mails[-1]{msg} =~ /The code: (\d{4} \d{3} \d{3})/; like $mails[-1]{msg}, qr/the admin page of example\.com \(or an admin command of hearth-cli\)/, 'the step-up mail says what asked';
        $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => {})->status_is(400)->json_is('/error', 'the mailed code has not been approved yet: send it as code, or press Approve in the mail');
        my $up = $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => { code => $code })->status_is(200)->json_is('/scope', 'admin')->tx->res->json;
        is $fs->{audit}[-1]{details}{method}, 'mail', 'stepped up by mail'; $t->get_ok('/api/v1/test/admin' => $auth->($up->{token}))->status_is(200, 'the admin token works');
        $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => { send => 'mail' })->status_is(202);
        my ($link) = $mails[-1]{msg} =~ m{/approve/(\S+)}; $fs->approve_by_link($link);
        $t->get_ok('/api/v1/auth/second-factor' => $auth->($ANN))->json_is('/challenge/status', 'approved', 'the poll sees the approval');
        $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => {})->status_is(200)->json_is('/scope', 'admin', 'approved from the mail: the token on an empty body');
        $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => {})->status_is(400, 'once');
        $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => { send => 'mail' })->status_is(202, 'the third mail of the hour');
        $t->post_ok('/api/v1/auth/admin-token' => $auth->($ANN) => json => { send => 'mail' })->status_is(429)->header_is('Retry-After', 3600)->json_is('/error', 'three codes an hour: wait before asking for another');
        # new recovery codes: the app enrolled again beside the mail factor; a code buys ten fresh ones, the admin token needs none; the app off leaves the mail factor
        my $en = $t->post_ok('/api/v1/auth/second-factor/totp' => $auth->($ANN))->status_is(200)->tx->res->json; $t->post_ok('/api/v1/auth/second-factor/totp/confirm' => $auth->($ANN) => json => { code => Hearth::Identity::TOTP::code($en->{secret}, $fs->{now}) })->status_is(200);
        $t->post_ok('/api/v1/auth/second-factor/recovery-codes' => $auth->($BOB) => json => { code => '123456' })->status_is(400)->json_is('/error', 'no authenticator app is enrolled: the recovery codes belong to one');
        $fs->{now} += 30;
        my $nc = $t->post_ok('/api/v1/auth/second-factor/recovery-codes' => $auth->($ANN) => json => { code => Hearth::Identity::TOTP::code($en->{secret}, $fs->{now}) })->status_is(200)->tx->res->json;
        is scalar @{ $nc->{recovery_codes} }, 10, 'ten new codes'; isnt $nc->{recovery_codes}[0], $en->{recovery_codes}[0], 'not the old ones'; is $fs->{audit}[-1]{event}, 'recovery_codes.renewed';
        $t->post_ok('/api/v1/auth/second-factor/recovery-codes' => $auth->($up->{token}))->status_is(200, 'the admin token needs no code');
        $t->get_ok('/api/v1/auth/second-factor' => $auth->($ANN))->json_is('/enrolled', [qw(totp mail)], 'both kinds');
        $fs->{now} += 30;
        $t->delete_ok('/api/v1/auth/second-factor/totp' => $auth->($ANN) => json => { code => Hearth::Identity::TOTP::code($en->{secret}, $fs->{now}) })->status_is(200);
        $t->get_ok('/api/v1/auth/second-factor' => $auth->($ANN))->json_is('/enrolled', ['mail'], 'the app off: the code by mail stays');
        # changing the recovery address with a factor on needs a code; the factor goes with the old address
        $t->patch_ok('/api/v1/account' => $auth->($BOB) => json => { recovery_email => 'bob.other@elsewhere.example' })->status_is(400)->json_like('/error', qr/^changing the recovery address needs a current code: code \(from the authenticator app or the mail\) or recovery_code is required$/);
        $t->post_ok('/api/v1/auth/second-factor/mail/send' => $auth->($BOB))->status_is(202); ($code) = $mails[-1]{msg} =~ /The code: (\d{4} \d{3} \d{3})/;
        $t->patch_ok('/api/v1/account' => $auth->($BOB) => json => { recovery_email => 'bob.other@elsewhere.example', code => $code })->status_is(200)->json_is('/recovery_email', 'bob.other@elsewhere.example')->json_is('/recovery_email_confirmed', $F);
        $t->get_ok('/api/v1/auth/second-factor' => $auth->($BOB))->json_is('/enrolled', [], 'the mail factor went with the old address');
        # the sign-in's second step: a factor on the account answers 403 with an attempt and no token; the mailed code, the poll, trust
        $fs->{accounts}{2}{recovery_confirmed} = 1; $fs->{mail}{2} = { address => 'bob.other@elsewhere.example' }; $fs->{fails} = {}; @{ $fs->{audit} } = grep { $_->{event} ne 'second_factor.mailed' } @{ $fs->{audit} };
        my $basic = { Authorization => 'Basic ' . Mojo::Util::b64_encode('bob@example.com:open sesame', ''), %from };
        my $ntok = scalar keys %{ $fs->{tokens} };
        my $need = $t->post_ok('/api/v1/auth/login' => $basic)->status_is(403)->json_is('/error', 'needs a second factor')->json_is('/how', '/auth/login/second-factor')->json_is('/methods', ['mail'])->json_is('/mail_to', 'b***@elsewhere.example')->json_is('/expires_in', 600)->header_is('Cache-Control', 'no-store')->tx->res->json;
        like $need->{attempt}, qr/^att[A-Za-z0-9]{45}$/, 'an attempt token'; is scalar(keys %{ $fs->{tokens} }), $ntok, 'no token minted';
        $t->post_ok('/api/v1/auth/login' => { Authorization => 'Basic ' . Mojo::Util::b64_encode('bob@example.com:wrong', ''), %from })->status_is(401, 'a wrong password is still a wrong password');
        $t->post_ok('/api/v1/auth/login/second-factor' => \%from => json => { attempt => 'nonsense', code => '1' })->status_is(410)->json_is('/error', 'this sign-in attempt is over: sign in again');
        $t->post_ok('/api/v1/auth/login/second-factor' => \%from => json => { attempt => $need->{attempt} })->status_is(400)->json_is('/error', 'code (from the authenticator app or the mail), recovery_code, or send: "mail" is required');
        $t->post_ok('/api/v1/auth/login/second-factor' => \%from => json => { attempt => $need->{attempt}, send => 'post' })->status_is(400)->json_is('/error', 'send takes "mail"');
        $t->post_ok('/api/v1/auth/login/second-factor' => \%from => json => { attempt => $need->{attempt}, send => 'mail' })->status_is(202)->json_is('/sent', $T)->json_is('/to', 'b***@elsewhere.example')->json_is('/expires_in', 600);
        like $mails[-1]{msg}, qr/^Subject: Your sign-in code for example\.com\r$/m; like $mails[-1]{msg}, qr/a sign-in to bob\@example\.com at example\.com, from 203\.0\.113\.9, a Mojolicious client/; ($code) = $mails[-1]{msg} =~ /The code: (\d{4} \d{3} \d{3})/;
        $t->post_ok('/api/v1/auth/login/second-factor' => \%from => json => { attempt => $need->{attempt} })->status_is(202)->json_is('/waiting', $T)->json_is('/status', 'sent', 'polling: not approved yet');
        $t->post_ok('/api/v1/auth/login/second-factor' => \%from => json => { attempt => $need->{attempt}, code => '0000000000' })->status_is(401)->json_is('/error', 'that code is not right');
        is_deeply $fs->{audit}[-1], { account_id => 2, event => 'second_factor.failed', details => { client => '203.0.113.9', via => 'api' } }, 'counted against the account';
        my $in = $t->post_ok('/api/v1/auth/login/second-factor' => \%from => json => { attempt => $need->{attempt}, code => $code, trust => $T })->status_is(200)->json_is('/email', 'bob@example.com')->json_is('/scope', 'write')->tx->res->json;
        is_deeply [ sort keys %$in ], [qw(account_id browser_expires_at browser_token email expires_in refresh_token roles scope token token_type)], 'the sign-in\'s answer, plus the device token';
        like $in->{browser_token}, qr/^brw/, 'a trusted-device token'; ok $fs->{browsers}{ $in->{browser_token} }, 'kept'; is $fs->{browsers}{ $in->{browser_token} }{name}, 'a Mojolicious client', 'named from the user agent';
        ok((grep { $fs->{sessions}{$_}{account_id} == 2 && $fs->{sessions}{$_}{proved} } keys %{ $fs->{sessions} }), 'the session proved the factor');
        is_deeply $fs->{audit}[-1], { account_id => 2, event => 'login.ok', details => { client => '203.0.113.9', via => 'api', factor => 'mail' } }, 'audited with how';
        $t->get_ok('/api/v1/auth/introspect' => $auth->($in->{token}))->status_is(200)->json_is('/email', 'bob@example.com')->json_is('/kind', 'session', 'a sign-in token like any other');
        $t->post_ok('/api/v1/auth/login/second-factor' => \%from => json => { attempt => $need->{attempt}, code => $code })->status_is(410, 'the attempt is spent');
        # the trusted device skips the factor; the list marks it; forget it and the factor is asked again
        $t->post_ok('/api/v1/auth/login' => $basic => json => { browser => $in->{browser_token} })->status_is(200)->json_is('/email', 'bob@example.com', 'a trusted device: straight in');
        is $fs->{audit}[-1]{details}{factor}, 'trusted', 'the audit says so';
        $t->post_ok('/api/v1/auth/login' => $basic => json => { browser => 'nonsense' })->status_is(403, 'an unknown device token: the factor');
        my $bl = $t->get_ok('/api/v1/auth/browsers?browser=' . $in->{browser_token} => $auth->($in->{token}))->status_is(200)->json_is('/total', 1)->json_is('/items/0/name', 'a Mojolicious client')->json_is('/items/0/current', $T)->tx->res->json;
        is_deeply [ sort keys %{ $bl->{items}[0] } ], [qw(client created_at current expires_at id last_seen_at name)], 'a browser row';
        $t->get_ok('/api/v1/auth/browsers' => $auth->($in->{token}))->json_is('/items/0/current', $F, 'without the token named: not marked');
        $t->get_ok('/api/v1/auth/second-factor' => $auth->($in->{token}))->json_is('/trusted_browsers', 1);
        $t->delete_ok('/api/v1/auth/browsers/nonsense' => $auth->($in->{token}))->status_is(404)->json_is('/error', 'no such trusted browser of yours');
        $t->delete_ok('/api/v1/auth/browsers/' . $bl->{items}[0]{id} => $auth->($ANN))->status_is(404, 'not ann\'s');
        $t->delete_ok('/api/v1/auth/browsers/' . $bl->{items}[0]{id} => $auth->($in->{token}))->status_is(200)->json_is('/ok', $T);
        is_deeply $fs->{audit}[-1], { account_id => 2, event => 'browser.forgotten', details => { id => $bl->{items}[0]{id}, via => 'api' } };
        $t->post_ok('/api/v1/auth/login' => $basic => json => { browser => $in->{browser_token} })->status_is(403, 'forgotten: the factor again');
        $fs->trust_browser(2, user_agent => 'curl/8.5.0'); $fs->trust_browser(2, user_agent => 'hearth-cli/1 (Linux)');
        $t->delete_ok('/api/v1/auth/browsers' => $auth->($in->{token}))->status_is(200)->json_is('/forgotten', 2); is scalar($fs->trusted_browsers_of(2)), 0, 'all gone';
        # the approval from the mail finishes a sign-in that polls; the app's code and a recovery code settle an attempt too
        $need = $t->post_ok('/api/v1/auth/login' => $basic)->status_is(403)->tx->res->json;
        $t->post_ok('/api/v1/auth/login/second-factor' => \%from => json => { attempt => $need->{attempt}, send => 'mail' })->status_is(202);
        ($link) = $mails[-1]{msg} =~ m{/approve/(\S+)}; $fs->approve_by_link($link);
        $t->post_ok('/api/v1/auth/login/second-factor' => \%from => json => { attempt => $need->{attempt} })->status_is(200)->json_is('/email', 'bob@example.com', 'approved from the mail: the poll answers the token');
        my $en2 = $t->post_ok('/api/v1/auth/second-factor/totp' => $auth->($ANN))->status_is(200)->tx->res->json; $fs->{now} += 30; $t->post_ok('/api/v1/auth/second-factor/totp/confirm' => $auth->($ANN) => json => { code => Hearth::Identity::TOTP::code($en2->{secret}, $fs->{now}) })->status_is(200);
        my $abasic = { Authorization => 'Basic ' . Mojo::Util::b64_encode('ann@example.com:open sesame', ''), %from };
        $need = $t->post_ok('/api/v1/auth/login' => $abasic)->status_is(403)->json_is('/methods', [qw(totp mail)], 'both methods named')->tx->res->json;
        $fs->{now} += 30;
        $t->post_ok('/api/v1/auth/login/second-factor' => \%from => json => { attempt => $need->{attempt}, code => Hearth::Identity::TOTP::code($en2->{secret}, $fs->{now}) })->status_is(200)->json_is('/email', 'ann@example.com', 'the app\'s code settles a sign-in');
        is $fs->{audit}[-1]{details}{factor}, 'totp';
        $need = $t->post_ok('/api/v1/auth/login' => $abasic)->status_is(403)->tx->res->json;
        $t->post_ok('/api/v1/auth/login/second-factor' => \%from => json => { attempt => $need->{attempt}, recovery_code => $en2->{recovery_codes}[0] })->status_is(200, 'a recovery code too'); is $fs->{audit}[-1]{details}{factor}, 'recovery';
        $t->app->hearth({ base_domain => 'example.com', features => { api => {}, login => {}, identity => {}, web => {} } });
    }
    # identity 014 through the API: the sign-in of an account that must have a factor and has none -- a word beside the token
    # while the grace runs, 403 and no token once it has run; GET second-factor says since when and until when
    {
        $t->app->hearth({ base_domain => 'example.com', features => { api => {}, login => { second_factor_grace_days => 7 }, identity => {}, web => {} } });
        delete $fs->{mail}{2}; delete $fs->{factors}{2}; $fs->{browsers} = {};
        @{ $fs->{accounts}{2} }{qw(second_factor_required second_factor_required_epoch)} = (1, time - 86400);
        my $basic = { Authorization => 'Basic ' . Mojo::Util::b64_encode('bob@example.com:open sesame', ''), %from };
        my $in = $t->post_ok('/api/v1/auth/login' => $basic)->status_is(200)->json_is('/second_factor/required', $T)->json_is('/second_factor/enrolled', [])->json_is('/second_factor/days_left', 6, 'within the grace: the token, and a word beside it')->tx->res->json;
        like $in->{second_factor}{grace_ends_at}, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'when the grace ends'; like $in->{token}, qr/^ses/, 'a token';
        my $sf = $t->get_ok('/api/v1/auth/second-factor' => $auth->($in->{token}))->status_is(200)->json_is('/required', $T)->json_is('/grace_ends_at', $in->{second_factor}{grace_ends_at}, 'second-factor says when the grace ends')->tx->res->json;
        like $sf->{required_since}, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'and since when';
        $fs->{accounts}{2}{second_factor_required_epoch} = time - 8 * 86400;
        my $ntok = scalar keys %{ $fs->{tokens} };
        my $no = $t->post_ok('/api/v1/auth/login' => $basic)->status_is(403)->json_is('/error', 'set up a second factor first')->json_is('/how', 'https://account.example.com/#security')->header_is('Cache-Control', 'no-store')->tx->res->json;
        like $no->{grace_ended_at}, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'past the grace: refused, and when it ended'; is_deeply [ sort keys %$no ], [qw(error grace_ended_at how)], 'nothing else: no attempt, no token';
        is scalar(keys %{ $fs->{tokens} }), $ntok, 'no token minted';
        is $fs->{audit}[-1]{event}, 'login.refused', 'audited as a refusal, not a failure (the throttle does not count it)'; is $fs->{audit}[-1]{details}{reason}, 'no second factor after the grace';
        $t->get_ok('/api/v1/auth/second-factor' => $auth->($in->{token}))->status_is(200)->json_is('/required', $T, 'the token minted before keeps working');
        ok(($t->tx->res->json->{grace_ends_at} // '') lt Hearth::Util::iso_time(time), 'and says the grace has ended');
        $t->post_ok('/api/v1/auth/login' => { Authorization => 'Basic ' . Mojo::Util::b64_encode('bob@example.com:wrong', ''), %from })->status_is(401, 'a wrong password is still 401: nothing learnt before the password checks');
        { local $t->app->hearth->{features}{login}{second_factor_grace_days} = 30; $t->post_ok('/api/v1/auth/login' => $basic)->status_is(200)->json_is('/second_factor/days_left', 22, 'a longer grace in the config: in again, 22 days left') }
        $fs->{factors}{2} = { secret => Hearth::Identity::TOTP::new_secret(), confirmed => 1, last => undef, codes => {} };
        $t->post_ok('/api/v1/auth/login' => $basic)->status_is(403)->json_is('/error', 'needs a second factor', 'with a factor enrolled the grace does not matter: the second step as usual');
        $t->get_ok('/api/v1/auth/second-factor' => $auth->($in->{token}))->json_is('/enrolled', ['totp'])->json_is('/grace_ends_at', undef, 'enrolled: no grace to speak of')->json_like('/required_since', qr/^\d{4}/, 'but still since when');
        delete $fs->{factors}{2}; delete @{ $fs->{accounts}{2} }{qw(second_factor_required second_factor_required_epoch)};
        my $plain = $t->post_ok('/api/v1/auth/login' => $basic)->status_is(200)->tx->res->json; ok !exists $plain->{second_factor}, 'an account that needs none: the answer as before';
        $t->app->hearth({ base_domain => 'example.com', features => { api => {}, login => {}, identity => {}, web => {} } });
    }
    # a realm that switched the factor off: the admin token on the sign-in token alone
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
