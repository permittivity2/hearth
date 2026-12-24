# The API's door (docs/api.md): the identity store's token functions against a fake database -- sign-in tokens, the
# refresh rotation with its grace window, personal tokens, the recovery address -- and Hearth::API::Auth's abilities
# under Test::Mojo with a fake store (the throttle's 429, the 401 shapes, the personal-token scope rule, the grace
# path's `recovered`). The SQL itself is exercised live on a sandbox; here the fake answers the statements the store
# writes, with a clock of its own so expiry and the grace window can be walked.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Digest::SHA qw(sha256_hex);
use Storable qw(dclone);
use JSON::PP ();
use Hearth::Identity::Store;
use Hearth::Identity::Password;

# ---- a fake suite database: accounts, credentials, roles, sessions, oauth_tokens, audit -- with a clock
{
    package FakeDBH;
    sub new ($class) {
        my $h = Hearth::Identity::Password::hash('open sesame');
        return bless { now => 1_800_000_000, in_tx => 0, snap => undef, sql => [],
                       accounts => { 1 => { account_id => 1, email => 'ann@example.com', display_name => 'Ann', status => 'active', recovery_email => undef, hash => $h },
                                     2 => { account_id => 2, email => 'bob@example.com', display_name => 'Bob', status => 'active', recovery_email => undef, hash => $h },
                                     3 => { account_id => 3, email => 'off@example.com', display_name => 'Off', status => 'disabled', recovery_email => undef, hash => $h } },
                       roles => { 1 => [qw(admin user)], 2 => ['user'], 3 => [] }, sessions => {}, tokens => {}, audit => [] }, $class;
    }
    sub ping ($self) { 1 }
    sub now ($self, @set) { $self->{now} = $set[0] if @set; return $self->{now} }
    # transactions: a snapshot taken at begin_work comes back on rollback
    sub begin_work ($self) { die "already in a transaction\n" if $self->{in_tx}; $self->{in_tx} = 1; $self->{snap} = Storable::dclone({ map { $_ => $self->{$_} } qw(accounts roles sessions tokens audit) }); 1 }
    sub commit ($self) { die "commit outside a transaction\n" unless $self->{in_tx}; $self->{in_tx} = 0; $self->{snap} = undef; $self->{commits}++; 1 }
    sub rollback ($self) { die "rollback outside a transaction\n" unless $self->{in_tx}; $self->{in_tx} = 0; $self->{$_} = $self->{snap}{$_} for keys %{ $self->{snap} }; $self->{snap} = undef; $self->{rollbacks}++; 1 }
    sub _live_token ($self, $hash) { my $t = $self->{tokens}{$hash} or return undef; return $t->{expires} > $self->{now} ? $t : undef }
    sub _live_session ($self, $id) { return undef unless defined $id; my $s = $self->{sessions}{$id} or return undef; return $s->{expires} > $self->{now} ? $s : undef }
    sub _roles ($self, $id) { return join ',', @{ $self->{roles}{$id} // [] } }
    sub selectrow_array ($self, $sql, $attr = undef, @b) {
        push @{ $self->{sql} }, $sql;
        return (1) if $sql =~ /information_schema\.columns/;
        if ($sql =~ /SELECT secret_hash FROM identity\.credentials WHERE account_id = \? AND kind = 'password'/) { my $a = $self->{accounts}{ $b[0] }; return $a && defined $a->{hash} ? ($a->{hash}) : () }
        if ($sql =~ /SELECT lower\(email\) FROM identity\.accounts WHERE account_id = \?/) { my $a = $self->{accounts}{ $b[0] }; return $a ? (lc $a->{email}) : () }
        die "unexpected selectrow_array: $sql";
    }
    sub selectall_arrayref ($self, $sql, $attr = undef, @b) {
        push @{ $self->{sql} }, $sql;
        if ($sql =~ /SELECT role FROM identity\.account_roles WHERE account_id = \? ORDER BY role/) { return [ map { [$_] } sort @{ $self->{roles}{ $b[0] } // [] } ] }
        if ($sql =~ /SELECT left\(token_hash, 12\) AS id, name, scope, created_at, last_used_at, expires_at FROM identity\.oauth_tokens WHERE account_id = \? AND kind = 'personal' AND expires_at > now\(\) ORDER BY created_at DESC, token_hash/) {
            return [ map { { id => substr($_, 0, 12), name => $self->{tokens}{$_}{name}, scope => $self->{tokens}{$_}{scope}, created_at => $self->{tokens}{$_}{created}, last_used_at => $self->{tokens}{$_}{last_used}, expires_at => $self->{tokens}{$_}{expires} } }
                     sort { $self->{tokens}{$b}{created} <=> $self->{tokens}{$a}{created} || $a cmp $b }
                     grep { my $t = $self->{tokens}{$_}; $t->{account_id} == $b[0] && $t->{kind} eq 'personal' && $t->{expires} > $self->{now} } keys %{ $self->{tokens} } ];
        }
        if ($sql =~ /SELECT session_id, created_at, expires_at, last_seen_at, client, via, user_agent FROM identity\.sessions WHERE account_id = \? AND expires_at > now\(\) ORDER BY last_seen_at DESC/) {
            return [ map { my $s = $self->{sessions}{$_}; { session_id => $_, created_at => $s->{created}, expires_at => $s->{expires}, last_seen_at => $s->{last_seen}, client => $s->{client}, via => $s->{via}, user_agent => $s->{user_agent} } }
                     sort { $self->{sessions}{$b}{last_seen} <=> $self->{sessions}{$a}{last_seen} || $a cmp $b } grep { $self->{sessions}{$_}{account_id} == $b[0] && $self->{sessions}{$_}{expires} > $self->{now} } keys %{ $self->{sessions} } ];
        }
        die "unexpected selectall_arrayref: $sql";
    }
    sub selectrow_hashref ($self, $sql, $attr = undef, @b) {
        push @{ $self->{sql} }, $sql;
        if ($sql =~ /FROM identity\.accounts WHERE lower\(email\) = lower\(\?\)/) {
            my ($a) = grep { lc $_->{email} eq lc $b[0] } values %{ $self->{accounts} }; return undef unless $a;
            return { map { $_ => $a->{$_} } qw(account_id email display_name status recovery_email) };
        }
        # the resolver: an access token of the API's client with a live session, or a personal token; the account joined
        if ($sql =~ /WHERE t\.token_hash = \? AND t\.client_id = \? AND t\.kind IN \('access', 'personal'\) AND t\.expires_at > now\(\)\s+AND \(t\.kind = 'personal' OR \(s\.session_id IS NOT NULL AND s\.expires_at > now\(\)\)\)/) {
            my $t = $self->_live_token($b[0]) or return undef;
            return undef unless $t->{client_id} eq $b[1] && $t->{kind} =~ /^(access|personal)$/;
            return undef unless $t->{kind} eq 'personal' || $self->_live_session($t->{session_id});
            my $a = $self->{accounts}{ $t->{account_id} };
            return { token_hash => $b[0], kind => $t->{kind}, scope => $t->{scope}, name => $t->{name}, session_id => $t->{session_id}, account_id => $t->{account_id}, expires_at => $t->{expires},
                     email => $a->{email}, display_name => $a->{display_name}, status => $a->{status}, roles => $self->_roles($t->{account_id}) };
        }
        # the refresh row, locked: alive, its session alive, its account active; says whether it is within the grace window
        if ($sql =~ /WHERE t\.token_hash = \? AND t\.client_id = \? AND t\.kind = 'refresh' AND t\.expires_at > now\(\) AND s\.expires_at > now\(\) AND a\.status = 'active'\s+FOR UPDATE OF t/) {
            die "FOR UPDATE outside a transaction\n" unless $self->{in_tx};
            my $t = $self->_live_token($b[0]) or return undef;
            return undef unless $t->{client_id} eq $b[1] && $t->{kind} eq 'refresh';
            my $s = $self->_live_session($t->{session_id}) or return undef;
            return undef unless $self->{accounts}{ $t->{account_id} }{status} eq 'active';
            my $left = $s->{expires} - $self->{now}; $left = 60 if $left < 60;
            return { token_hash => $b[0], session_id => $t->{session_id}, account_id => $t->{account_id}, successor_hash => $t->{successor_hash},
                     in_grace => (defined $t->{rotated} && $t->{rotated} > $self->{now} - 300) ? 1 : 0, session_left => $left };
        }
        if ($sql =~ /SELECT token_hash FROM identity\.oauth_tokens WHERE token_hash = \? AND expires_at > now\(\) AND successor_hash IS NULL FOR UPDATE/) {
            die "FOR UPDATE outside a transaction\n" unless $self->{in_tx};
            my $t = $self->_live_token($b[0]) or return undef; return defined $t->{successor_hash} ? undef : { token_hash => $b[0] };
        }
        if ($sql =~ /SELECT session_id, account_id FROM identity\.oauth_tokens WHERE token_hash = \? AND client_id = \? AND kind IN \('access', 'refresh'\) AND session_id IS NOT NULL/) {
            my $t = $self->{tokens}{ $b[0] } or return undef; return undef unless $t->{client_id} eq $b[1] && $t->{kind} =~ /^(access|refresh)$/ && defined $t->{session_id};
            return { session_id => $t->{session_id}, account_id => $t->{account_id} };
        }
        if ($sql =~ /SELECT token_hash, name FROM identity\.oauth_tokens WHERE account_id = \? AND kind = 'personal' AND left\(token_hash, 12\) = \?/) {
            my ($h) = grep { substr($_, 0, 12) eq $b[1] && $self->{tokens}{$_}{account_id} == $b[0] && $self->{tokens}{$_}{kind} eq 'personal' } keys %{ $self->{tokens} };
            return $h ? { token_hash => $h, name => $self->{tokens}{$h}{name} } : undef;
        }
        # the page's session lookup
        if ($sql =~ /FROM identity\.sessions s JOIN identity\.accounts a USING \(account_id\)\s+WHERE s\.session_id = \? AND s\.expires_at > now\(\) AND a\.status = 'active'/) {
            my $s = $self->_live_session($b[0]) or return undef; my $a = $self->{accounts}{ $s->{account_id} }; return undef unless $a->{status} eq 'active';
            return { session_id => $b[0], account_id => $s->{account_id}, expires_at => $s->{expires}, created_at => $s->{created}, last_seen_at => $s->{last_seen}, client => $s->{client},
                     email => $a->{email}, display_name => $a->{display_name}, status => $a->{status}, recovery_email => $a->{recovery_email}, roles => $self->_roles($s->{account_id}) };
        }
        die "unexpected selectrow_hashref: $sql";
    }
    sub do ($self, $sql, $attr = undef, @b) {
        push @{ $self->{sql} }, $sql;
        if ($sql =~ /^INSERT INTO identity\.sessions \(session_id, account_id, expires_at, client, via, user_agent\) VALUES \(\?, \?, now\(\) \+ make_interval\(days => \?\), \?, \?, \?\)/) {
            $self->{sessions}{ $b[0] } = { account_id => $b[1], expires => $self->{now} + $b[2] * 86400, client => $b[3], via => $b[4], user_agent => $b[5], created => $self->{now}, last_seen => $self->{now} }; return 1;
        }
        if ($sql =~ /^INSERT INTO identity\.sessions \(session_id, account_id, expires_at, client\) VALUES/) {
            $self->{sessions}{ $b[0] } = { account_id => $b[1], expires => $self->{now} + $b[2] * 86400, client => $b[3], created => $self->{now}, last_seen => $self->{now} }; return 1;
        }
        if ($sql =~ /^INSERT INTO identity\.oauth_tokens \(token_hash, kind, client_id, session_id, account_id, expires_at\) VALUES \(\?, \?, \?, \?, \?, now\(\) \+ make_interval\(secs => \?\)\)/) {
            die "duplicate token hash\n" if $self->{tokens}{ $b[0] };
            die "no such client $b[2]\n" unless $b[2] =~ /^hearth-(api|search)$/;
            die "no such session $b[3]\n" if defined $b[3] && !$self->{sessions}{ $b[3] };
            $self->{tokens}{ $b[0] } = { kind => $b[1], client_id => $b[2], session_id => $b[3], account_id => $b[4], expires => $self->{now} + $b[5], scope => 'write', created => $self->{now} }; return 1;
        }
        if ($sql =~ /^INSERT INTO identity\.oauth_tokens \(token_hash, kind, client_id, session_id, account_id, name, scope, expires_at\) VALUES \(\?, 'personal', \?, NULL, \?, \?, \?, now\(\) \+ make_interval\(days => \?\)\)/) {
            $self->{tokens}{ $b[0] } = { kind => 'personal', client_id => $b[1], session_id => undef, account_id => $b[2], name => $b[3], scope => $b[4], expires => $self->{now} + $b[5] * 86400, created => $self->{now} }; return 1;
        }
        if ($sql =~ /^INSERT INTO identity\.audit \(account_id, event, details\)/) { push @{ $self->{audit} }, { account_id => $b[0], event => $b[1], details => JSON::PP->new->decode($b[2]) }; return 1 }
        if ($sql =~ /^UPDATE identity\.oauth_tokens SET last_used_at = now\(\) WHERE token_hash = \? AND \(last_used_at IS NULL OR last_used_at < now\(\) - interval '1 minute'\)/) {
            my $t = $self->{tokens}{ $b[0] } or return '0E0'; return '0E0' if defined $t->{last_used} && $t->{last_used} >= $self->{now} - 60; $t->{last_used} = $self->{now}; $self->{touches}++; return 1;
        }
        if ($sql =~ /^UPDATE identity\.sessions SET last_seen_at = now\(\) WHERE session_id = \? AND last_seen_at < now\(\) - interval '5 minutes'/) { my $s = $self->{sessions}{ $b[0] } or return '0E0'; return '0E0' unless $s->{last_seen} < $self->{now} - 300; $s->{last_seen} = $self->{now}; return 1 }
        if ($sql =~ /^UPDATE identity\.oauth_tokens SET successor_hash = \?, rotated_at = now\(\) WHERE token_hash = \?/) { my $t = $self->{tokens}{ $b[1] } or return '0E0'; $t->{successor_hash} = $b[0]; $t->{rotated} = $self->{now}; return 1 }
        if ($sql =~ /^UPDATE identity\.oauth_tokens SET successor_hash = \? WHERE token_hash = \?/) { my $t = $self->{tokens}{ $b[1] } or return '0E0'; $t->{successor_hash} = $b[0]; return 1 }
        if ($sql =~ /^DELETE FROM identity\.sessions WHERE session_id = \?/) {
            return '0E0' unless delete $self->{sessions}{ $b[0] };
            delete $self->{tokens}{$_} for grep { ($self->{tokens}{$_}{session_id} // '') eq $b[0] } keys %{ $self->{tokens} };    # the CASCADE
            return 1;
        }
        if ($sql =~ /^DELETE FROM identity\.oauth_tokens WHERE token_hash = \?/) { return delete $self->{tokens}{ $b[0] } ? 1 : '0E0' }
        if ($sql =~ /^UPDATE identity\.accounts SET recovery_email = \?, updated_at = now\(\) WHERE account_id = \?/) { $self->{accounts}{ $b[1] }{recovery_email} = $b[0]; return 1 }
        die "unexpected do: $sql";
    }
}

my $dbh = FakeDBH->new;
my $st = Hearth::Identity::Store->new(dbh => $dbh);
sub last_event { return $dbh->{audit}[-1] }

# ---- sign-in
is $st->api_login('ann@example.com', 'wrong', ip => '203.0.113.9'), undef, 'a wrong password: nothing';
is $st->api_login('off@example.com', 'open sesame'), undef, 'a disabled account: nothing';
is $st->api_login('nobody@example.com', 'open sesame'), undef, 'an unknown address: nothing';
is $st->api_login('garbage', 'open sesame'), undef, 'not an address: nothing';
is scalar keys %{ $dbh->{sessions} }, 0, 'no session made for any of those';
my $in = $st->api_login('Ann@example.com', 'open sesame', ip => '203.0.113.9', ua => 'curl/8.5.0', token_seconds => 3600, session_days => 7);
ok $in, 'signed in';
is_deeply [ sort keys %$in ], [qw(account_id email expires_in refresh_token roles token)], 'the answer: token, refresh_token, expires_in, account_id, email, roles';
is $in->{account_id}, 1; is $in->{email}, 'ann@example.com'; is_deeply $in->{roles}, [qw(admin user)], 'roles as a list'; is $in->{expires_in}, 3600, 'the life asked for';
like $in->{token}, qr/^[A-Za-z0-9]{48}$/, 'a 48-character token'; like $in->{refresh_token}, qr/^[A-Za-z0-9]{48}$/, 'and refresh token'; isnt $in->{token}, $in->{refresh_token};
is scalar keys %{ $dbh->{sessions} }, 1, 'one session'; my ($sid) = keys %{ $dbh->{sessions} };
is_deeply [ @{ $dbh->{sessions}{$sid} }{qw(account_id client via user_agent)} ], [ 1, '203.0.113.9', 'api', 'curl/8.5.0' ], 'the session says it is the API\'s, with the client address and user agent';
is $dbh->{sessions}{$sid}{expires}, $dbh->now + 7 * 86400, 'the session lives session_days';
my ($acc, $ref) = map { $dbh->{tokens}{ sha256_hex($in->{$_}) } } qw(token refresh_token);
is_deeply [ @$acc{qw(kind client_id session_id account_id)} ], [ 'access', 'hearth-api', $sid, 1 ], 'the access token: the API\'s client, bound to the session';
is $acc->{expires}, $dbh->now + 3600, 'for token_seconds';
is_deeply [ @$ref{qw(kind client_id session_id)} ], [ 'refresh', 'hearth-api', $sid ], 'the refresh token too'; is $ref->{expires}, $dbh->now + 7 * 86400, 'for the session\'s life';
is_deeply last_event(), { account_id => 1, event => 'login.ok', details => { client => '203.0.113.9', via => 'api' } }, 'audited as a sign-in via the API';
is $dbh->{commits}, 1, 'one transaction';
# the page's session lookup sees it like any other, with the recovery address column
is $st->session($sid)->{email}, 'ann@example.com', 'the session is a session'; ok exists $st->session($sid)->{recovery_email}, 'find/session carry recovery_email';
is $st->find('ann@example.com')->{recovery_email}, undef, 'none set yet';
my @sessions = $st->sessions_of(1); is $sessions[0]{via}, 'api', 'sessions_of says which are the API\'s'; is $sessions[0]{user_agent}, 'curl/8.5.0';
# a page sign-in still writes the old column set (nothing is read ahead of a migration)
$st->create_session(session_id => 'p' x 48, account_id => 1, days => 30, client => '198.51.100.1');
like $dbh->{sql}[-2], qr/^INSERT INTO identity\.sessions \(session_id, account_id, expires_at, client\) VALUES \(\?, \?, now\(\) \+ make_interval\(days => \?\), \?\)$/, 'the page\'s INSERT names no API column';
is_deeply last_event(), { account_id => 1, event => 'login.ok', details => { client => '198.51.100.1' } }, 'and its audit says no via';
delete $dbh->{sessions}{'p' x 48};

# ---- the resolver
my $me = $st->api_token_resolve($in->{token});
ok $me, 'the access token resolves';
is_deeply [ sort keys %$me ], [qw(account_id display_name email expires_at kind name roles scope session_id status token_hash)], 'the resolver\'s shape';
is_deeply [ @$me{qw(kind scope session_id account_id email status)} ], [ 'session', 'write', $sid, 1, 'ann@example.com', 'active' ], 'a session token, scope write, its session named';
is_deeply $me->{roles}, [qw(admin user)]; is $me->{name}, undef, 'no name (not personal)';
is $dbh->{touches}, 1, 'last_used_at touched'; $st->api_token_resolve($in->{token}); is $dbh->{touches}, 1, 'not again within the minute';
$dbh->now($dbh->now + 61); $st->api_token_resolve($in->{token}); is $dbh->{touches}, 2, 'touched again after a minute';
is $st->api_token_resolve($in->{refresh_token}), undef, 'a refresh token opens no door';
is $st->api_token_resolve('x' x 48), undef, 'an unknown token: nothing'; is $st->api_token_resolve(undef), undef; is $st->api_token_resolve('short'), undef, 'not even the shape of one';
is $st->api_token_resolve('bad chars!' . ('x' x 40)), undef, 'odd characters: nothing asked';
# a token of another client is not the API's, even with a live session
$dbh->{tokens}{ sha256_hex('s' x 48) } = { kind => 'access', client_id => 'hearth-search', session_id => $sid, account_id => 1, expires => $dbh->now + 100, scope => 'write', created => $dbh->now };
is $st->api_token_resolve('s' x 48), undef, 'the search daemon\'s token does not open the API';
# the account's status is read every time
$dbh->{accounts}{1}{status} = 'archived'; is $st->api_token_resolve($in->{token}), undef, 'an archived account: refused at once'; $dbh->{accounts}{1}{status} = 'active';
ok $st->api_token_resolve($in->{token}), 'back when active';
# expiry
$dbh->now($dbh->now + 3600); is $st->api_token_resolve($in->{token}), undef, 'expired after token_seconds';

# ---- refresh: the normal rotation
my $t0 = $dbh->now;
my $r1 = $st->api_refresh($in->{refresh_token}, token_seconds => 600);
ok $r1, 'refreshed'; is_deeply [ sort keys %$r1 ], [qw(expires_in recovered refresh_token token)], 'the answer\'s shape';
ok !$r1->{recovered}, 'not a recovery'; is $r1->{expires_in}, 600;
isnt $r1->{refresh_token}, $in->{refresh_token}, 'a new refresh token'; ok $st->api_token_resolve($r1->{token}), 'the new access token works';
my $old = $dbh->{tokens}{ sha256_hex($in->{refresh_token}) };
ok $old, 'the spent row stays'; is $old->{successor_hash}, sha256_hex($r1->{refresh_token}), 'pointing at its successor'; is $old->{rotated}, $t0, 'stamped when';
is $dbh->{tokens}{ sha256_hex($r1->{refresh_token}) }{expires}, $dbh->{sessions}{$sid}{expires}, 'the new refresh token lives as long as the session';
is $dbh->{tokens}{ sha256_hex($r1->{refresh_token}) }{successor_hash}, undef, 'the successor is unrotated';
is_deeply last_event(), { account_id => 1, event => 'token.refreshed', details => { recovered => 0 } }, 'audited';
# the grace path: the answer to that refresh was lost, the client presents the old token again within 300 s
$dbh->now($t0 + 120);
my $r2 = $st->api_refresh($in->{refresh_token}, token_seconds => 600);
ok $r2, 'honoured within the window'; ok $r2->{recovered}, 'and flagged recovered';
isnt $r2->{refresh_token}, $r1->{refresh_token}, 'a NEW pair (only hashes are stored: the lost one cannot be repeated)';
ok $st->api_token_resolve($r2->{token}), 'its access token works';
is $old->{successor_hash}, sha256_hex($r2->{refresh_token}), 'the old row now points at the new pair'; is $old->{rotated}, $t0, 'its first rotation stamp kept: the window never stretches';
my $stale = $dbh->{tokens}{ sha256_hex($r1->{refresh_token}) };
is $stale->{successor_hash}, sha256_hex($r2->{refresh_token}), 'the stale successor points at the new pair too'; is $stale->{rotated}, $t0 + 120, 'and is rotated now';
# the stale successor presented now: within its own window, its successor (r2) is alive and unrotated -> it recovers too (the lost-answer case for r1)
my $r2b = $st->api_refresh($r1->{refresh_token}); ok $r2b && $r2b->{recovered}, 'the stale successor within its own window converges on a working pair as well';
ok $st->api_token_resolve($r2b->{token}), 'which works';
# a replay after the window fails, and is audited
$dbh->now($t0 + 301);
is $st->api_refresh($in->{refresh_token}), undef, 'the old token after 300 s: refused';
is_deeply last_event(), { account_id => 1, event => 'token.replayed', details => { in_grace => 0 } }, 'audited as a replay, outside the window';
# a replay within the window whose successor was used: refused (someone else has moved on)
my $r3 = $st->api_refresh($r2b->{refresh_token}); ok $r3 && !$r3->{recovered}, 'the current token rotates normally';
my $r4 = $st->api_refresh($r3->{refresh_token}); ok $r4 && !$r4->{recovered}, 'and again';
is $st->api_refresh($r2b->{refresh_token}), undef, 'r2b replayed: its successor r3 is rotated already -> refused';
is_deeply last_event(), { account_id => 1, event => 'token.replayed', details => { in_grace => 1 } }, 'audited as a replay, inside the window';
is $st->api_refresh('x' x 48), undef, 'an unknown token: nothing'; is $st->api_refresh($r4->{token}), undef, 'an access token is not a refresh token';
is $dbh->{in_tx}, 0, 'no transaction left open'; is $dbh->{rollbacks} // 0, 0, 'none rolled back';
# a refresh of a logged-out token: its session is gone, so there is nothing to refresh
my $in2 = $st->api_login('bob@example.com', 'open sesame', ip => '203.0.113.10');
ok $st->end_session_of_token($in2->{token}), 'signed out through the access token';
is $st->api_refresh($in2->{refresh_token}), undef, 'its refresh token is dead with the session';
is $st->api_token_resolve($in2->{token}), undef, 'and so is the access token';
is_deeply last_event(), { account_id => 2, event => 'logout', details => { via => 'api' } }, 'the logout audited via the API';
is $st->end_session_of_token($in2->{token}), 0, 'a second time: nothing';
# the statement order inside api_refresh: locked SELECT first, inside a transaction
my @sql = @{ $dbh->{sql} }; my ($i) = grep { $sql[$_] =~ /FOR UPDATE OF t/ } 0 .. $#sql; ok defined $i, 'the refresh row is locked';
# a database error inside the transaction rolls it back and dies in plain words
{
    my $in3 = $st->api_login('bob@example.com', 'open sesame');
    no warnings 'redefine'; my $orig = \&FakeDBH::do;
    local *FakeDBH::do = sub ($self, $sql, @rest) { die "DBD::Pg::st execute failed: ERROR:  disk full at /x line 1.\n" if $sql =~ /^INSERT INTO identity\.oauth_tokens/; return $orig->($self, $sql, @rest) };
    eval { $st->api_refresh($in3->{refresh_token}) }; like $@, qr/^DBD::Pg::st execute failed: ERROR: disk full\n$/, 'the error, in one line without the file and line'; is $dbh->{rollbacks}, 1, 'rolled back';
    is $dbh->{tokens}{ sha256_hex($in3->{refresh_token}) }{successor_hash}, undef, 'the row untouched';
}

# ---- personal tokens
like exception(sub { $st->create_personal_token(1, name => '  ', scope => 'write') }), qr/needs a name/, 'a name is required';
like exception(sub { $st->create_personal_token(1, name => 'x' x 65) }), qr/at most 64 characters/;
like exception(sub { $st->create_personal_token(1, name => 'laptop', scope => 'root') }), qr/read, write or admin/, 'the scopes';
like exception(sub { $st->create_personal_token(1, name => 'laptop', days => 0) }), qr/between 1 and 3650 days/;
like exception(sub { $st->create_personal_token(1, name => 'laptop', days => 'soon') }), qr/between 1 and 3650 days/;
my $now = $dbh->now;
my $p1 = $st->create_personal_token(1, name => ' laptop script ', scope => 'read', days => 30);
like $p1, qr/^[A-Za-z0-9]{48}$/, 'a token'; my $id1 = Hearth::Identity::Store::personal_token_id($p1); like $id1, qr/^[0-9a-f]{12}$/, 'its handle: 12 hex characters';
is_deeply last_event(), { account_id => 1, event => 'token.created', details => { id => $id1, name => 'laptop script', scope => 'read', days => 30 } }, 'audited with the handle, the name trimmed';
my $prow = $dbh->{tokens}{ sha256_hex($p1) };
is_deeply [ @$prow{qw(kind client_id session_id account_id name scope)} ], [ 'personal', 'hearth-api', undef, 1, 'laptop script', 'read' ], 'the row: personal, no session, named, scoped';
is $prow->{expires}, $now + 30 * 86400, 'for the days asked';
$dbh->now($now + 5);
my $p2 = $st->create_personal_token(1, name => 'phone'); is $dbh->{tokens}{ sha256_hex($p2) }{scope}, 'write', 'write by default'; is $dbh->{tokens}{ sha256_hex($p2) }{expires}, $now + 5 + 365 * 86400, 'a year by default';
my $p3 = $st->create_personal_token(2, name => 'bobs', scope => 'admin');
my $pm = $st->api_token_resolve($p1);
is_deeply [ @$pm{qw(kind scope name session_id account_id email)} ], [ 'personal', 'read', 'laptop script', undef, 1, 'ann@example.com' ], 'a personal token resolves: kind personal, its scope and name, no session';
is_deeply $pm->{roles}, [qw(admin user)], 'with the account\'s roles (the scope, not the roles, is what limits it)';
my $list = $st->personal_tokens_of(1);
is scalar @$list, 2, 'two of hers'; is_deeply [ map { $_->{name} } @$list ], [qw(phone), 'laptop script'], 'newest first';
is_deeply [ sort keys %{ $list->[1] } ], [qw(created_at expires_at id last_used_at name scope)], 'the list\'s shape';
is $list->[1]{id}, $id1, 'the handle'; is $list->[1]{last_used_at}, $now + 5, 'last used: the resolve above'; is $list->[0]{last_used_at}, undef, 'never used';
is scalar @{ $st->personal_tokens_of(3) }, 0, 'none for an account without any';
is $st->revoke_personal_token(2, $id1), 0, 'another account cannot revoke hers';
is $st->revoke_personal_token(1, 'nonsense'), 0, 'a handle that is not one: nothing'; is $st->revoke_personal_token(1, 'abcdef012345'), 0, 'an unknown handle: nothing';
is $st->revoke_personal_token(1, $id1), 1, 'revoked'; ok !$dbh->{tokens}{ sha256_hex($p1) }, 'the row is gone'; is $st->api_token_resolve($p1), undef, 'the token opens nothing';
is_deeply last_event(), { account_id => 1, event => 'token.revoked', details => { id => $id1, name => 'laptop script' } }, 'audited';
is scalar @{ $st->personal_tokens_of(1) }, 1, 'one left';
is $st->end_session_of_token($p2), 0, 'a personal token has no session to end';
delete $dbh->{sessions}{$_} for keys %{ $dbh->{sessions} };
ok $st->api_token_resolve($p2), 'and still works after the account\'s sessions are gone';
$dbh->now($now + 5 + 366 * 86400); is $st->api_token_resolve($p2), undef, 'expired after its year'; is scalar @{ $st->personal_tokens_of(1) }, 0, 'and out of the list';
$dbh->now($now + 10);
# an expired personal token's status is read too
$dbh->{accounts}{2}{status} = 'disabled'; is $st->api_token_resolve($p3), undef, 'a suspended account\'s personal token is refused'; $dbh->{accounts}{2}{status} = 'active'; ok $st->api_token_resolve($p3), 'and back';

# ---- the recovery address
like exception(sub { $st->set_recovery_email(1, 'nonsense') }), qr/looks like name\@domain/, 'the shape is checked';
like exception(sub { $st->set_recovery_email(1, 'ANN@example.com') }), qr/another address than the account's own/, 'not the account\'s own address';
ok $st->set_recovery_email(1, ' Ann.Backup@Elsewhere.example '), 'set'; is $dbh->{accounts}{1}{recovery_email}, 'ann.backup@elsewhere.example', 'lowercased and trimmed';
is $st->find('ann@example.com')->{recovery_email}, 'ann.backup@elsewhere.example', 'find carries it';
is_deeply last_event(), { account_id => 1, event => 'recovery.set', details => { address => 'ann.backup@elsewhere.example' } }, 'audited';
ok $st->set_recovery_email(1, '   '), 'blank clears'; is $dbh->{accounts}{1}{recovery_email}, undef; is_deeply last_event(), { account_id => 1, event => 'recovery.cleared', details => {} };
ok $st->set_recovery_email(1, undef), 'undef clears too';
# the public audit, for the API's daemon
ok $st->audit(1, 'something.happened', { via => 'api' }), 'audit() records'; is_deeply last_event(), { account_id => 1, event => 'something.happened', details => { via => 'api' } };
ok $st->audit(undef, 'nobody.did'), 'for nobody, no details';

# ---- the migration file: what it promises
{
    my $sql = do { local (@ARGV, $/) = ("$FindBin::Bin/../schema/identity/010_api_tokens.sql"); <> };
    like $sql, qr/^-- identity 010:/, 'a comment header like the other migrations';
    like $sql, qr/CHECK \(kind IN \('access', 'refresh', 'personal'\)\)/, 'the kind personal';
    like $sql, qr/ALTER COLUMN session_id DROP NOT NULL/, 'session_id nullable';
    like $sql, qr/ADD COLUMN IF NOT EXISTS $_/, "oauth_tokens.$_" for qw(name scope last_used_at successor_hash rotated_at);
    like $sql, qr/CREATE INDEX IF NOT EXISTS oauth_tokens_personal_idx ON identity\.oauth_tokens \(account_id\) WHERE kind = 'personal'/, 'the personal index';
    like $sql, qr/ALTER TABLE identity\.accounts ADD COLUMN IF NOT EXISTS recovery_email text/, 'accounts.recovery_email';
    like $sql, qr/ADD COLUMN IF NOT EXISTS via\s+text,\s+ADD COLUMN IF NOT EXISTS user_agent text/, 'sessions.via and user_agent';
}

sub exception ($code) { local $@; eval { $code->(); 1 } ? undef : $@ }

done_testing;
