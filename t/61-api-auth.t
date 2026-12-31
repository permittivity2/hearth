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
        if ($sql =~ /WHERE t\.token_hash = \? AND \(\(t\.client_id = \? AND t\.kind IN \('access', 'personal', 'admin'\)\) OR t\.kind = 'app'\) AND t\.expires_at > now\(\)\s+AND \(t\.kind IN \('personal', 'app'\) OR \(s\.session_id IS NOT NULL AND s\.expires_at > now\(\)\)\)/) {
            my $t = $self->_live_token($b[0]) or return undef;
            return undef unless $t->{client_id} eq $b[1] && $t->{kind} =~ /^(access|personal|admin)$/;
            return undef unless $t->{kind} eq 'personal' || $self->_live_session($t->{session_id});
            my $a = $self->{accounts}{ $t->{account_id} };
            return { token_hash => $b[0], kind => $t->{kind}, scope => $t->{scope}, name => $t->{name}, session_id => $t->{session_id}, account_id => $t->{account_id}, expires_at => $t->{expires},
                     email => $a->{email}, display_name => $a->{display_name}, status => $a->{status}, roles => $self->_roles($t->{account_id}) };
        }
        # the refresh row, locked: alive, its session alive, its account active; says whether it is within the grace window
        if ($sql =~ /WHERE t\.token_hash = \? AND t\.client_id = \? AND t\.kind = 'refresh' AND t\.expires_at > now\(\) AND s\.expires_at > now\(\) AND a\.status = 'active'(?: AND a\.locked_at IS NULL)?\s+FOR UPDATE OF t/) {
            die "FOR UPDATE outside a transaction\n" unless $self->{in_tx};
            my $t = $self->_live_token($b[0]) or return undef;
            return undef unless $t->{client_id} eq $b[1] && $t->{kind} eq 'refresh';
            my $s = $self->_live_session($t->{session_id}) or return undef;
            return undef unless $self->{accounts}{ $t->{account_id} }{status} eq 'active';
            my $left = $s->{expires} - $self->{now}; $left = 60 if $left < 60;
            return { token_hash => $b[0], session_id => $t->{session_id}, account_id => $t->{account_id}, successor_hash => $t->{successor_hash}, scope => $t->{scope},
                     in_grace => (defined $t->{rotated} && $t->{rotated} > $self->{now} - 300) ? 1 : 0, session_left => $left };
        }
        if ($sql =~ /SELECT token_hash FROM identity\.oauth_tokens WHERE token_hash = \? AND expires_at > now\(\) AND successor_hash IS NULL FOR UPDATE/) {
            die "FOR UPDATE outside a transaction\n" unless $self->{in_tx};
            my $t = $self->_live_token($b[0]) or return undef; return defined $t->{successor_hash} ? undef : { token_hash => $b[0] };
        }
        if ($sql =~ /SELECT session_id, account_id FROM identity\.oauth_tokens WHERE token_hash = \? AND client_id = \? AND kind IN \('access', 'refresh', 'admin'\) AND session_id IS NOT NULL/) {
            my $t = $self->{tokens}{ $b[0] } or return undef; return undef unless $t->{client_id} eq $b[1] && $t->{kind} =~ /^(access|refresh|admin)$/ && defined $t->{session_id};
            return { session_id => $t->{session_id}, account_id => $t->{account_id} };
        }
        if ($sql =~ /SELECT token_hash, name FROM identity\.oauth_tokens WHERE account_id = \? AND kind = 'personal' AND left\(token_hash, 12\) = \?/) {
            my ($h) = grep { substr($_, 0, 12) eq $b[1] && $self->{tokens}{$_}{account_id} == $b[0] && $self->{tokens}{$_}{kind} eq 'personal' } keys %{ $self->{tokens} };
            return $h ? { token_hash => $h, name => $self->{tokens}{$h}{name} } : undef;
        }
        # the page's session lookup
        # (the stored id is the cookie's or its 'sha256:' hash: the lookup binds both, Store::_sid_pair)
        if ($sql =~ /FROM identity\.sessions s JOIN identity\.accounts a USING \(account_id\)\s+WHERE s\.session_id IN \(\?, \?\) AND s\.expires_at > now\(\) AND a\.status = 'active'/) {
            my ($sid) = grep { $self->{sessions}{$_} } @b[0, 1]; $sid // return undef;
            my $s = $self->_live_session($sid) or return undef; my $a = $self->{accounts}{ $s->{account_id} }; return undef unless $a->{status} eq 'active';
            return { session_id => $sid, account_id => $s->{account_id}, expires_at => $s->{expires}, created_at => $s->{created}, last_seen_at => $s->{last_seen}, client => $s->{client},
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
        if ($sql =~ /^INSERT INTO identity\.oauth_tokens \(token_hash, kind, client_id, session_id, account_id, expires_at(, scope)?\) VALUES \(\?, \?, \?, \?, \?, now\(\) \+ make_interval\(secs => \?\)(, \?)?\)/) {
            my $scoped = $1 ? 1 : 0; die "the scope column named without a value\n" if $scoped xor defined $2;
            die "duplicate token hash\n" if $self->{tokens}{ $b[0] };
            die "no such client $b[2]\n" unless $b[2] =~ /^hearth-(api|search)$/;
            die "no such session $b[3]\n" if defined $b[3] && !$self->{sessions}{ $b[3] };
            die "a scope is read, write or admin\n" if $scoped && ($b[6] // '') !~ /^(read|write|admin)$/;
            $self->{tokens}{ $b[0] } = { kind => $b[1], client_id => $b[2], session_id => $b[3], account_id => $b[4], expires => $self->{now} + $b[5], scope => ($scoped ? $b[6] : 'write'), created => $self->{now} }; return 1;
        }
        if ($sql =~ /^INSERT INTO identity\.oauth_tokens \(token_hash, kind, client_id, session_id, account_id, name, scope, expires_at\) VALUES \(\?, 'personal', \?, NULL, \?, \?, \?, now\(\) \+ make_interval\(days => \?\)\)/) {
            $self->{tokens}{ $b[0] } = { kind => 'personal', client_id => $b[1], session_id => undef, account_id => $b[2], name => $b[3], scope => $b[4], expires => $self->{now} + $b[5] * 86400, created => $self->{now} }; return 1;
        }
        if ($sql =~ /^INSERT INTO identity\.audit \(account_id, event, details\)/) { push @{ $self->{audit} }, { account_id => $b[0], event => $b[1], details => JSON::PP->new->decode($b[2]) }; return 1 }
        if ($sql =~ /^UPDATE identity\.oauth_tokens SET last_used_at = now\(\) WHERE token_hash = \? AND \(last_used_at IS NULL OR last_used_at < now\(\) - interval '1 minute'\)/) {
            my $t = $self->{tokens}{ $b[0] } or return '0E0'; return '0E0' if defined $t->{last_used} && $t->{last_used} >= $self->{now} - 60; $t->{last_used} = $self->{now}; $self->{touches}++; return 1;
        }
        if ($sql =~ /^UPDATE identity\.sessions SET last_seen_at = now\(\) WHERE session_id IN \(\?, \?\) AND last_seen_at < now\(\) - interval '5 minutes'/) { my ($sid) = grep { $self->{sessions}{$_} } @b[0, 1]; my $s = defined $sid ? $self->{sessions}{$sid} : undef or return '0E0'; return '0E0' unless $s->{last_seen} < $self->{now} - 300; $s->{last_seen} = $self->{now}; return 1 }
        if ($sql =~ /^UPDATE identity\.oauth_tokens SET successor_hash = \?, rotated_at = now\(\) WHERE token_hash = \?/) { my $t = $self->{tokens}{ $b[1] } or return '0E0'; $t->{successor_hash} = $b[0]; $t->{rotated} = $self->{now}; return 1 }
        if ($sql =~ /^UPDATE identity\.oauth_tokens SET successor_hash = \? WHERE token_hash = \?/) { my $t = $self->{tokens}{ $b[1] } or return '0E0'; $t->{successor_hash} = $b[0]; return 1 }
        if ($sql =~ /^DELETE FROM identity\.sessions WHERE session_id = \?/) {
            return '0E0' unless delete $self->{sessions}{ $b[0] };
            delete $self->{tokens}{$_} for grep { ($self->{tokens}{$_}{session_id} // '') eq $b[0] } keys %{ $self->{tokens} };    # the CASCADE
            return 1;
        }
        if ($sql =~ /^DELETE FROM identity\.oauth_tokens WHERE token_hash = \?/) { return delete $self->{tokens}{ $b[0] } ? 1 : '0E0' }
        if ($sql =~ /^UPDATE identity\.accounts SET recovery_email = \?, updated_at = now\(\) WHERE account_id = \?/) { $self->{accounts}{ $b[1] }{recovery_email} = $b[0]; return 1 }
        # identity 013: another recovery address is unconfirmed, its confirmation links and the mail factor on the old one go
        if ($sql =~ /^UPDATE identity\.accounts SET recovery_email_confirmed_at = NULL WHERE account_id = \?/) { delete $self->{accounts}{ $b[0] }{recovery_email_confirmed_at}; return 1 }
        if ($sql =~ /^UPDATE identity\.tokens SET used_at = now\(\) WHERE account_id = \? AND kind = 'confirm' AND used_at IS NULL/) { return '0E0' }
        if ($sql =~ /^DELETE FROM identity\.second_factors WHERE account_id = \? AND kind = 'mail'/) { return '0E0' }
        if ($sql =~ /^UPDATE identity\.accounts SET updated_at = now\(\) WHERE account_id = \?/) { return 1 }     # the account's stamp (Store::touch_access)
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
is_deeply [ sort keys %$in ], [qw(account_id email expires_in refresh_token roles scope token)], 'the answer: token, refresh_token, expires_in, account_id, email, roles, scope';
is $in->{account_id}, 1; is $in->{email}, 'ann@example.com'; is_deeply $in->{roles}, [qw(admin user)], 'roles as a list'; is $in->{expires_in}, 3600, 'the life asked for';
is $in->{scope}, 'write', 'an administrator\'s sign-in token is write like anyone\'s: the admin abilities take the one-hour admin token of the step-up';
like $in->{token}, qr/^[A-Za-z0-9]{48}$/, 'a 48-character token'; like $in->{refresh_token}, qr/^[A-Za-z0-9]{48}$/, 'and refresh token'; isnt $in->{token}, $in->{refresh_token};
is scalar keys %{ $dbh->{sessions} }, 1, 'one session'; my ($sid) = keys %{ $dbh->{sessions} };
is_deeply [ @{ $dbh->{sessions}{$sid} }{qw(account_id client via user_agent)} ], [ 1, '203.0.113.9', 'api', 'curl/8.5.0' ], 'the session says it is the API\'s, with the client address and user agent';
is $dbh->{sessions}{$sid}{expires}, $dbh->now + 7 * 86400, 'the session lives session_days';
my ($acc, $ref) = map { $dbh->{tokens}{ sha256_hex($in->{$_}) } } qw(token refresh_token);
is_deeply [ @$acc{qw(kind client_id session_id account_id scope)} ], [ 'access', 'hearth-api', $sid, 1, 'write' ], 'the access token: the API\'s client, bound to the session, scope write';
is $acc->{expires}, $dbh->now + 3600, 'for token_seconds';
is_deeply [ @$ref{qw(kind client_id session_id scope)} ], [ 'refresh', 'hearth-api', $sid, 'write' ], 'the refresh token too'; is $ref->{expires}, $dbh->now + 7 * 86400, 'for the session\'s life';
is_deeply last_event(), { account_id => 1, event => 'login.ok', details => { client => '203.0.113.9', via => 'api' } }, 'audited as a sign-in via the API';
is $dbh->{commits}, 1, 'one transaction';
# a plain account's sign-in token is write
{ my $b = $st->api_login('bob@example.com', 'open sesame'); is $b->{scope}, 'write', 'a plain account\'s sign-in token: write'; is $dbh->{tokens}{ sha256_hex($b->{token}) }{scope}, 'write'; $st->end_session_of_token($b->{token}) }
# the search daemon's and the login's tokens name no scope column (nothing read ahead of a migration): the default is what they get
$st->create_oauth_token(token => 'q' x 48, kind => 'access', client_id => 'hearth-search', session_id => $sid, account_id => 1, seconds => 120);
like $dbh->{sql}[-1], qr/\(token_hash, kind, client_id, session_id, account_id, expires_at\) VALUES \(\?, \?, \?, \?, \?, now\(\) \+ make_interval\(secs => \?\)\)$/, 'an INSERT without the scope column';
is $dbh->{tokens}{ sha256_hex('q' x 48) }{scope}, 'write', 'the column\'s default'; delete $dbh->{tokens}{ sha256_hex('q' x 48) };
# the page's session lookup sees it like any other, with the recovery address column
is $st->session($sid)->{email}, 'ann@example.com', 'the session is a session'; ok exists $st->session($sid)->{recovery_email}, 'find/session carry recovery_email';
is $st->find('ann@example.com')->{recovery_email}, undef, 'none set yet';
my @sessions = $st->sessions_of(1); is $sessions[0]{via}, 'api', 'sessions_of says which are the API\'s'; is $sessions[0]{user_agent}, 'curl/8.5.0';
# a page sign-in still writes the old column set (nothing is read ahead of a migration)
$st->create_session(session_id => 'p' x 48, account_id => 1, days => 30, client => '198.51.100.1');
like +(grep { /^INSERT INTO identity\.sessions/ } @{ $dbh->{sql} })[-1], qr/^INSERT INTO identity\.sessions \(session_id, account_id, expires_at, client\) VALUES \(\?, \?, now\(\) \+ make_interval\(days => \?\), \?\)$/, 'the page\'s INSERT names no API column';
is_deeply last_event(), { account_id => 1, event => 'login.ok', details => { client => '198.51.100.1' } }, 'and its audit says no via';
delete $dbh->{sessions}{'p' x 48};

# ---- the resolver
my $me = $st->api_token_resolve($in->{token});
ok $me, 'the access token resolves';
is_deeply [ sort keys %$me ], [qw(account_id display_name email expires_at kind name roles scope session_id status token_hash)], 'the resolver\'s shape';
is_deeply [ @$me{qw(kind scope session_id account_id email status)} ], [ 'session', 'write', $sid, 1, 'ann@example.com', 'active' ], 'a session token, its scope (write, though she is an administrator), its session named';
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
is $dbh->{tokens}{ sha256_hex($r1->{token}) }{scope}, 'write', 'the new access token keeps the scope of the pair it replaces'; is $dbh->{tokens}{ sha256_hex($r1->{refresh_token}) }{scope}, 'write', 'the new refresh token too';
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
like exception(sub { $st->create_personal_token(1, name => 'laptop', scope => 'root') }), qr/read or write/, 'the scopes';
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
like exception(sub { $st->create_personal_token(2, name => 'bobs', scope => 'admin') }), qr/^admin abilities run on a one-hour admin token from \/auth\/admin-token, never on a personal token$/, 'no personal token of scope admin: the step-up\'s token is the one way';
like exception(sub { $st->create_personal_token(2, name => 'bobs', scope => 'root') }), qr/^a token's scope is read or write$/, 'and nothing else either';
my $p3 = $st->create_personal_token(2, name => 'bobs', scope => 'write');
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

# ---- Hearth::API::Auth under Test::Mojo, against a fake store that answers the API's store functions in memory
SKIP: {
    skip 'Mojolicious is not installed (apt install libmojolicious-perl)', 1 unless eval { require Test::Mojo; 1 };
    $ENV{MOJO_REVERSE_PROXY} = 1;      # as hearth-api.service runs it: the client address comes from nginx's X-Forwarded-For
    $ENV{MOJO_LOG_LEVEL} = 'fatal';
    require Hearth::API::App; require Mojo::JSON;
    {
        package FakeStore;
        # the store as the API's handlers call it (the SQL half is exercised above): tokens are kept by their raw value here,
        # a clock of its own walks the grace window
        sub new ($class) {
            my $h = Hearth::Identity::Password::hash('open sesame');
            return bless { now => 1_900_000_000, nsess => 0,
                           accounts => { 1 => { account_id => 1, email => 'ann@example.com', display_name => 'Ann', status => 'active', roles => [qw(admin user)], hash => $h },
                                         2 => { account_id => 2, email => 'bob@example.com', display_name => 'Bob', status => 'active', roles => ['user'], hash => $h },
                                         3 => { account_id => 3, email => 'off@example.com', display_name => 'Off', status => 'disabled', roles => [], hash => $h } },
                           sessions => {}, tokens => {}, failures => [], audit => [], logins => [], invites => {} }, $class;
        }
        sub count_sessions ($self) { 1 }
        sub _acct ($self, $email) { my ($a) = grep { lc $_->{email} eq lc $email } values %{ $self->{accounts} }; return $a }
        sub _token ($self, $raw) { my $t = $self->{tokens}{ $raw // '' } or return undef; return $t->{expires} > $self->{now} ? $t : undef }
        sub _mint ($self, %t) { my $raw = Hearth::Util::random_token(48, 'alnum'); $self->{tokens}{$raw} = { %t, created_at => $self->{now}, last_used_at => undef }; return $raw }
        sub api_token_resolve ($self, $raw) {
            my $t = $self->_token($raw) or return undef; return undef unless $t->{kind} =~ /^(access|personal)$/;
            return undef if $t->{kind} eq 'access' && !$self->{sessions}{ $t->{session_id} };
            my $a = $self->{accounts}{ $t->{account_id} }; return undef unless $a->{status} eq 'active';
            $t->{last_used_at} = $self->{now};
            return { account_id => $a->{account_id}, email => $a->{email}, display_name => $a->{display_name}, roles => [ @{ $a->{roles} } ], status => $a->{status},
                     kind => ($t->{kind} eq 'access' ? 'session' : 'personal'), scope => $t->{scope}, token_hash => Digest::SHA::sha256_hex($raw), session_id => $t->{session_id}, name => $t->{name}, expires_at => $t->{expires} };
        }
        sub api_login ($self, $email, $pw, %o) {
            push @{ $self->{logins} }, { email => $email, %o };
            my $a = $self->_acct($email); return undef unless $a && $a->{status} eq 'active' && Hearth::Identity::Password::verify($pw, $a->{hash});
            my $sid = 'sess' . ++$self->{nsess} . ('s' x 40);
            $self->{sessions}{$sid} = { session_id => $sid, account_id => $a->{account_id}, client => $o{ip}, via => 'api', user_agent => $o{ua}, created_at => $self->{now}, last_seen_at => $self->{now}, expires_at => $self->{now} + $o{session_days} * 86400 };
            my $scope = 'write';
            my $acc = $self->_mint(kind => 'access', account_id => $a->{account_id}, session_id => $sid, scope => $scope, expires => $self->{now} + $o{token_seconds});
            my $ref = $self->_mint(kind => 'refresh', account_id => $a->{account_id}, session_id => $sid, scope => $scope, expires => $self->{now} + $o{session_days} * 86400);
            $self->_audit($a->{account_id}, 'login.ok', { client => $o{ip}, via => 'api' });
            return { token => $acc, refresh_token => $ref, expires_in => $o{token_seconds}, account_id => $a->{account_id}, email => $a->{email}, roles => [ @{ $a->{roles} } ], scope => $scope };
        }
        sub api_refresh ($self, $raw, %o) {
            my $t = $self->_token($raw) or return undef; return undef unless $t->{kind} eq 'refresh' && $self->{sessions}{ $t->{session_id} };
            my $recovered = 0;
            if ($t->{successor}) { my $n = $self->_token($t->{successor}); return undef unless $t->{rotated} > $self->{now} - 300 && $n && !$n->{successor}; $recovered = 1 }
            my $acc = $self->_mint(kind => 'access', account_id => $t->{account_id}, session_id => $t->{session_id}, scope => $t->{scope}, expires => $self->{now} + $o{token_seconds});
            my $ref = $self->_mint(kind => 'refresh', account_id => $t->{account_id}, session_id => $t->{session_id}, scope => $t->{scope}, expires => $t->{expires});
            if ($recovered) { my $n = $self->{tokens}{ $t->{successor} }; $n->{successor} = $ref; $n->{rotated} = $self->{now}; $t->{successor} = $ref } else { $t->{successor} = $ref; $t->{rotated} = $self->{now} }
            return { token => $acc, refresh_token => $ref, expires_in => $o{token_seconds}, recovered => $recovered };
        }
        sub end_session_of_token ($self, $raw) { my $t = $self->{tokens}{ $raw // '' }; return 0 unless $t && $t->{kind} =~ /^(access|refresh)$/ && $t->{session_id}; return $self->delete_session($t->{session_id}) }
        sub delete_session ($self, $sid, %o) { my $s = delete $self->{sessions}{$sid} or return 0; delete $self->{tokens}{$_} for grep { ($self->{tokens}{$_}{session_id} // '') eq $sid } keys %{ $self->{tokens} }; $self->_audit($s->{account_id}, 'logout', { %o }); 1 }
        # one DELETE and one row, as the store does it (no logout row per session)
        sub delete_other_sessions ($self, $id, $keep, %o) { my @gone = grep { $self->{sessions}{$_}{account_id} == $id && $_ ne ($keep // '') } keys %{ $self->{sessions} };
                                                            for my $sid (@gone) { delete $self->{sessions}{$sid}; delete $self->{tokens}{$_} for grep { ($self->{tokens}{$_}{session_id} // '') eq $sid } keys %{ $self->{tokens} } }
                                                            $self->_audit($id, 'sessions.cleared', { count => scalar @gone, %o }) if @gone; return scalar @gone }
        sub sessions_of ($self, $id) { return map { { %$_ } } sort { $b->{last_seen_at} <=> $a->{last_seen_at} || $a->{session_id} cmp $b->{session_id} } grep { $_->{account_id} == $id } values %{ $self->{sessions} } }
        sub recent_failures ($self, $email, $client, $minutes = 15) { return scalar grep { $_->[0] eq lc $email || $_->[1] eq ($client // '') } @{ $self->{failures} } }
        sub recent_failures_from ($self, $client, $minutes = 15) { return scalar grep { $_->[1] eq ($client // '') } @{ $self->{failures} } }
        sub login_failed ($self, $email, $client) { push @{ $self->{failures} }, [ lc $email, $client ]; $self->_audit(undef, 'login.failed', { email => lc $email, client => $client }); 1 }
        sub login_throttled ($self, $email, $client) { $self->{throttled}++; $self->_audit(undef, 'login.throttled', { email => lc $email, client => $client }); 1 }
        sub password_hash ($self, $id) { return $self->{accounts}{$id}{hash} }
        sub set_password ($self, $id, $hash, %o) { $self->{accounts}{$id}{hash} = $hash; $self->_audit($id, 'password.set', { %o }); 1 }
        sub personal_tokens_of ($self, $id) {
            return [ map { { id => substr(Digest::SHA::sha256_hex($_), 0, 12), name => $self->{tokens}{$_}{name}, scope => $self->{tokens}{$_}{scope}, created_at => $self->{tokens}{$_}{created_at}, last_used_at => $self->{tokens}{$_}{last_used_at}, expires_at => $self->{tokens}{$_}{expires} } }
                     sort { $self->{tokens}{$b}{created_at} <=> $self->{tokens}{$a}{created_at} || $a cmp $b } grep { $self->{tokens}{$_}{kind} eq 'personal' && $self->{tokens}{$_}{account_id} == $id && $self->{tokens}{$_}{expires} > $self->{now} } keys %{ $self->{tokens} } ];
        }
        sub create_personal_token ($self, $id, %o) {
            my $name = ($o{name} // '') =~ s/^\s+|\s+$//gr; die "a token needs a name\n" unless length $name; die "a token's name is at most 64 characters\n" if length $name > 64;
            my $scope = $o{scope} // 'write'; die "a token's scope is read, write or admin\n" unless $scope =~ /^(read|write|admin)$/;
            my $days = $o{days} // 365; die "a token lives between 1 and 3650 days\n" unless $days =~ /^\d+$/ && $days >= 1 && $days <= 3650;
            my $raw = $self->_mint(kind => 'personal', account_id => $id, session_id => undef, scope => $scope, name => $name, expires => $self->{now} + $days * 86400);
            $self->_audit($id, 'token.created', { id => substr(Digest::SHA::sha256_hex($raw), 0, 12), name => $name, scope => $scope, days => $days + 0 }); $self->{now}++;
            return $raw;
        }
        sub revoke_personal_token ($self, $id, $tid) {
            my ($raw) = grep { substr(Digest::SHA::sha256_hex($_), 0, 12) eq ($tid // '') && $self->{tokens}{$_}{kind} eq 'personal' && $self->{tokens}{$_}{account_id} == $id } keys %{ $self->{tokens} } or return 0;
            delete $self->{tokens}{$raw}; $self->_audit($id, 'token.revoked', { id => $tid }); 1;
        }
        sub token ($self, $raw) { my $t = $self->{invites}{ $raw // '' } or return undef; return undef if $t->{used}; my $a = $self->{accounts}{ $t->{account_id} }; return { %$t, token_hash => 'h', email => $a->{email}, display_name => $a->{display_name}, status => $a->{status} } }
        sub spend_token ($self, $raw) { my $t = $self->{invites}{ $raw // '' } or return 0; return 0 if $t->{used}; $t->{used} = 1; 1 }
        sub _audit ($self, $id, $event, $details) { push @{ $self->{audit} }, { account_id => $id, event => $event, details => { %$details } }; 1 }
    }
    require Hearth::Util;
    my $fs = FakeStore->new;
    my $t = Test::Mojo->new('Hearth::API::App');
    $t->app->hearth({ base_domain => 'example.com', features => { api => { token_seconds => 3600 }, login => { session_days => 7, max_failures => 3 }, identity => {}, web => {} } });
    $t->app->identity($fs);
    # one journal line per refused sign-in and per refused token, the client address its last word (docs/api.md): the badips
    # feature's rules read them
    my @warned; $t->app->log->level('warn')->unsubscribe('message')->on(message => sub ($log, $level, @lines) { push @warned, join(' ', @lines) if $level eq 'warn' });   # the harness quiets the log: raise it, keep stderr quiet
    my $T = Mojo::JSON->true; my $F = Mojo::JSON->false;
    my %from = ('X-Forwarded-For' => '203.0.113.9', 'User-Agent' => 'curl/8.5.0');
    my $auth = sub ($tok) { return { Authorization => "Bearer $tok", %from } };

    # the index is behind the token like the reference (the catalogue too): nothing without one; the door stays open
    $t->get_ok('/api/v1')->status_is(401)->json_is('/error', 'not signed in', 'the index wants a token');
    $t->post_ok('/api/v1/auth/login' => \%from)->status_is(400, 'the sign-in is reachable without one'); $t->post_ok('/api/v1/auth/refresh' => \%from)->status_is(400); $t->post_ok('/api/v1/auth/accept-invitation' => \%from)->status_is(400);


    # ---- sign-in: the shapes, the throttle
    $t->post_ok('/api/v1/auth/login' => \%from => json => { email => 'ann@example.com' })->status_is(400)->json_is('/error', 'email and password are required');
    $t->post_ok('/api/v1/auth/login' => \%from => 'not json')->status_is(400)->json_is('/error', 'the body must be a JSON object');
    $t->post_ok('/api/v1/auth/login' => \%from => json => { email => 'ann@example.com', password => 'wrong' })->status_is(401)->json_is('/error', 'that email and password do not match an active account')->header_is('Cache-Control', 'no-store');
    is_deeply $fs->{failures}[-1], [ 'ann@example.com', '203.0.113.9' ], 'the failure counted for the address and the real client address (X-Forwarded-For)';
    is $warned[-1], 'sign-in failed for ann@example.com from 203.0.113.9', 'and one journal line, the real client address last';
    $t->post_ok('/api/v1/auth/login' => \%from => json => { email => 'off@example.com', password => 'open sesame' })->status_is(401, 'a disabled account: the same answer');
    $t->post_ok('/api/v1/auth/login' => \%from => json => { email => 'nobody@example.com', password => 'open sesame' })->status_is(401, 'an unknown address: the same answer');
    is scalar @{ $fs->{failures} }, 3, 'three failures from this client';
    $t->post_ok('/api/v1/auth/login' => \%from => json => { email => 'ann@example.com', password => 'open sesame' })->status_is(429)->header_is('Retry-After', 900)
      ->json_is('/error', 'too many failed sign-ins for this address or from here; wait 15 minutes', 'the throttle (max_failures from features.login), before the password is looked at');
    is $fs->{throttled}, 1, 'audited as throttled'; is scalar @{ $fs->{logins} }, 3, 'the store was not asked to sign in';
    like $t->get_ok('/metrics')->status_is(200)->tx->res->text, qr/^hearth_api_signin_throttled_total\{app="api"\} 1$/m, 'and counted at /metrics for the metrics node (the ApiSignInThrottles alert)';
    is $warned[-1], 'sign-in throttled for ann@example.com from 203.0.113.9', 'the throttle writes its own journal line';
    { require Hearth::BadIPs; ok $warned[-1] =~ /${\ Hearth::BadIPs::daemon_match('throttled') }/ && $+{ip} eq '203.0.113.9', 'which the badips rule reads' }
    $fs->{failures} = [];
    # bob's account under attack from elsewhere: bob is throttled too, but his own address has not failed -- the line says
    # refused, not throttled, so no badips rule bans him
    $fs->{failures} = [ map { [ 'bob@example.com', '198.51.100.7' ] } 1 .. 3 ];
    $t->post_ok('/api/v1/auth/login' => \%from => json => { email => 'bob@example.com', password => 'open sesame' })->status_is(429);
    is $warned[-1], 'sign-in refused for bob@example.com from 203.0.113.9: the account is throttled', "the owner's attempt: refused, not throttled";
    ok $warned[-1] !~ /${\ Hearth::BadIPs::daemon_match('throttled') }/, 'and the badips rule does not read it';
    $fs->{failures} = [];
    $t->post_ok('/api/v1/auth/login' => \%from => json => { email => ' Ann@example.com ', password => 'open sesame' })->status_is(200)->json_is('/email', 'ann@example.com')->json_is('/account_id', 1)
      ->json_is('/roles', [qw(admin user)])->json_is('/scope', 'write')->json_is('/expires_in', 3600)->json_is('/token_type', 'Bearer')->header_is('Cache-Control', 'no-store');
    my $in = $t->tx->res->json; like $in->{token}, qr/^[A-Za-z0-9]{48}$/, 'a token'; like $in->{refresh_token}, qr/^[A-Za-z0-9]{48}$/, 'a refresh token';
    # the index, with the token: the twelve abilities with their who and scope, a placeholder in braces
    my %idx = map { $_->{id} => $_ } @{ $t->get_ok('/api/v1' => $auth->($in->{token}))->status_is(200)->tx->res->json->{abilities} };
    is_deeply [ map { [ @{ $idx{$_} }{qw(method path who scope)} ] } qw(sign-in refresh-token sign-out check-token change-password list-sessions end-session sign-out-other-sessions list-tokens create-token revoke-token accept-invitation) ],
        [ [ 'POST', '/api/v1/auth/login', 'anyone', undef ], [ 'POST', '/api/v1/auth/refresh', 'anyone', undef ], [ 'POST', '/api/v1/auth/logout', 'signed-in', 'read' ], [ 'GET', '/api/v1/auth/introspect', 'signed-in', 'read' ],
          [ 'POST', '/api/v1/auth/password', 'signed-in', 'write' ], [ 'GET', '/api/v1/auth/sessions', 'signed-in', 'read' ], [ 'DELETE', '/api/v1/auth/sessions/{id}', 'signed-in', 'write' ], [ 'DELETE', '/api/v1/auth/sessions', 'signed-in', 'write' ],
          [ 'GET', '/api/v1/auth/tokens', 'signed-in', 'read' ], [ 'POST', '/api/v1/auth/tokens', 'signed-in', 'write' ], [ 'DELETE', '/api/v1/auth/tokens/{id}', 'signed-in', 'write' ], [ 'POST', '/api/v1/auth/accept-invitation', 'anyone', undef ] ],
        'the twelve abilities: method, path, who, scope';
    is_deeply $fs->{logins}[-1], { email => 'Ann@example.com', ip => '203.0.113.9', ua => 'curl/8.5.0', token_seconds => 3600, session_days => 7 }, 'the store got the client address, the user agent, token_seconds (features.api) and session_days (features.login)';
    is_deeply $fs->{audit}[-1], { account_id => 1, event => 'login.ok', details => { client => '203.0.113.9', via => 'api' } }, 'the sign-in audited via the API (by the store)';
    my ($A, $R) = @$in{qw(token refresh_token)};
    my $bob = $t->post_ok('/api/v1/auth/login' => \%from => json => { email => 'bob@example.com', password => 'open sesame' })->status_is(200)->json_is('/scope', 'write', 'a plain account: write')->tx->res->json;
    my ($BA) = $bob->{token};

    # ---- sign-in with Authorization: Basic base64(email:password), the standard form (curl -u, curl -n): on this ability only,
    # the header wins over a body, the same throttle and journal lines, the password never logged
    require Mojo::Util;
    my $basic = sub ($up) { return { %from, Authorization => 'Basic ' . Mojo::Util::b64_encode($up, '') } };
    my @basic_sessions;   # the tokens of the sign-ins that succeed here, signed out below so the sessions counted later are the body form's
    $t->post_ok('/api/v1/auth/login' => $basic->('bob@example.com:open sesame'))->status_is(200)->json_is('/email', 'bob@example.com')->json_is('/account_id', 2)->json_is('/scope', 'write')
      ->json_is('/token_type', 'Bearer')->header_is('Cache-Control', 'no-store', 'Basic with the right password: the pair, no body sent');
    { my $in = $t->tx->res->json; like $in->{token}, qr/^[A-Za-z0-9]{48}$/, 'a token'; like $in->{refresh_token}, qr/^[A-Za-z0-9]{48}$/, 'a refresh token'; push @basic_sessions, $in->{token} }
    is_deeply $fs->{logins}[-1], { email => 'bob@example.com', ip => '203.0.113.9', ua => 'curl/8.5.0', token_seconds => 3600, session_days => 7 }, 'the store got the same facts as for the body form';
    $t->post_ok('/api/v1/auth/login' => $basic->(' Bob@example.com :open sesame'))->status_is(200, 'the address is trimmed as in the body form'); push @basic_sessions, $t->tx->res->json->{token};
    $t->post_ok('/api/v1/auth/login' => $basic->('bob@example.com:wrong'))->status_is(401)->json_is('/error', 'that email and password do not match an active account', 'Basic with the wrong password: the same 401');
    is $warned[-1], 'sign-in failed for bob@example.com from 203.0.113.9', 'and the same journal line'; ok !(grep { /wrong|sesame/ } @warned), 'the password is never logged';
    $t->post_ok('/api/v1/auth/login' => $basic->('bob@example.com:open sesame') => json => { email => 'bob@example.com', password => 'wrong' })->status_is(200, 'both sent: the header wins'); push @basic_sessions, $t->tx->res->json->{token};
    $t->post_ok('/api/v1/auth/login' => $basic->('bob@example.com:wrong') => json => { email => 'bob@example.com', password => 'open sesame' })->status_is(401, '... whichever is right');
    $t->post_ok('/api/v1/auth/login' => $basic->('bob@example.com:with: colons'))->status_is(401, 'split at the first colon: a password may hold one');
    is $fs->{logins}[-1]{email}, 'bob@example.com', 'and the address was whole';
    for my $h ('Basic not-base64!', 'Basic ' . Mojo::Util::b64_encode('no colon here', ''), 'Basic', 'Bearer ' . ('x' x 48), 'Digest abc') {
        $t->post_ok('/api/v1/auth/login' => { %from, Authorization => $h } => json => { email => 'bob@example.com', password => 'open sesame' })->status_is(400)
          ->json_is('/error', 'the Authorization header is not Basic base64(email:password)', "a header that is not Basic base64(email:password): 400 ($h)");
    }
    $t->post_ok('/api/v1/auth/login' => $basic->('bob@example.com:'))->status_is(400)->json_is('/error', 'email and password are required', 'an empty password in the header');
    $t->post_ok('/api/v1/auth/login' => $basic->(':open sesame'))->status_is(400)->json_is('/error', 'email and password are required', 'an empty address too');
    $t->get_ok('/api/v1/account' => $basic->('bob@example.com:open sesame'))->status_is(401)->json_is('/error', 'not signed in')->header_is('WWW-Authenticate', 'Bearer', 'Basic on any other ability: only a bearer token counts there');
    $t->post_ok('/api/v1/auth/logout' => $basic->('bob@example.com:open sesame'))->status_is(401, '... an auth ability that is not the sign-in too');
    is scalar(grep { /^token refused from 203\.0\.113\.9$/ } @warned), 2, 'and each of those is a refused credential in the journal, as a bad bearer token is';
    $t->post_ok('/api/v1/auth/logout' => $auth->($_))->status_is(200) for @basic_sessions;   # the sessions these sign-ins made
    @warned = grep { !/^token refused/ } @warned; $fs->{failures} = [];                       # what the checks below count starts clean

    # ---- the token checked
    $t->get_ok('/api/v1/auth/introspect' => $auth->($A))->status_is(200)->json_is('/active', $T)->json_is('/account_id', 1)->json_is('/email', 'ann@example.com')->json_is('/display_name', 'Ann')
      ->json_is('/roles', [qw(admin user)])->json_is('/scope', 'write')->json_is('/kind', 'session')->json_is('/name', undef)->json_like('/expires_at', qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'ISO 8601 UTC');
    $t->get_ok('/api/v1/auth/introspect')->status_is(401)->json_is('/error', 'not signed in')->header_is('WWW-Authenticate', 'Bearer', 'no token');
    is scalar(grep { /^token refused/ } @warned), 0, 'a call without any credential writes no journal line';
    $t->get_ok('/api/v1/auth/introspect' => $auth->('x' x 48))->status_is(401)->json_is('/error', 'not signed in');
    is_deeply [ grep { /^token refused/ } @warned ], [ 'token refused from 203.0.113.9' ], 'a token that opens nothing: one journal line with the client address';
    $t->get_ok('/api/v1/auth/introspect' => { Authorization => 'Basic bm90OmhlcmU=', %from })->status_is(401);
    is scalar(grep { /^token refused/ } @warned), 2, 'any credential that opens nothing, once per request';
    ok $warned[-1] =~ /${\ Hearth::BadIPs::daemon_match('refused') }/ && $+{ip} eq '203.0.113.9', 'the badips rule reads it';
    $t->get_ok('/api/v1/auth/introspect' => $auth->('x' x 48))->status_is(401)->json_is('/error', 'not signed in', 'an unknown token');
    $t->get_ok('/api/v1/auth/introspect' => $auth->($R))->status_is(401, 'a refresh token opens no door');
    $t->get_ok('/api/v1/auth/introspect' => { Authorization => "Basic abc" })->status_is(401, 'HTTP Basic is not accepted');
    $t->get_ok("/api/v1/auth/introspect?token=$A")->status_is(401, 'a token in the URL is not read');

    # ---- refresh: the normal rotation, the grace path, the replay
    $t->post_ok('/api/v1/auth/refresh' => \%from => json => {})->status_is(400)->json_is('/error', 'refresh_token is required');
    $t->post_ok('/api/v1/auth/refresh' => \%from => json => { refresh_token => 'x' x 48 })->status_is(401)->json_is('/error', 'that refresh token is not valid any more: sign in again')->header_is('WWW-Authenticate', 'Bearer');
    $t->post_ok('/api/v1/auth/refresh' => \%from => json => { refresh_token => $A })->status_is(401, 'an access token is not a refresh token');
    my $r1 = $t->post_ok('/api/v1/auth/refresh' => \%from => json => { refresh_token => $R })->status_is(200)->json_is('/recovered', $F)->json_is('/expires_in', 3600)->json_is('/token_type', 'Bearer')->tx->res->json;
    isnt $r1->{refresh_token}, $R, 'a new refresh token'; $t->get_ok('/api/v1/auth/introspect' => $auth->($r1->{token}))->status_is(200)->json_is('/scope', 'write', 'the new access token works and keeps the scope');
    $fs->{now} += 100;
    my $r2 = $t->post_ok('/api/v1/auth/refresh' => \%from => json => { refresh_token => $R })->status_is(200)->json_is('/recovered', $T, 'the same refresh token within 300 s: honoured, flagged recovered')->tx->res->json;
    $t->get_ok('/api/v1/auth/introspect' => $auth->($r2->{token}))->status_is(200, 'and its pair works');
    $fs->{now} += 300;
    $t->post_ok('/api/v1/auth/refresh' => \%from => json => { refresh_token => $R })->status_is(401, 'after the window: refused');
    my $r3 = $t->post_ok('/api/v1/auth/refresh' => \%from => json => { refresh_token => $r2->{refresh_token} })->status_is(200)->json_is('/recovered', $F)->tx->res->json;
    my ($A2, $R2) = @$r3{qw(token refresh_token)};

    # ---- sessions: handles, never the ids; the current one marked; end one; end the others
    $fs->{sessions}{'browser' . ('b' x 41)} = { session_id => 'browser' . ('b' x 41), account_id => 1, client => '198.51.100.7', via => undef, user_agent => undef, created_at => $fs->{now} - 5000, last_seen_at => $fs->{now} - 5000, expires_at => $fs->{now} + 86400 };
    my $list = $t->get_ok('/api/v1/auth/sessions' => $auth->($A2))->status_is(200)->json_is('/total', 2)->tx->res->json;
    my ($cur, $browser) = ($list->{items}[0], $list->{items}[1]);
    is_deeply [ sort keys %$cur ], [qw(client created_at current expires_at id last_seen_at user_agent via)], 'a session row\'s shape';
    like $cur->{id}, qr/^[0-9a-f]{12}$/, 'the id is a handle'; is $cur->{current}, $T, 'the API session is the current one'; is $cur->{via}, 'api'; is $cur->{user_agent}, 'curl/8.5.0'; is $cur->{client}, '203.0.113.9';
    like $cur->{created_at}, qr/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/, 'ISO times';
    is $browser->{current}, $F; is $browser->{via}, undef, 'a browser session says no via'; is $browser->{client}, '198.51.100.7';
    unlike Mojo::JSON::encode_json($list), qr/sess1s|browserb/, 'no session id anywhere in the answer';
    $t->delete_ok('/api/v1/auth/sessions/000000000000' => $auth->($A2))->status_is(404)->json_is('/error', 'no such session of yours');
    $t->delete_ok("/api/v1/auth/sessions/$browser->{id}" => $auth->($A2))->status_is(200)->json_is('/ok', $T)->json_is('/current', $F);
    ok !$fs->{sessions}{'browser' . ('b' x 41)}, 'the browser session is gone'; is_deeply $fs->{audit}[-1], { account_id => 1, event => 'logout', details => { via => 'api' } }, 'the store\'s one row, saying via api';
    $t->delete_ok("/api/v1/auth/sessions/$browser->{id}" => $auth->($A2))->status_is(404, 'and gone is gone');
    $t->delete_ok("/api/v1/auth/sessions/$browser->{id}" => $auth->($BA))->status_is(404, 'another account sees nothing of hers');
    $fs->{sessions}{'other' . ('o' x 43)} = { session_id => 'other' . ('o' x 43), account_id => 1, client => '198.51.100.8', created_at => $fs->{now}, last_seen_at => $fs->{now}, expires_at => $fs->{now} + 86400 };
    $t->delete_ok('/api/v1/auth/sessions' => $auth->($A2))->status_is(200)->json_is('/ok', $T)->json_is('/ended', 1, 'sign out the others: one went');
    $t->get_ok('/api/v1/auth/introspect' => $auth->($A2))->status_is(200, 'this session stays');
    $t->get_ok('/api/v1/auth/sessions' => $auth->($A2))->json_is('/total', 1);

    # ---- personal tokens: made, listed, used, the scope rule, revoked
    $t->get_ok('/api/v1/auth/tokens' => $auth->($A2))->status_is(200)->json_is('/items', [])->json_is('/total', 0);
    $t->post_ok('/api/v1/auth/tokens' => $auth->($A2) => json => { current_password => 'open sesame', scope => 'read' })->status_is(400)->json_is('/error', 'a token needs a name');
    $t->post_ok('/api/v1/auth/tokens' => $auth->($A2) => json => { current_password => 'open sesame', name => 'x', scope => 'root' })->status_is(400)->json_is('/error', 'a token\'s scope is read or write');
    $t->post_ok('/api/v1/auth/tokens' => $auth->($A2) => json => { current_password => 'open sesame', name => 'x', expires_days => 0 })->status_is(400)->json_is('/error', 'a token lives between 1 and 3650 days');
    $t->post_ok('/api/v1/auth/tokens' => $auth->($A2) => json => { current_password => 'open sesame', name => 'x' x 65 })->status_is(400)->json_is('/error', 'a token\'s name is at most 64 characters', 'the store\'s own checks come through');
    # no second factor: a personal token outlives sign-ins, so the current password is asked (the review of 2026-12-31, S1b)
    $t->post_ok('/api/v1/auth/tokens' => $auth->($A2) => json => { name => 'nopw' })->status_is(400)->json_like('/error', qr/needs your current password \(current_password\)/, 'no password: 400');
    $t->post_ok('/api/v1/auth/tokens' => $auth->($A2) => json => { name => 'nopw', current_password => 'wrong' })->status_is(403)->json_is('/error', 'the current password is not right', 'a wrong one: 403');
    my $not_personal = 'admin abilities run on a one-hour admin token from /auth/admin-token, never on a personal token';
    $t->post_ok('/api/v1/auth/tokens' => $auth->($BA) => json => { current_password => 'open sesame', name => 'ops', scope => 'admin' })->status_is(400)->json_is('/error', $not_personal, 'no personal token of scope admin, for anyone');
    $t->post_ok('/api/v1/auth/tokens' => $auth->($A2) => json => { current_password => 'open sesame', name => 'ops', scope => 'admin' })->status_is(400)->json_is('/error', $not_personal, '... an administrator included');
    my $ops = $t->post_ok('/api/v1/auth/tokens' => $auth->($A2) => json => { current_password => 'open sesame', name => 'ops', scope => 'write', expires_days => 30 })->status_is(201)->json_is('/name', 'ops')->json_is('/scope', 'write')->tx->res->json;
    is_deeply [ sort keys %$ops ], [qw(expires_at id name scope token)], 'the answer: the token once, its id, name, scope, expiry';
    like $ops->{token}, qr/^[A-Za-z0-9]{48}$/; like $ops->{id}, qr/^[0-9a-f]{12}$/; like $ops->{expires_at}, qr/^\d{4}-\d\d-\d\dT/, 'ISO';
    is_deeply $fs->{audit}[-1], { account_id => 1, event => 'token.created', details => { id => $ops->{id}, name => 'ops', scope => 'write', days => 30 } }, 'the store\'s row, and no second one';
    my $phone = $t->post_ok('/api/v1/auth/tokens' => $auth->($BA) => json => { current_password => 'open sesame', name => ' phone ', scope => 'read' })->status_is(201)->json_is('/name', 'phone')->json_is('/scope', 'read', 'bob makes a read token')->tx->res->json;
    my $script = $t->post_ok('/api/v1/auth/tokens' => $auth->($BA) => json => { current_password => 'open sesame', name => 'script' })->status_is(201)->json_is('/scope', 'write', 'write by default')->tx->res->json;
    # the tokens work, and say what they are
    $t->get_ok('/api/v1/auth/introspect' => $auth->($phone->{token}))->status_is(200)->json_is('/kind', 'personal')->json_is('/name', 'phone')->json_is('/scope', 'read')->json_is('/email', 'bob@example.com');
    $t->get_ok('/api/v1/auth/tokens' => $auth->($phone->{token}))->status_is(200)->json_is('/total', 2)->json_is('/items/0/name', 'script')->json_is('/items/0/current', $F)->json_is('/items/1/name', 'phone')->json_is('/items/1/current', $T, 'newest first, the current one marked');
    $t->post_ok('/api/v1/auth/tokens' => $auth->($phone->{token}) => json => { current_password => 'open sesame', name => 'more' })->status_is(403)->json_is('/error', 'this token may only read', 'a read token on a write ability');
    $t->post_ok('/api/v1/auth/tokens' => $auth->($script->{token}) => json => { current_password => 'open sesame', name => 'up', scope => 'admin' })->status_is(400)->json_is('/error', $not_personal);
    $t->post_ok('/api/v1/auth/logout' => $auth->($phone->{token}))->status_is(400)->json_is('/error', 'a personal token is revoked, not signed out');
    $t->get_ok('/api/v1/auth/tokens' => $auth->($A2))->json_is('/total', 1)->json_is('/items/0/id', $ops->{id}, 'ann sees only hers');
    $t->delete_ok("/api/v1/auth/tokens/$phone->{id}" => $auth->($A2))->status_is(404)->json_is('/error', 'no such token of yours', 'ann cannot revoke bob\'s');
    $t->delete_ok("/api/v1/auth/tokens/$phone->{id}" => $auth->($BA))->status_is(200)->json_is('/ok', $T);
    $t->get_ok('/api/v1/auth/introspect' => $auth->($phone->{token}))->status_is(401, 'the revoked token opens nothing');
    $t->delete_ok("/api/v1/auth/tokens/$phone->{id}" => $auth->($BA))->status_is(404, 'gone is gone');
    # an admin ability takes the one-hour admin token alone (t/66 walks the step-up that mints it): an administrator's sign-in
    # or personal token is told where to get one, a plain account that it lacks the role
    $t->app->ability(id => 'admin-probe', title => 'Probe', method => 'GET', path => '/test/admin', who => 'admin', summary => 'A probe.', response => '{}', handler => sub ($c) { $c->render(json => { by => $c->api_current->{email} }) });
    my $needed = 'needs the one-hour admin token: POST /auth/admin-token with a code from your authenticator app (or a recovery code), then send that token';
    $t->get_ok('/api/v1/test/admin' => $auth->($ops->{token}))->status_is(403)->json_is('/error', $needed)->json_is('/how', '/auth/admin-token', 'an administrator\'s personal token does not run an admin ability');
    $t->get_ok('/api/v1/test/admin' => $auth->($A2))->status_is(403)->json_is('/error', $needed, 'nor does her sign-in token');
    $t->get_ok('/api/v1/test/admin' => $auth->($script->{token}))->status_is(403)->json_is('/error', 'needs the admin role', 'a plain account lacks the role first');

    # ---- the password
    $t->post_ok('/api/v1/auth/password' => $auth->($BA) => json => { current => 'open sesame' })->status_is(400)->json_is('/error', 'current and new are required');
    $t->post_ok('/api/v1/auth/password' => $auth->($BA) => json => { current => 'wrong', new => 'a brand new one' })->status_is(403)->json_is('/error', 'the current password is not right');
    $t->post_ok('/api/v1/auth/password' => $auth->($BA) => json => { current => 'open sesame', new => 'short' })->status_is(400)->json_is('/error', 'the new password must be at least 10 characters');
    $fs->{sessions}{'bobold' . ('q' x 42)} = { session_id => 'bobold' . ('q' x 42), account_id => 2, client => 'x', created_at => 1, last_seen_at => 1, expires_at => $fs->{now} + 86400 };
    $t->post_ok('/api/v1/auth/password' => $auth->($BA) => json => { current => 'open sesame', new => 'a brand new one' })->status_is(200)->json_is('/ok', $T)->json_is('/other_sessions_ended', 1);
    ok Hearth::Identity::Password::verify('a brand new one', $fs->{accounts}{2}{hash}), 'the password changed'; ok !$fs->{sessions}{'bobold' . ('q' x 42)}, 'the other session ended';
    $t->get_ok('/api/v1/auth/introspect' => $auth->($BA))->status_is(200, 'the token used keeps working');
    is_deeply [ map { [ $_->{event}, $_->{details}{via} ] } @{ $fs->{audit} }[-2 .. -1] ], [ [ 'password.set', 'api' ], [ 'sessions.cleared', 'api' ] ], 'the store\'s rows say via api, no row of the API\'s own beside them';
    $t->post_ok('/api/v1/auth/password' => $auth->($script->{token}) => json => { current => 'a brand new one', new => 'yet another one' })->status_is(200)->json_is('/other_sessions_ended', 1, 'with a personal token every session ends');
    is $fs->{audit}[-1]{details}{token}, 'script', 'the audit names the personal token';
    $t->get_ok('/api/v1/auth/introspect' => $auth->($BA))->status_is(401, 'bob\'s sign-in token died with his session');

    # ---- sign-out
    $t->post_ok('/api/v1/auth/logout')->status_is(401)->json_is('/error', 'not signed in');
    $t->post_ok('/api/v1/auth/logout' => $auth->($A2))->status_is(200)->json_is('/ok', $T);
    $t->get_ok('/api/v1/auth/introspect' => $auth->($A2))->status_is(401, 'the access token is dead');
    $t->post_ok('/api/v1/auth/refresh' => \%from => json => { refresh_token => $R2 })->status_is(401, 'and the refresh token: a logged-out token has no successor');
    $t->get_ok('/api/v1/auth/introspect' => $auth->($ops->{token}))->status_is(200, 'the personal token outlives the sign-out');

    # ---- an invitation accepted
    $fs->{invites}{'inv' . ('i' x 45)} = { account_id => 3, kind => 'invite' };
    $fs->{accounts}{3}{status} = 'active'; delete $fs->{accounts}{3}{hash};
    $t->post_ok('/api/v1/auth/accept-invitation' => \%from => json => { token => 'inv' . ('i' x 45) })->status_is(400)->json_is('/error', 'token and password are required');
    $t->post_ok('/api/v1/auth/accept-invitation' => \%from => json => { token => 'x' x 48, password => 'welcome aboard!' })->status_is(410)->json_is('/error', 'this link is not valid any more');
    $t->post_ok('/api/v1/auth/accept-invitation' => \%from => json => { token => 'inv' . ('i' x 45), password => 'short' })->status_is(400)->json_is('/error', 'the password must be at least 10 characters');
    ok !$fs->{invites}{'inv' . ('i' x 45)}{used}, 'not spent by the refusals';
    $t->post_ok('/api/v1/auth/accept-invitation' => \%from => json => { token => 'inv' . ('i' x 45), password => 'welcome aboard!' })->status_is(200)->json_is('/ok', $T)->json_is('/email', 'off@example.com');
    ok Hearth::Identity::Password::verify('welcome aboard!', $fs->{accounts}{3}{hash}), 'the password set'; ok $fs->{invites}{'inv' . ('i' x 45)}{used}, 'the link spent';
    is_deeply $fs->{audit}[-1], { account_id => 3, event => 'password.set', details => { via => 'api', link => 'invite' } }, 'audited for the account: the password set via api through the invitation link';
    $t->post_ok('/api/v1/auth/accept-invitation' => \%from => json => { token => 'inv' . ('i' x 45), password => 'welcome aboard!' })->status_is(410, 'a spent link');
    $t->post_ok('/api/v1/auth/login' => \%from => json => { email => 'off@example.com', password => 'welcome aboard!' })->status_is(200, 'and the newcomer signs in');

    # iso_time, the shapes it takes
    is Hearth::API::Auth::iso_time('2026-12-24 15:00:00.123456+00'), '2026-12-24T15:00:00Z', 'a Postgres timestamptz in UTC';
    is Hearth::API::Auth::iso_time('2026-12-24 09:00:00-06'), '2026-12-24T15:00:00Z', 'in another offset';
    is Hearth::API::Auth::iso_time('2026-12-24 15:00:00+05:30'), '2026-12-24T09:30:00Z', 'with minutes';
    is Hearth::API::Auth::iso_time(1_800_000_000), '2027-01-15T08:00:00Z', 'epoch seconds';
    is Hearth::API::Auth::iso_time(undef), undef; is Hearth::API::Auth::iso_time('later'), 'later', 'anything else passes through';
}

done_testing;
