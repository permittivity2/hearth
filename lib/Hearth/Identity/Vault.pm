package Hearth::Identity::Vault;
use v5.36;
use Scalar::Util ();
use JSON::PP ();
use Hearth::Duration ();
use Hearth::Util ();

# The Vault's availability (identity 034; docs/vault.md): whether an account MAY enrol in a Vault, and until when. Not whether
# it did: enrolment is a separate table (identity.vault_enrollment) that nothing writes yet; an administrator sees only
# `enrolled` yes/no. The realm-wide default (vault.available_to_all) lives in the config, so every function that answers
# "available?" takes it as `realm_default => 0|1` (Hearth::Realm::vault($cfg)->{available_to_all}).
#
# Functions, each taking the identity store (Hearth::Identity::Store) or a DBI handle:
#
#   ready($s)                                  1 when identity 034 is in the database
#   grant($s, $account_id, for => <duration text or minutes>, note =>, by =>, source =>, via =>, client =>)
#                                              the new grant row; `for` 0 = no end; the text is Hearth::Duration's (30d, 1y is
#                                              NOT a unit: 52w or 365d). Audited vault.granted. Dies with the reason in words.
#   revoke($s, $account_id, by =>, via =>, client =>, note =>)
#                                              how many grants were ended (every one not revoked yet, running or still to start);
#                                              audited vault.revoked when it was more than none
#   status($s, $account_id, realm_default =>, at =>)
#                                              { available, available_until (stamp or undef: undef with available = no end),
#                                                source, enrolled, realm_default } -- `at`: unix seconds (for a test)
#   list($s, account_id =>, active =>, limit =>, offset =>)
#                                              { items => [ grant rows with the account's address ], total }, newest first
#   available($s, $account_id, realm_default =>, at =>)   1|0, the SQL function vault_available
#   row_out($row)                              a grant row as the API answers it
#   status_out($st)                            a status as the account's answer carries it: { available, available_until, enrolled }

use constant MAX_MINUTES => 100 * 366 * 1440;      # a grant is at most 100 years; longer is "0" (no end)
use constant COLS => 'g.grant_id, g.account_id, a.email, g.source, g.starts_at, g.ends_at, g.granted_by, g.note, g.created_at, g.revoked_at, '
                   . '(g.revoked_at IS NULL AND g.starts_at <= now() AND (g.ends_at IS NULL OR g.ends_at > now())) AS active';

sub _dbh ($s) { return (Scalar::Util::blessed($s) && !$s->isa('DBI::db') && $s->can('dbh')) ? $s->dbh : $s }
sub _audit ($s, $id, $event, $d) {
    return $s->audit($id, $event, $d) if Scalar::Util::blessed($s) && $s->can('audit');
    _dbh($s)->do('INSERT INTO identity.audit (account_id, event, details) VALUES (?, ?, ?::jsonb)', undef, $id, $event, JSON::PP->new->canonical->encode($d));
}
sub _ctx (%o) { return map { defined $o{$_} && length $o{$_} ? ($_ => $o{$_}) : () } qw(via by client) }

my %READY;
sub ready ($s) {
    my $dbh = _dbh($s) or return 0;
    my $k = Scalar::Util::refaddr($dbh) // 0;
    return 1 if $READY{$k};
    my ($ok) = eval { $dbh->selectrow_array("SELECT to_regclass('identity.vault_grants') IS NOT NULL AND to_regclass('identity.vault_enrollment') IS NOT NULL AND to_regprocedure('identity.vault_available(bigint,timestamptz,boolean)') IS NOT NULL") };
    return $READY{$k} = $ok ? 1 : 0;
}
sub _need ($s) { die "the Vault's availability is not in the realm's database yet (identity 034): an administrator runs sudo hearth apply on an identity node\n" unless ready($s) }

# `for`: a duration text (minutes, or units w d h m) or whole minutes; "0" = no end. Returns minutes (0 = no end).
sub parse_for ($for) {
    die "say for how long: minutes (90), units (30d, 2w, 12h) or 0 for no end\n" unless defined $for && !ref $for && length $for;
    my $m = Hearth::Duration::parse_minutes($for, name => 'the length of the grant', allow_zero => 1, max => MAX_MINUTES);
    return $m;
}

sub grant ($s, $account_id, %o) {
    _need($s);
    my $m = parse_for($o{for});
    my $note = defined $o{note} && !ref $o{note} ? $o{note} =~ s/[\x00-\x1f\x7f]+/ /gr =~ s/^\s+|\s+$//gr : '';
    die "the note is at most 200 characters\n" if length $note > 200;
    my $source = $o{source} // 'admin';
    die "source must be admin, stripe or realm-default\n" unless $source =~ /^(?:admin|stripe|realm-default)$/;
    my $by = defined $o{by} && !ref $o{by} ? substr($o{by}, 0, 254) : '';
    my $dbh = _dbh($s);
    my ($id) = $dbh->selectrow_array('INSERT INTO identity.vault_grants (account_id, source, ends_at, granted_by, note) VALUES (?, ?, CASE WHEN ?::int = 0 THEN NULL ELSE now() + make_interval(mins => ?::int) END, ?, ?) RETURNING grant_id',
                                     undef, $account_id, $source, $m, $m, $by, $note);
    my $row = $dbh->selectrow_hashref('SELECT ' . COLS . ' FROM identity.vault_grants g JOIN identity.accounts a USING (account_id) WHERE g.grant_id = ?', undef, $id);
    _audit($s, $account_id, 'vault.granted', { grant_id => $id + 0, source => $source, for => ($m ? Hearth::Duration::minutes_words($m) : 'no end'), until => Hearth::Util::iso_time($row->{ends_at}), (length $note ? (note => $note) : ()), _ctx(%o) });
    return $row;
}

sub revoke ($s, $account_id, %o) {
    _need($s);
    my $n = _dbh($s)->do('UPDATE identity.vault_grants SET revoked_at = now() WHERE account_id = ? AND revoked_at IS NULL AND (ends_at IS NULL OR ends_at > now())', undef, $account_id);
    $n = 0 if $n eq '0E0';
    _audit($s, $account_id, 'vault.revoked', { grants => $n + 0, (defined $o{note} && length $o{note} ? (note => $o{note}) : ()), _ctx(%o) }) if $n;
    return $n + 0;
}

sub available ($s, $account_id, %o) {
    return 0 unless ready($s);
    my ($v) = _dbh($s)->selectrow_array('SELECT identity.vault_available(?, coalesce(to_timestamp(?::double precision), now()), ?)', undef, $account_id, $o{at}, ($o{realm_default} ? 1 : 0));
    return $v ? 1 : 0;
}

sub status ($s, $account_id, %o) {
    my $none = { available => 0, available_until => undef, source => undef, enrolled => 0, realm_default => ($o{realm_default} ? 1 : 0) };
    return { %$none, available => ($o{realm_default} ? 1 : 0), source => ($o{realm_default} ? 'realm-default' : undef) } unless ready($s);
    my $dbh = _dbh($s);
    my $at = $o{at};      # undef: the database's own now()
    my ($enrolled) = $dbh->selectrow_array('SELECT 1 FROM identity.vault_enrollment WHERE account_id = ?', undef, $account_id);
    my $rows = $dbh->selectall_arrayref('SELECT grant_id, source, ends_at FROM identity.vault_grants WHERE account_id = ? AND revoked_at IS NULL AND starts_at <= coalesce(to_timestamp(?::double precision), now()) AND (ends_at IS NULL OR ends_at > coalesce(to_timestamp(?::double precision), now())) ORDER BY ends_at DESC NULLS FIRST, grant_id DESC', { Slice => {} }, $account_id, $at, $at);
    my $st = { %$none, enrolled => ($enrolled ? 1 : 0) };
    if (@$rows) {
        $st->{available} = 1;
        $st->{source} = $rows->[0]{source};
        $st->{available_until} = defined $rows->[0]{ends_at} ? Hearth::Util::iso_time($rows->[0]{ends_at}) : undef;     # the first row is the one with no end, else the latest end
    }
    if ($o{realm_default}) { $st->{available} = 1; $st->{source} = 'realm-default' unless @$rows }
    # the realm's default has no end, whatever a grant says
    $st->{available_until} = undef if $o{realm_default};
    return $st;
}

sub list ($s, %o) {
    return { items => [], total => 0 } unless ready($s);
    my $dbh = _dbh($s);
    my (@w, @b);
    if (defined $o{account_id}) { push @w, 'g.account_id = ?'; push @b, $o{account_id} }
    push @w, '(g.revoked_at IS NULL AND g.starts_at <= now() AND (g.ends_at IS NULL OR g.ends_at > now()))' if $o{active};
    my $where = @w ? 'WHERE ' . join(' AND ', @w) : '';
    my ($total) = $dbh->selectrow_array("SELECT count(*) FROM identity.vault_grants g $where", undef, @b);
    my $limit = defined $o{limit} && $o{limit} =~ /^\d+$/ ? $o{limit} + 0 : 50; $limit = 500 if $limit > 500; $limit = 1 if $limit < 1;
    my $offset = defined $o{offset} && $o{offset} =~ /^\d+$/ ? $o{offset} + 0 : 0;
    my $rows = $dbh->selectall_arrayref('SELECT ' . COLS . " FROM identity.vault_grants g JOIN identity.accounts a USING (account_id) $where ORDER BY g.created_at DESC, g.grant_id DESC LIMIT $limit OFFSET $offset", { Slice => {} }, @b);
    return { items => $rows, total => $total + 0, limit => $limit, offset => $offset };
}

sub row_out ($r) {
    return undef unless $r;
    my $iso = \&Hearth::Util::iso_time;
    return { id => $r->{grant_id} + 0, email => $r->{email}, source => $r->{source}, starts_at => $iso->($r->{starts_at}), ends_at => $iso->($r->{ends_at}),
             granted_by => (length($r->{granted_by} // '') ? $r->{granted_by} : undef), note => (length($r->{note} // '') ? $r->{note} : undef),
             created_at => $iso->($r->{created_at}), revoked_at => $iso->($r->{revoked_at}), active => ($r->{active} ? JSON::PP::true : JSON::PP::false) };
}

# the account answer's `vault` block: { available, available_until, enrolled } -- booleans are JSON booleans, available_until ISO 8601 or null
sub status_out ($st) {
    return { available => ($st->{available} ? JSON::PP::true : JSON::PP::false), available_until => $st->{available_until}, enrolled => ($st->{enrolled} ? JSON::PP::true : JSON::PP::false) };
}

# a one-line sentence for a status (the operator verb, the admin page)
sub words ($st) {
    return 'not available' unless $st->{available};
    return 'available, with no end' . ($st->{source} && $st->{source} eq 'realm-default' ? ' (the realm makes it available to everyone)' : '') unless defined $st->{available_until};
    return "available until $st->{available_until}";
}

1;
