package Hearth::Domains::Store;
use v5.36;
use JSON::PP ();

# identity.domains (schema identity 021; docs/domains.md): the suite's domains, their owners, registrars, states and the
# last checks. Plain DBI on a handle the caller owns -- the domains feature's verbs, the login's admin page and the API
# each hand theirs in. Rows come back as hashes with the owner's address (`owner`, NULL for no user), the glue and the
# expected set decoded, the registrar's nameservers as a list, stamps as epoch seconds (`*_epoch`) beside the text.
#
#   table_ok  list(state => , account_id => )  get($domain)  add(domain => , registrar => , account_id => , state => , base => , added_by => , notes => )
#   fill_import($domain, registrar => , account_id => , base => )   set_state($domain, $state)  set_owner($domain, $account_id|undef)
#   save_glue($domain, ok => , glue => , expected => )   save_registrar($domain, \%standing | error => $words)
#   due(glue_pending_minutes => 5, glue_active_minutes => 60, registrar_minutes => 60, all => 0)   delete($domain)  counts

use constant STATES => qw(added glue-pending active removing);

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { $self->{dbh} }
sub table_ok ($self) { my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('identity.domains') IS NOT NULL") }; return $ok ? 1 : 0 }

my $COLS = <<'SQL';
d.domain, d.registrar, d.account_id, a.email AS owner, d.state, d.base, d.added_by, d.notes,
d.added_at::text AS added_at, d.state_at::text AS state_at, d.active_since::text AS active_since,
extract(epoch FROM d.state_at)::bigint AS state_epoch, extract(epoch FROM d.active_since)::bigint AS active_epoch,
d.reg_checked_at::text AS reg_checked_at, extract(epoch FROM d.reg_checked_at)::bigint AS reg_checked_epoch,
d.reg_ok, d.reg_status, d.reg_expires::text AS reg_expires, (d.reg_expires - current_date) AS reg_days_left,
d.reg_locked, d.reg_auto_renew, d.reg_whois_privacy, array_to_json(d.reg_nameservers)::text AS reg_nameservers, d.reg_error,
d.glue_checked_at::text AS glue_checked_at, extract(epoch FROM d.glue_checked_at)::bigint AS glue_checked_epoch,
d.glue_ok, d.glue::text AS glue, d.expected::text AS expected
SQL

sub _row ($r) {
    return undef unless $r;
    for my $k (qw(glue expected reg_nameservers)) { $r->{$k} = defined $r->{$k} ? eval { JSON::PP->new->decode($r->{$k}) } : undef }
    $r->{reg_nameservers} = [] unless ref $r->{reg_nameservers} eq 'ARRAY';
    for my $k (qw(base reg_ok reg_locked reg_auto_renew reg_whois_privacy glue_ok)) { $r->{$k} = defined $r->{$k} ? ($r->{$k} ? 1 : 0) : undef }
    $r->{base} //= 0;
    $r->{reg_days_left} += 0 if defined $r->{reg_days_left};
    return $r;
}

sub list ($self, %o) {
    my (@w, @b);
    if (defined $o{state})      { push @w, 'd.state = ?';      push @b, $o{state} }
    if (defined $o{account_id}) { push @w, 'd.account_id = ?'; push @b, $o{account_id} }
    if (defined $o{domains})    { push @w, 'd.domain = ANY(?::text[])'; push @b, '{' . join(',', map { '"' . (s/(["\\])/\\$1/gr) . '"' } @{ $o{domains} }) . '}' }
    my $sql = "SELECT $COLS FROM identity.domains d LEFT JOIN identity.accounts a ON a.account_id = d.account_id"
            . (@w ? ' WHERE ' . join(' AND ', @w) : '') . ' ORDER BY d.base DESC, d.domain';
    return map { _row($_) } @{ $self->{dbh}->selectall_arrayref($sql, { Slice => {} }, @b) };
}

sub get ($self, $domain) {
    return _row($self->{dbh}->selectrow_hashref("SELECT $COLS FROM identity.domains d LEFT JOIN identity.accounts a ON a.account_id = d.account_id WHERE d.domain = ?", undef, lc($domain // '')));
}

sub counts ($self) {
    my $rows = $self->{dbh}->selectall_arrayref('SELECT state, count(*) FROM identity.domains GROUP BY state');
    return { map { $_->[0] => $_->[1] + 0 } @$rows };
}

# a new row; dies when the domain is there already
sub add ($self, %o) {
    my $state = $o{state} // 'added';
    die "domains: '$state' is not a state (" . join(', ', STATES) . ")\n" unless grep { $_ eq $state } STATES;
    $self->{dbh}->do(<<'SQL', undef, lc $o{domain}, $o{registrar} // '', $o{account_id}, $state, ($o{base} ? 1 : 0), $o{added_by} // '', $o{notes} // '', $state);
INSERT INTO identity.domains (domain, registrar, account_id, state, base, added_by, notes, active_since)
VALUES (?, ?, ?, ?, ?, ?, ?, CASE WHEN ? = 'active' THEN now() END)
SQL
    return 1;
}

# what an import fills on a row that is there already: a registrar and an owner only where the row has none, the base
# flag always; answers the fields it changed (empty: nothing)
sub fill_import ($self, $domain, %o) {
    my $r = $self->get($domain) or return ();
    my @set;
    if (length($o{registrar} // '') && !length($r->{registrar} // '')) { $self->{dbh}->do('UPDATE identity.domains SET registrar = ? WHERE domain = ?', undef, $o{registrar}, $r->{domain}); push @set, 'registrar' }
    if (defined $o{account_id} && !defined $r->{account_id}) { $self->{dbh}->do('UPDATE identity.domains SET account_id = ? WHERE domain = ?', undef, $o{account_id}, $r->{domain}); push @set, 'owner' }
    if (($o{base} ? 1 : 0) != $r->{base}) { $self->{dbh}->do('UPDATE identity.domains SET base = ? WHERE domain = ?', undef, ($o{base} ? 1 : 0), $r->{domain}); push @set, 'base' }
    return @set;
}

sub set_state ($self, $domain, $state) {
    die "domains: '$state' is not a state (" . join(', ', STATES) . ")\n" unless grep { $_ eq $state } STATES;
    return $self->{dbh}->do(<<'SQL', undef, $state, $state, lc $domain, $state) + 0;
UPDATE identity.domains SET state = ?, state_at = now(),
       active_since = CASE WHEN ? = 'active' THEN coalesce(active_since, now()) ELSE active_since END
 WHERE domain = ? AND state <> ?
SQL
}

sub set_owner ($self, $domain, $account_id) { return $self->{dbh}->do('UPDATE identity.domains SET account_id = ? WHERE domain = ?', undef, $account_id, lc $domain) + 0 }
sub delete ($self, $domain) { return $self->{dbh}->do('DELETE FROM identity.domains WHERE domain = ?', undef, lc $domain) + 0 }

my $J = JSON::PP->new->canonical;
sub save_glue ($self, $domain, %o) {
    return $self->{dbh}->do('UPDATE identity.domains SET glue_checked_at = now(), glue_ok = ?, glue = ?::jsonb, expected = ?::jsonb WHERE domain = ?', undef,
        ($o{ok} ? 1 : 0), $J->encode($o{glue} // {}), $J->encode($o{expected} // {}), lc $domain) + 0;
}

# the registrar's standing (Hearth::Registrar::Provider::standing), or error => words when it could not be asked: the
# error is recorded beside the last standing, which stays as it was
sub save_registrar ($self, $domain, $s) {
    if (defined $s->{error}) { return $self->{dbh}->do('UPDATE identity.domains SET reg_checked_at = now(), reg_error = ? WHERE domain = ?', undef, $s->{error}, lc $domain) + 0 }
    my $ns = '{' . join(',', map { '"' . (s/(["\\])/\\$1/gr) . '"' } @{ $s->{nameservers} // [] }) . '}';
    my $tf = sub ($v) { defined $v ? ($v ? 1 : 0) : undef };
    return $self->{dbh}->do(<<'SQL', undef, $tf->($s->{ok}), $s->{status}, $s->{expires}, $tf->($s->{locked}), $tf->($s->{auto_renew}), $tf->($s->{whois_privacy}), $ns, (@{ $s->{problems} // [] } ? join('; ', @{ $s->{problems} }) : undef), lc $domain) + 0;
UPDATE identity.domains SET reg_checked_at = now(), reg_ok = ?, reg_status = ?, reg_expires = ?::date, reg_locked = ?, reg_auto_renew = ?,
       reg_whois_privacy = ?, reg_nameservers = ?::text[], reg_error = ?
 WHERE domain = ?
SQL
}

# the domains a run of the checker should look at: { glue => [domains], registrar => [domains] } -- glue for every
# domain pending (or never checked) older than glue_pending_minutes, for the active ones older than glue_active_minutes;
# the registrar for every domain with a registrar named whose last ask is older than registrar_minutes. all => 1: every row.
sub due ($self, %o) {
    my ($gp, $ga, $rm) = map { ($_ // 0) + 0 } @o{qw(glue_pending_minutes glue_active_minutes registrar_minutes)};
    $gp ||= 5; $ga ||= 60; $rm ||= 60;
    my $all = $o{all} ? 1 : 0;
    my $glue = $self->{dbh}->selectcol_arrayref(<<'SQL', undef, $all, $gp, $ga);
SELECT domain FROM identity.domains
 WHERE state <> 'removing' AND (? OR glue_checked_at IS NULL
        OR (state IN ('added', 'glue-pending') AND glue_checked_at < now() - make_interval(mins => ?::int) + interval '20 seconds')
        OR (state = 'active' AND glue_checked_at < now() - make_interval(mins => ?::int) + interval '20 seconds'))
 ORDER BY domain
SQL
    my $reg = $self->{dbh}->selectcol_arrayref(<<'SQL', undef, $all, $rm);
SELECT domain FROM identity.domains
 WHERE state <> 'removing' AND registrar <> '' AND (? OR reg_checked_at IS NULL OR reg_checked_at < now() - make_interval(mins => ?::int) + interval '20 seconds')
 ORDER BY domain
SQL
    return { glue => $glue, registrar => $reg };
}

1;
