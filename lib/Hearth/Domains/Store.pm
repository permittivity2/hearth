package Hearth::Domains::Store;
use v5.36;
use JSON::PP ();

# identity.domains (schema identity 021; docs/domains.md): the realm's domains, their owners, registrars, states and the
# last checks. Plain DBI on a handle the caller owns -- the domains feature's verbs, the login's admin page and the API
# each hand theirs in. Rows come back as hashes with the owner's address (`owner`, NULL for no user), the glue and the
# expected set decoded, the registrar's nameservers as a list, stamps as epoch seconds (`*_epoch`) beside the text.
#
#   table_ok  list(state => , account_id => )  get($domain)  add(domain => , registrar => , account_id => , state => , base => , added_by => , notes => )
#   fill_import($domain, registrar => , account_id => , base => )   set_state($domain, $state)  set_owner($domain, $account_id|undef)
#   save_glue($domain, ok => , glue => , expected => )   save_registrar($domain, \%standing | error => $words)
#   due(glue_pending_minutes => 5, glue_active_minutes => 60, registrar_minutes => 60, all => 0)   delete($domain)  counts
#   (identity 022) set_pending($domain, \%pending | undef)  set_delegate($domain, 'suite'|'registrar')  set_serves($domain, [...])
#   start_removal($domain, \%removal)  pending_rows  removing_rows  aliases_at($domain)  accounts_at($domain)  set_owner_and_catchall(...)
#   (identity 023) tombstone($domain)  removed_rows  purge_due  restore_row($domain, $state)  set_no_registrar($domain, 0|1)
#   (identity 025) uuid on every row (made at the insert, kept for the row's life: a removal and a restore keep it)
#   same_id($row, $typed)  whether what was typed is the row's id (any case, braces and spaces ignored)
# A database before identity 022 (a login node reading ahead of the leader's apply) is read without its columns: serves
# empty, delegate 'suite', nothing pending -- and nothing that writes them works there (has_022 says why).

use constant STATES => qw(added glue-pending active removing removed);
# the states of a removal: the domain's tombstone (identity 023) subtracts it from every derived list, the config's too
use constant GONE_STATES => qw(removing removed);
sub gone_state ($state) { return (grep { $_ eq ($state // '') } GONE_STATES) ? 1 : 0 }

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { $self->{dbh} }
sub table_ok ($self) { my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('identity.domains') IS NOT NULL") }; return $ok ? 1 : 0 }
# identity 022's columns (serves, delegate, pending, removal): asked once per handle
sub has_022 ($self) {
    return $self->{has_022} if defined $self->{has_022};
    my ($n) = eval { $self->{dbh}->selectrow_array(q{SELECT count(*) FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'domains' AND column_name IN ('serves', 'delegate', 'pending', 'removal')}) };
    return $self->{has_022} = (($n // 0) == 4 ? 1 : 0);
}
# identity 023's columns (keep_until, no_registrar) and the state 'removed'
sub has_023 ($self) {
    return $self->{has_023} if defined $self->{has_023};
    my ($n) = eval { $self->{dbh}->selectrow_array(q{SELECT count(*) FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'domains' AND column_name IN ('keep_until', 'no_registrar')}) };
    return $self->{has_023} = (($n // 0) == 2 ? 1 : 0);
}
sub need_023 ($self) { die "domains: the domains table has no columns of identity 023 yet: sudo hearth apply on an identity node after the upgrade\n" unless $self->has_023; return 1 }
# identity 025's column (uuid): the domain's id a confirming change carries beside its name
sub has_025 ($self) {
    return $self->{has_025} if defined $self->{has_025};
    my ($n) = eval { $self->{dbh}->selectrow_array(q{SELECT count(*) FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'domains' AND column_name = 'uuid'}) };
    return $self->{has_025} = (($n // 0) == 1 ? 1 : 0);
}
sub need_025 ($self) { die "domains: the domains table has no ids yet (identity 025): sudo hearth apply on an identity node after the upgrade\n" unless $self->has_025; return 1 }
sub need_022 ($self) { die "domains: the domains table has no columns of identity 022 yet: sudo hearth apply on an identity node after the upgrade\n" unless $self->has_022; return 1 }
use constant SERVES_ALL => qw(mail dns names);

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
my $COLS_022 = q{, array_to_json(d.serves)::text AS serves, d.delegate, d.pending::text AS pending, d.removal::text AS removal};
my $COLS_021 = q{, '[]' AS serves, 'suite' AS delegate, NULL::text AS pending, NULL::text AS removal};
my $COLS_023 = q{, d.keep_until::text AS keep_until, extract(epoch FROM d.keep_until)::bigint AS keep_epoch, d.no_registrar};
my $COLS_022b = q{, NULL::text AS keep_until, NULL::bigint AS keep_epoch, false AS no_registrar};
my $COLS_025 = q{, d.uuid::text AS uuid};
my $COLS_024 = q{, NULL::text AS uuid};
sub _cols ($self) { return $COLS . ($self->has_022 ? $COLS_022 : $COLS_021) . ($self->has_023 ? $COLS_023 : $COLS_022b) . ($self->has_025 ? $COLS_025 : $COLS_024) }

sub _row ($r) {
    return undef unless $r;
    for my $k (qw(glue expected reg_nameservers serves pending removal)) { $r->{$k} = defined $r->{$k} ? eval { JSON::PP->new->decode($r->{$k}) } : undef }
    $r->{reg_nameservers} = [] unless ref $r->{reg_nameservers} eq 'ARRAY';
    $r->{serves} = [] unless ref $r->{serves} eq 'ARRAY';
    $r->{delegate} //= 'suite';
    for my $k (qw(pending removal)) { $r->{$k} = undef unless ref $r->{$k} eq 'HASH' }
    for my $k (qw(base reg_ok reg_locked reg_auto_renew reg_whois_privacy glue_ok no_registrar)) { $r->{$k} = defined $r->{$k} ? ($r->{$k} ? 1 : 0) : undef }
    $r->{base} //= 0;
    $r->{no_registrar} //= 0;
    $r->{reg_days_left} += 0 if defined $r->{reg_days_left};
    return $r;
}

sub list ($self, %o) {
    my (@w, @b);
    if (defined $o{state})      { push @w, 'd.state = ?';      push @b, $o{state} }
    if (defined $o{account_id}) { push @w, 'd.account_id = ?'; push @b, $o{account_id} }
    if (defined $o{domains})    { push @w, 'd.domain = ANY(?::text[])'; push @b, '{' . join(',', map { '"' . (s/(["\\])/\\$1/gr) . '"' } @{ $o{domains} }) . '}' }
    my $sql = 'SELECT ' . $self->_cols . " FROM identity.domains d LEFT JOIN identity.accounts a ON a.account_id = d.account_id"
            . (@w ? ' WHERE ' . join(' AND ', @w) : '') . ' ORDER BY d.base DESC, d.domain';
    return map { _row($_) } @{ $self->{dbh}->selectall_arrayref($sql, { Slice => {} }, @b) };
}

sub get ($self, $domain) {
    return _row($self->{dbh}->selectrow_hashref('SELECT ' . $self->_cols . " FROM identity.domains d LEFT JOIN identity.accounts a ON a.account_id = d.account_id WHERE d.domain = ?", undef, lc($domain // '')));
}

# what was typed is the row's id: a uuid, any case, with or without braces and spaces around it
sub norm_id ($v) { my $t = lc($v // ''); $t =~ s/^[\s{]+|[\s}]+$//g; return $t =~ /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/ ? $t : undef }
sub same_id ($row, $typed) { my $t = norm_id($typed); return defined $t && defined $row->{uuid} && $t eq lc $row->{uuid} ? 1 : 0 }

sub counts ($self) {
    my $rows = $self->{dbh}->selectall_arrayref('SELECT state, count(*) FROM identity.domains GROUP BY state');
    return { map { $_->[0] => $_->[1] + 0 } @$rows };
}

# a new row; dies when the domain is there already. serves => [...], pending => {...} need identity 022.
sub add ($self, %o) {
    my $state = $o{state} // 'added';
    die "domains: '$state' is not a state (" . join(', ', STATES) . ")\n" unless grep { $_ eq $state } STATES;
    $self->{dbh}->do(<<'SQL', undef, lc $o{domain}, $o{registrar} // '', $o{account_id}, $state, ($o{base} ? 1 : 0), $o{added_by} // '', $o{notes} // '', $state);
INSERT INTO identity.domains (domain, registrar, account_id, state, base, added_by, notes, active_since)
VALUES (?, ?, ?, ?, ?, ?, ?, CASE WHEN ? = 'active' THEN now() END)
SQL
    if ($self->has_022) {
        $self->set_serves($o{domain}, $o{serves}) if ref $o{serves} eq 'ARRAY';
        $self->set_pending($o{domain}, $o{pending}) if ref $o{pending} eq 'HASH';
        $self->set_delegate($o{domain}, $o{delegate}) if defined $o{delegate};
    }
    $self->set_no_registrar($o{domain}, 1) if $o{no_registrar} && $self->has_023;
    return 1;
}
sub _arr (@l) { return '{' . join(',', map { '"' . (s/(["\\])/\\$1/gr) . '"' } @l) . '}' }
sub set_serves ($self, $domain, $serves) {
    $self->need_022;
    my %ok = map { $_ => 1 } SERVES_ALL;
    my %s; my @v = grep { $ok{$_} && !$s{$_}++ } @{ $serves // [] };
    return $self->{dbh}->do('UPDATE identity.domains SET serves = ?::text[] WHERE domain = ?', undef, _arr(@v), lc $domain) + 0;
}
my $JP = JSON::PP->new->canonical;
sub set_pending ($self, $domain, $p) { $self->need_022; return $self->{dbh}->do('UPDATE identity.domains SET pending = ?::jsonb WHERE domain = ?', undef, (ref $p eq 'HASH' ? $JP->encode($p) : undef), lc $domain) + 0 }
sub set_delegate ($self, $domain, $to) {
    $self->need_022;
    die "domains: delegate is 'suite' or 'registrar'\n" unless ($to // '') =~ /^(?:suite|registrar)$/;
    return $self->{dbh}->do('UPDATE identity.domains SET delegate = ? WHERE domain = ?', undef, $to, lc $domain) + 0;
}
sub set_notes ($self, $domain, $notes) { return $self->{dbh}->do('UPDATE identity.domains SET notes = ? WHERE domain = ?', undef, $notes // '', lc $domain) + 0 }
# the removal starts: state removing, what it said (by, at, force, restore_registrar_dns, the alias rows it took away)
sub start_removal ($self, $domain, $removal) {
    $self->need_022;
    return $self->{dbh}->do("UPDATE identity.domains SET state = 'removing', state_at = now(), removal = ?::jsonb WHERE domain = ?", undef, $JP->encode($removal // {}), lc $domain) + 0;
}
sub set_no_registrar ($self, $domain, $on) { $self->need_023; return $self->{dbh}->do('UPDATE identity.domains SET no_registrar = ? WHERE domain = ?', undef, ($on ? 1 : 0), lc $domain) + 0 }
# the removal starts with its tombstone's time (identity 023): keep_until = now + the days given
sub set_keep_until ($self, $domain, $days) {
    return 0 unless $self->has_023;
    return $self->{dbh}->do("UPDATE identity.domains SET keep_until = now() + make_interval(days => ?::int) WHERE domain = ?", undef, int($days), lc $domain) + 0;
}
# the zone is gone from the world (or forced): the row stays as the tombstone, state removed
sub tombstone ($self, $domain) {
    $self->need_023;
    return $self->{dbh}->do("UPDATE identity.domains SET state = 'removed', state_at = now() WHERE domain = ? AND state = 'removing'", undef, lc $domain) + 0;
}
sub removed_rows ($self) { return $self->has_023 ? $self->list(state => 'removed') : () }
# the tombstones whose time is up (keep_until passed)
sub purge_due ($self, $now = time) {
    return () unless $self->has_023;
    return grep { defined $_->{keep_epoch} && $_->{keep_epoch} <= $now } $self->list(state => 'removed');
}
# a removal undone: the state it had, the removal's record and the tombstone's time cleared
sub restore_row ($self, $domain, $state) {
    die "domains: '$state' is not a state to restore to\n" unless grep { $_ eq $state } qw(added glue-pending active);
    return $self->{dbh}->do("UPDATE identity.domains SET state = ?, state_at = now(), removal = NULL" . ($self->has_023 ? ', keep_until = NULL' : '') . " WHERE domain = ?", undef, $state, lc $domain) + 0;
}
sub pending_rows ($self) { return $self->has_022 ? grep { $_->{pending} } $self->list : () }
sub removing_rows ($self) { return $self->list(state => 'removing') }
# the alias rows at the domain itself (anything@domain, the catch-all @domain among them), with the account each belongs to
sub aliases_at ($self, $domain) {
    return @{ $self->{dbh}->selectall_arrayref(q{SELECT l.alias_id, l.address, l.forward_to, l.enabled, a.email FROM identity.aliases l JOIN identity.accounts a USING (account_id)
                                                WHERE lower(l.address) LIKE '%@' || ? ORDER BY lower(l.address)}, { Slice => {} }, lc $domain) };
}
# the accounts whose own address is at the domain (they block a removal: their mail would have nowhere to go)
sub accounts_at ($self, $domain) {
    return @{ $self->{dbh}->selectcol_arrayref(q{SELECT email FROM identity.accounts WHERE lower(email) LIKE '%@' || ? AND status <> 'deleted' ORDER BY lower(email)}, undef, lc $domain) };
}

# what an import fills on a row that is there already: a registrar and an owner only where the row has none, the base
# flag always; answers the fields it changed (empty: nothing)
sub fill_import ($self, $domain, %o) {
    my $r = $self->get($domain) or return ();
    my @set;
    if (length($o{registrar} // '') && !length($r->{registrar} // '')) { $self->{dbh}->do('UPDATE identity.domains SET registrar = ? WHERE domain = ?', undef, $o{registrar}, $r->{domain}); push @set, 'registrar' }
    if (defined $o{account_id} && !defined $r->{account_id}) { $self->{dbh}->do('UPDATE identity.domains SET account_id = ? WHERE domain = ?', undef, $o{account_id}, $r->{domain}); push @set, 'owner' }
    if (($o{base} ? 1 : 0) != $r->{base}) { $self->{dbh}->do('UPDATE identity.domains SET base = ? WHERE domain = ?', undef, ($o{base} ? 1 : 0), $r->{domain}); push @set, 'base' }
    # what the realm does for it (identity 022): what the import found, filled once -- a row an administrator shaped stays as it is
    if (ref $o{serves} eq 'ARRAY' && @{ $o{serves} } && $self->has_022 && !@{ $r->{serves} }) { $self->set_serves($r->{domain}, $o{serves}); push @set, 'serves' }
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
 WHERE state NOT IN ('removing', 'removed') AND (? OR glue_checked_at IS NULL
        OR (state IN ('added', 'glue-pending') AND glue_checked_at < now() - make_interval(mins => ?::int) + interval '20 seconds')
        OR (state = 'active' AND glue_checked_at < now() - make_interval(mins => ?::int) + interval '20 seconds'))
 ORDER BY domain
SQL
    my $reg = $self->{dbh}->selectcol_arrayref(<<'SQL', undef, $all, $rm);
SELECT domain FROM identity.domains
 WHERE state NOT IN ('removing', 'removed') AND registrar <> '' AND (? OR reg_checked_at IS NULL OR reg_checked_at < now() - make_interval(mins => ?::int) + interval '20 seconds')
 ORDER BY domain
SQL
    return { glue => $glue, registrar => $reg };
}

1;
