package Hearth::Certificates::Store;
use v5.36;
use Hearth::DB::Client;
use JSON::PP ();

# The realm's certificate bundles in the realm's database (schema/certificates/001_bundles.sql,
# docs/certificates.md "Bundles for the whole realm"): what each bundle's certificate covers, who is ordering it now
# (the claim), and which bundle every customer domain belongs to for life. One object per database handle,
# like Hearth::Fleet::Store; every time is a unix time the caller passes in, so the issuer's clock is the one
# that counts and a test needs no waiting. The private key is not here: only the certificate and its chain.
#
#   my $st = Hearth::Certificates::Store->for_config($cfg);      # undef without a database block
#   $st->ensure_bundle('domains-1');                               # a row, empty, for a bundle that has no certificate yet
#   $st->claim('domains-1', $by, $now, $stale_after);              # 1: this node may order it now; 0: another node is on it
#   $st->publish('domains-1', %cert);                              # the order succeeded: the row, the claim released
#   $st->fail('domains-1', $why, $now);                            # it failed: the claim released, the reason kept
#
# The row as a hash: { name, kind, names => [...], cert_pem, chain_pem, fingerprint, not_before, not_after (unix),
# issued_by, issued_at, renewing_since, renewing_by, last_error, last_attempt }.

sub new ($class, %o) { return bless { dbh => $o{dbh} }, $class }
sub dbh ($self) { $self->{dbh} }

sub for_config ($class, $cfg) {
    return undef unless ref $cfg eq 'HASH' && ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    return $class->new(dbh => Hearth::DB::Client->connect($cfg));
}

# is the schema there yet (hearth apply migrates it; hearth db migrate certificates)
sub table_ok ($self) { my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('certificates.bundles') IS NOT NULL") }; return $ok ? 1 : 0 }

use constant COLS => q{name, kind, names::text AS names, cert_pem, chain_pem, fingerprint, extract(epoch FROM not_before)::bigint AS not_before, extract(epoch FROM not_after)::bigint AS not_after,
    issued_by, extract(epoch FROM issued_at)::bigint AS issued_at, extract(epoch FROM renewing_since)::bigint AS renewing_since, renewing_by, last_error, extract(epoch FROM last_attempt)::bigint AS last_attempt};

sub _row ($r) {
    return undef unless $r;
    my %r = %$r;
    $r{names} = eval { JSON::PP->new->decode($r{names} // '[]') } // [];
    $r{names} = [] unless ref $r{names} eq 'ARRAY';
    return \%r;
}

sub bundles ($self) {
    return map { _row($_) } @{ $self->{dbh}->selectall_arrayref('SELECT ' . COLS . ' FROM certificates.bundles ORDER BY (name = \'suite\') DESC, name', { Slice => {} }) // [] };
}
sub bundle ($self, $name) { return _row($self->{dbh}->selectrow_hashref('SELECT ' . COLS . ' FROM certificates.bundles WHERE name = ?', undef, $name)) }

sub ensure_bundle ($self, $name) {
    my $kind = $name eq 'suite' ? 'suite' : 'domains';
    $self->{dbh}->do('INSERT INTO certificates.bundles (name, kind) VALUES (?, ?) ON CONFLICT (name) DO NOTHING', undef, $name, $kind);
    return 1;
}

# ---- the domains: which bundle each belongs to ----------------------------------------------------

sub domains ($self) {
    return @{ $self->{dbh}->selectall_arrayref(q{SELECT domain, bundle, extract(epoch FROM added_at)::bigint AS added_at, extract(epoch FROM dropped_at)::bigint AS dropped_at,
        set_aside_reason, extract(epoch FROM set_aside_at)::bigint AS set_aside_at FROM certificates.bundle_domains ORDER BY bundle, domain}, { Slice => {} }) // [] };
}
# a new domain in a bundle (its row made first); one already there keeps its bundle -- two nodes assigning the same domain
# at once, the first wins and the other reads it back -- and comes back from dropped
sub assign ($self, $domain, $bundle, $now) {
    $self->ensure_bundle($bundle);
    $self->{dbh}->do('INSERT INTO certificates.bundle_domains (domain, bundle, added_at) VALUES (?, ?, to_timestamp(?::double precision)) ON CONFLICT (domain) DO UPDATE SET dropped_at = NULL', undef, lc $domain, $bundle, $now);
    return 1;
}
sub drop ($self, $domain, $now) { $self->{dbh}->do('UPDATE certificates.bundle_domains SET dropped_at = to_timestamp(?::double precision) WHERE domain = ? AND dropped_at IS NULL', undef, $now, lc $domain); return 1 }
sub set_aside ($self, $domain, $reason, $now) {
    $self->{dbh}->do('UPDATE certificates.bundle_domains SET set_aside_reason = ?, set_aside_at = to_timestamp(?::double precision) WHERE domain = ?', undef, $reason, $now, lc $domain);
    return 1;
}
sub clear_aside ($self, $domain) { $self->{dbh}->do('UPDATE certificates.bundle_domains SET set_aside_reason = NULL, set_aside_at = NULL WHERE domain = ?', undef, lc $domain); return 1 }
# the dropped domains leave once the bundle has been reissued without them
sub remove_domains ($self, @domains) { $self->{dbh}->do('DELETE FROM certificates.bundle_domains WHERE domain = ? AND dropped_at IS NOT NULL', undef, lc $_) for @domains; return scalar @domains }

# ---- the claim and the result ------------------------------------------------------------------------

# this node takes the order: one statement, the row locked and skipped when another node holds it; a claim older than
# $stale_after seconds is a node that died and may be taken over. 1 when it is ours, 0 when not
sub claim ($self, $name, $by, $now, $stale_after) {
    $self->ensure_bundle($name);
    my $r = $self->{dbh}->selectrow_arrayref(<<'SQL', undef, $name, $now - $stale_after, $now, $by);
WITH c AS (SELECT name FROM certificates.bundles WHERE name = ? AND (renewing_since IS NULL OR renewing_since < to_timestamp(?::double precision)) FOR UPDATE SKIP LOCKED)
UPDATE certificates.bundles b SET renewing_since = to_timestamp(?::double precision), renewing_by = ? FROM c WHERE b.name = c.name RETURNING b.name
SQL
    return $r ? 1 : 0;
}
sub release ($self, $name) { $self->{dbh}->do('UPDATE certificates.bundles SET renewing_since = NULL, renewing_by = NULL WHERE name = ?', undef, $name); return 1 }

# the order succeeded: %c = names, cert_pem, chain_pem, fingerprint, not_before, not_after, issued_by, issued_at
sub publish ($self, $name, %c) {
    $self->{dbh}->do(<<'SQL', undef, JSON::PP->new->canonical->encode($c{names}), @c{qw(cert_pem chain_pem fingerprint not_before not_after issued_by issued_at)}, $name);
UPDATE certificates.bundles SET names = ?::jsonb, cert_pem = ?, chain_pem = ?, fingerprint = ?, not_before = to_timestamp(?::double precision), not_after = to_timestamp(?::double precision),
    issued_by = ?, issued_at = to_timestamp(?::double precision), renewing_since = NULL, renewing_by = NULL, last_error = NULL WHERE name = ?
SQL
    return 1;
}
sub fail ($self, $name, $why, $now) {
    $self->{dbh}->do('UPDATE certificates.bundles SET renewing_since = NULL, renewing_by = NULL, last_error = ?, last_attempt = to_timestamp(?::double precision) WHERE name = ?', undef, substr($why, 0, 2000), $now, $name);
    return 1;
}

1;
