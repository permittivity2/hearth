package Hearth::Mail::BlockLink::Store;
use v5.36;
use JSON::PP ();
use Hearth::Util ();

# The SQL behind the click-to-block link (mail.block_links, schema/mail/002). The
# milter writes a row per message it links; the login service reads one back when
# the link is opened. One object per database handle. A link is good for `days`
# (90): find() ignores older rows, purge() drops them.

sub new ($class, %o) { return bless { dbh => $o{dbh}, days => $o{days} // 90 }, $class }
sub dbh  ($self) { $self->{dbh} }
sub days ($self) { $self->{days} }

# is the table there? (the mail schema is migrated by the mail feature; a login node without
# mail anywhere in the suite never has it)
sub table_ok ($self) {
    my ($ok) = $self->{dbh}->selectrow_array("SELECT to_regclass('mail.block_links') IS NOT NULL");
    return $ok ? 1 : 0;
}

# a new link for these recipients ([ { address, account_id, kind }, ... ]); returns the token
sub create ($self, $recipients) {
    my $token = random_token();
    $self->{dbh}->do('INSERT INTO mail.block_links (token, recipients) VALUES (?, ?::jsonb)', undef, $token, JSON::PP->new->canonical->encode($recipients));
    return $token;
}

# the link, or undef: unknown, malformed, or older than `days`
sub find ($self, $token) {
    return undef unless defined $token && $token =~ /^[0-9a-f]{64}$/;
    my $row = $self->{dbh}->selectrow_hashref('SELECT token, recipients::text AS recipients, created_at FROM mail.block_links WHERE token = ? AND created_at > now() - make_interval(days => ?)', undef, $token, $self->{days} + 0)
        or return undef;
    $row->{recipients} = eval { JSON::PP->new->decode($row->{recipients}) } // [];
    return $row;
}

# The masked addresses of an account that mail has come to, newest first, from the links' recipient
# lists: address, kind (alias | catchall | domain), when the last message came and how many there were.
# This is how the account page knows the addresses at the account's own domain (nothing else records
# them: the domain is a rule, not rows), so it goes back as far as the links do (`days`) and only
# while the link is on for the account -- an opted-out account's hits are never recorded.
sub seen ($self, $id, $limit = 200) {
    return @{ $self->{dbh}->selectall_arrayref(<<'SQL', { Slice => {} }, $id + 0, $limit + 0) };
SELECT r->>'address' AS address, r->>'kind' AS kind, max(l.created_at) AS last_seen, count(*) AS messages
  FROM mail.block_links l, jsonb_array_elements(l.recipients) r
 WHERE (r->>'account_id')::bigint = ? AND r->>'kind' <> 'primary'
 GROUP BY 1, 2 ORDER BY max(l.created_at) DESC, 1 LIMIT ?
SQL
}

# drop the links older than `days`; returns how many went
sub purge ($self) {
    my $n = $self->{dbh}->do('DELETE FROM mail.block_links WHERE created_at < now() - make_interval(days => ?)', undef, $self->{days} + 0);
    return $n eq '0E0' ? 0 : $n + 0;
}

# ---- the per-account opt-out (mail.block_link_optout, schema/mail/003): a row = no link for me ----
sub optout_table_ok ($self) {
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('mail.block_link_optout') IS NOT NULL") };
    return $ok ? 1 : 0;
}
sub opted_out ($self, $id) {
    my ($x) = eval { $self->{dbh}->selectrow_array('SELECT 1 FROM mail.block_link_optout WHERE account_id = ?', undef, $id) };
    return $x ? 1 : 0;
}
sub set_optout ($self, $id, $out) {
    if ($out) { $self->{dbh}->do('INSERT INTO mail.block_link_optout (account_id) VALUES (?) ON CONFLICT DO NOTHING', undef, $id) }
    else      { $self->{dbh}->do('DELETE FROM mail.block_link_optout WHERE account_id = ?', undef, $id) }
    return 1;
}

# 32 random bytes, as 64 hex characters: fits in a URL and a header, nothing to escape
sub random_token () { return Hearth::Util::random_token(64, 'hex') }

1;
