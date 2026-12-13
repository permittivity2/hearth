#!/usr/bin/perl
# homelab-export: read the `homelab-*` fleet's database and write what Hearth's importers take.
#
# This is the exporter side of docs/migration.md for one particular older system (the
# homelab-* package family). It is not part of the hearthd package: run it on a node of that
# fleet (a database node, as postgres: `sudo -u postgres perl homelab-export.pl ...`, or with
# --dsn and PGUSER/PGPASSWORD in the environment) and pipe or copy its output to the Hearth
# node. Nothing is written to the old database.
#
#   homelab-export.pl accounts --domain example.com            > accounts.jsonl   # hearth account import
#   homelab-export.pl notes    --email ann@example.com         > notes.jsonl      # hearth notes import
#   homelab-export.pl calendar --email ann@example.com --out ./cal/               # hearth calendar import <email> ./cal/<name>.ics --name <name>
#   homelab-export.pl drive    --email ann@example.com --out ./drive/ [--storage /var/lib/homelab/drive-storage]   # hearth drive import <email> ./drive
#   homelab-export.pl dkim     --domain example.com --kek-config /etc/homelab/services/domain-admin.yml > key.pem   # hearth mail dkim import
#   homelab-export.pl domains                                                     # what the old fleet serves (kind, owner, mail, dns)
#
# Roles: site_admin -> admin, user -> user, anything else dropped. Aliases: domainadmin.mail_aliases
# whose destination is the account become its aliases (active = false -> paused; `@domain` is a
# catch-all); a destination that is no account is a forward and is attached to the account named by
# --forward-owner, else reported. Blocked recipients (domainadmin.recipient_access, action REJECT,
# user_email set) become paused aliases of that account; the ones without an owner are reported.
# The old fleet's per-user masking domains (`@<label>.<domain>` catch-all rows, post-cutover #75) and
# the blocks under them come along too: in Hearth every account owns `<local>.<domain>` by rule
# (docs/mail.md), so a catch-all for exactly that domain is left out (nothing to import), one whose
# label differs from the account's local part (cleaned, or de-duplicated with a number) stays a
# catch-all alias, and a blocked address under either becomes a paused alias as any other block.
use v5.36;
use JSON::PP;
use Getopt::Long qw(GetOptionsFromArray);
use File::Path qw(make_path);
use File::Copy qw(copy);
use File::Basename qw(dirname);

my $J = JSON::PP->new->canonical->utf8;      # the database hands back characters; the files and stdout are bytes

sub usage () {
    die "usage: homelab-export.pl accounts --domain D [--forward-owner EMAIL] | notes --email E | calendar --email E --out DIR\n"
      . "       | drive --email E --out DIR [--storage PATH] [--copy] | dkim --domain D --kek-config FILE [--selector S] | domains\n"
      . "       common: --dsn dbi:Pg:dbname=homelab (default; PGUSER/PGPASSWORD from the environment)\n";
}

sub connect_db ($dsn) {
    require DBI;
    return DBI->connect($dsn, $ENV{PGUSER} // '', $ENV{PGPASSWORD} // '', { RaiseError => 1, AutoCommit => 1, pg_enable_utf8 => 1 });
}

# ---- accounts -------------------------------------------------------------------------------------

my %ROLE = (site_admin => 'admin', user => 'user');

sub export_accounts ($dbh, %o) {
    my $domain = lc($o{domain} // '') or die "accounts: --domain is required\n";
    my $users = $dbh->selectall_arrayref(<<'SQL', { Slice => {} }, $domain);
SELECT u.id, lower(u.email) AS email, u.password_hash, u.active, u.created_at,
       coalesce(array_to_string(array_agg(r.name ORDER BY r.name) FILTER (WHERE r.name IS NOT NULL), ','), '') AS roles
  FROM api.users u
  LEFT JOIN api.user_roles ur ON ur.user_id = u.id
  LEFT JOIN api.roles r ON r.id = ur.role_id
 WHERE lower(split_part(u.email, '@', 2)) = ?
 GROUP BY u.id
 ORDER BY lower(u.email)
SQL
    # at the domain, and under it: the per-user masking domains (<label>.<domain>) and the blocks there
    my $aliases = $dbh->selectall_arrayref(<<'SQL', { Slice => {} }, $domain, ".$domain");
SELECT lower(source_pattern) AS source, lower(destination) AS destination, active
  FROM domainadmin.mail_aliases
 WHERE lower(split_part(source_pattern, '@', 2)) = ? OR lower(split_part(source_pattern, '@', 2)) LIKE '%' || ?
 ORDER BY lower(source_pattern)
SQL
    my $blocks = $dbh->selectall_arrayref(<<'SQL', { Slice => {} }, $domain, ".$domain");
SELECT lower(recipient) AS recipient, lower(user_email) AS user_email, action
  FROM domainadmin.recipient_access
 WHERE lower(split_part(recipient, '@', 2)) = ? OR lower(split_part(recipient, '@', 2)) LIKE '%' || ?
 ORDER BY lower(recipient)
SQL
    my %by_email = map { $_->{email} => $_ } @$users;
    my (%alias_of, @notes);
    for my $a (@$aliases) {
        my $owner = $by_email{ $a->{destination} } ? $a->{destination}
                  : ($o{forward_owner} && $by_email{ lc $o{forward_owner} }) ? lc $o{forward_owner} : undef;
        if (!$owner) { push @notes, "alias $a->{source} -> $a->{destination}: the destination is no account of $domain and no --forward-owner was given; skipped"; next }
        # the account's own domain in Hearth is its address with the @ made a dot: a catch-all for exactly that is the rule
        # there already; one with another label (ann.smith -> ann-smith, a de-duplicating number) is kept as a catch-all alias
        if ($a->{source} eq '@' . ($owner =~ s/\@/./r)) { next }
        push @{ $alias_of{$owner} }, { address => $a->{source}, ($a->{destination} ne $owner ? (forward_to => $a->{destination}) : ()), ($a->{active} ? () : (enabled => JSON::PP::false)) };
    }
    for my $b (@$blocks) {
        next unless uc($b->{action} // '') =~ /^(REJECT|DISCARD)/;
        if (!$b->{user_email} || !$by_email{ $b->{user_email} }) { push @notes, "blocked recipient $b->{recipient}: no owning account recorded; skipped (block it by hand: hearth account alias add + disable)"; next }
        next if grep { $_->{address} eq $b->{recipient} } @{ $alias_of{ $b->{user_email} } // [] };
        push @{ $alias_of{ $b->{user_email} } }, { address => $b->{recipient}, enabled => JSON::PP::false };
    }
    my @lines;
    for my $u (@$users) {
        my @roles = grep { defined } map { $ROLE{$_} } split /,/, $u->{roles};
        my %seen; @roles = grep { !$seen{$_}++ } @roles;
        push @lines, $J->encode({
            email => $u->{email}, roles => (@roles ? \@roles : ['user']), status => ($u->{active} ? 'active' : 'disabled'),
            password_hash => $u->{password_hash}, created_at => $u->{created_at},
            (@{ $alias_of{ $u->{email} } // [] } ? (aliases => $alias_of{ $u->{email} }) : ()),
        });
    }
    return (\@lines, \@notes);
}

# ---- notes -----------------------------------------------------------------------------------------

sub export_notes ($dbh, %o) {
    my $email = lc($o{email} // '') or die "notes: --email is required\n";
    my $rows = $dbh->selectall_arrayref(<<'SQL', { Slice => {} }, $email);
SELECT n.title, n.body, n.format, n.pinned, n.created_at, n.updated_at, b.name AS notebook
  FROM notes.notes n JOIN notes.notebooks b ON b.id = n.notebook_id
 WHERE lower(n.owner_email) = ? AND n.deleted_at IS NULL
 ORDER BY n.created_at
SQL
    my @lines = map { $J->encode({ title => $_->{title}, body => $_->{body}, notebook => $_->{notebook}, pinned => ($_->{pinned} ? JSON::PP::true : JSON::PP::false),
                                   created_at => $_->{created_at}, updated_at => $_->{updated_at}, format => $_->{format} }) } @$rows;
    return (\@lines, []);
}

# ---- calendar: one .ics per calendar ----------------------------------------------------------------

sub _ical_text ($s) { my $t = $s // ''; $t =~ s/\\/\\\\/g; $t =~ s/\r?\n/\\n/g; $t =~ s/([,;])/\\$1/g; return $t }
sub _fold ($line) {
    my @out; my $l = $line;
    while (length $l > 73) { push @out, substr($l, 0, 73, ''); $l = " $l" }
    push @out, $l;
    return join "\r\n", @out;
}

sub export_calendar ($dbh, %o) {
    my $email = lc($o{email} // '') or die "calendar: --email is required\n";
    my $cals = $dbh->selectall_arrayref(<<'SQL', { Slice => {} }, $email);
SELECT id, name, description, timezone, color FROM calendar.calendars WHERE lower(owner_email) = ? AND deleted_at IS NULL ORDER BY position, id
SQL
    my %files;
    for my $c (@$cals) {
        my $events = $dbh->selectall_arrayref(<<'SQL', { Slice => {} }, $c->{id});
SELECT uid, title, description, location, all_day, rrule,
       to_char(starts_at AT TIME ZONE timezone, 'YYYYMMDD"T"HH24MISS') AS dtstart_local,
       to_char(ends_at   AT TIME ZONE timezone, 'YYYYMMDD"T"HH24MISS') AS dtend_local,
       to_char(start_date, 'YYYYMMDD') AS start_date, to_char(end_date, 'YYYYMMDD') AS end_date, timezone,
       to_char(created_at AT TIME ZONE 'UTC', 'YYYYMMDD"T"HH24MISS"Z"') AS created,
       to_char(updated_at AT TIME ZONE 'UTC', 'YYYYMMDD"T"HH24MISS"Z"') AS modified
  FROM calendar.events WHERE calendar_id = ? AND deleted_at IS NULL ORDER BY starts_at
SQL
        my @l = ('BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Hearth//homelab-export//EN', 'CALSCALE:GREGORIAN', 'X-WR-CALNAME:' . _ical_text($c->{name}));
        push @l, 'X-WR-TIMEZONE:' . $c->{timezone} if $c->{timezone};
        push @l, 'X-WR-CALDESC:' . _ical_text($c->{description}) if defined $c->{description} && length $c->{description};
        for my $e (@$events) {
            push @l, 'BEGIN:VEVENT', "UID:$e->{uid}", "DTSTAMP:$e->{modified}", "CREATED:$e->{created}", "LAST-MODIFIED:$e->{modified}";
            if ($e->{all_day}) { push @l, "DTSTART;VALUE=DATE:$e->{start_date}", "DTEND;VALUE=DATE:$e->{end_date}" }
            else { push @l, "DTSTART;TZID=$e->{timezone}:$e->{dtstart_local}", "DTEND;TZID=$e->{timezone}:$e->{dtend_local}" }
            push @l, 'RRULE:' . ($e->{rrule} =~ s/^RRULE://r) if defined $e->{rrule} && length $e->{rrule};
            push @l, 'SUMMARY:' . _ical_text($e->{title});
            push @l, 'DESCRIPTION:' . _ical_text($e->{description}) if defined $e->{description} && length $e->{description};
            push @l, 'LOCATION:' . _ical_text($e->{location}) if defined $e->{location} && length $e->{location};
            push @l, 'END:VEVENT';
        }
        push @l, 'END:VCALENDAR';
        my $name = $c->{name} =~ s/[^A-Za-z0-9._-]+/_/gr =~ s/^_+|_+$//gr || "calendar-$c->{id}";
        $files{"$name.ics"} = join('', map { _fold($_) . "\r\n" } @l);
    }
    return (\%files, []);
}

# ---- drive: the folder tree, from the flat uuid store -------------------------------------------------

sub export_drive ($dbh, %o) {
    my $email = lc($o{email} // '') or die "drive: --email is required\n";
    my $out = $o{out} or die "drive: --out is required\n";
    my $storage = $o{storage} // '/var/lib/homelab/drive-storage';
    my $folders = $dbh->selectall_arrayref('SELECT id, name, parent_folder_id FROM drive.folders WHERE lower(user_email) = ? AND deleted_at IS NULL', { Slice => {} }, $email);
    my $files = $dbh->selectall_arrayref('SELECT filename, uuid, size_bytes, folder_id, extract(epoch FROM coalesce(content_created_at, uploaded_at))::bigint AS mtime FROM drive.files WHERE lower(user_email) = ? AND deleted_at IS NULL ORDER BY uploaded_at', { Slice => {} }, $email);
    my %f = map { $_->{id} => $_ } @$folders;
    my %path;
    my $path_of; $path_of = sub ($id, $depth = 0) {
        return '' unless defined $id && $f{$id};
        return $path{$id} if exists $path{$id};
        die "drive: folder $id loops\n" if $depth > 100;
        my $parent = $path_of->($f{$id}{parent_folder_id}, $depth + 1);
        my $name = $f{$id}{name} =~ s{/}{_}gr =~ s/^\.+//r;
        return $path{$id} = (length $parent ? "$parent/" : '') . $name;
    };
    my (@notes, $n, $bytes);
    for my $fl (@$files) {
        my $src = "$storage/$fl->{uuid}";
        if (!-f $src) { push @notes, "$fl->{filename} ($fl->{uuid}): not in $storage; skipped"; next }
        my $dir = $out . (length($path_of->($fl->{folder_id})) ? '/' . $path_of->($fl->{folder_id}) : '');
        my $name = $fl->{filename} =~ s{/}{_}gr;
        my $dest = "$dir/$name";
        for (my $i = 2; -e $dest; $i++) { $dest = "$dir/" . ($name =~ /^(.*?)(\.[^.]+)?$/ ? "$1 ($i)" . ($2 // '') : "$name ($i)") }
        make_path($dir);
        # a hard link shares the store's inode: its mtime is left alone (nothing in the old storage changes);
        # a copy (--copy, or another filesystem) gets the record's time
        my $linked = !$o{copy} && link($src, $dest);
        unless ($linked) { copy($src, $dest) or die "copy $src -> $dest: $!\n"; utime $fl->{mtime}, $fl->{mtime}, $dest if $fl->{mtime} }
        $n++; $bytes += $fl->{size_bytes} // 0;
    }
    return ({ files => $n // 0, bytes => $bytes // 0, out => $out }, \@notes);
}

# ---- dkim: the active selector's private key, decrypted with the signer's key-encryption key -----------

sub export_dkim ($dbh, %o) {
    my $domain = lc($o{domain} // '') or die "dkim: --domain is required\n";
    my $cfg = $o{kek_config} or die "dkim: --kek-config FILE (the domain-admin config holding dkim.key_encryption_key) is required\n";
    require YAML::XS;
    my $y = YAML::XS::LoadFile($cfg);
    my $kek_b64 = ref $y eq 'HASH' && ref $y->{dkim} eq 'HASH' ? $y->{dkim}{key_encryption_key} : undef;
    die "dkim: $cfg has no dkim.key_encryption_key\n" unless defined $kek_b64 && length $kek_b64;
    require MIME::Base64;
    my $kek = MIME::Base64::decode_base64($kek_b64);
    die "dkim: the key-encryption key is not 32 bytes\n" unless length($kek) == 32;
    my $rows = $dbh->selectall_arrayref(<<'SQL', { Slice => {} }, $domain);
SELECT s.selector, s.state, s.private_key_encrypted, s.public_key
  FROM domainadmin.dkim_selectors s JOIN domainadmin.domains d ON d.id = s.domain_id
 WHERE lower(d.domain_name) = ? ORDER BY (s.state = 'active') DESC, s.activated_at DESC NULLS LAST
SQL
    my ($row) = $o{selector} ? grep { $_->{selector} eq $o{selector} } @$rows : grep { $_->{state} eq 'active' } @$rows;
    die "dkim: no " . ($o{selector} ? "selector $o{selector}" : 'active selector') . " for $domain (" . join(', ', map { "$_->{selector} $_->{state}" } @$rows) . ")\n" unless $row;
    die "dkim: $domain/$row->{selector} has no private key stored\n" unless defined $row->{private_key_encrypted};
    my $pem = decrypt_dkim($kek, $domain, $row->{selector}, $row->{private_key_encrypted});
    return ({ selector => $row->{selector}, pem => $pem }, []);
}
# the old system's KeyVault format: 'v1:' . base64(iv[12] . tag[16] . ciphertext), AES-256-GCM, AAD "domain/selector"
sub decrypt_dkim ($kek, $domain, $selector, $blob) {
    require MIME::Base64;
    require Crypt::AuthEnc::GCM;
    my ($ver, $b64) = split /:/, $blob, 2;
    die "dkim: unknown key blob version '" . ($ver // '') . "'\n" unless ($ver // '') eq 'v1';
    my $raw = MIME::Base64::decode_base64($b64 // '');
    die "dkim: key blob too short\n" if length($raw) < 28;
    # plain copies: CryptX's XS does not read substr's magic scalars
    my ($iv, $tag, $ct) = (substr($raw, 0, 12), substr($raw, 12, 16), substr($raw, 28));
    my $pt = Crypt::AuthEnc::GCM::gcm_decrypt_verify('AES', $kek, $iv, "$domain/$selector", $ct, $tag);
    die "dkim: decryption failed for $domain/$selector (wrong key_encryption_key?)\n" unless defined $pt;
    return $pt;
}

# ---- domains ----------------------------------------------------------------------------------------

sub export_domains ($dbh, %o) {
    my $rows = $dbh->selectall_arrayref('SELECT lower(domain_name) AS domain, kind, lower(owner_email) AS owner, mail_enabled, dns_managed, active FROM domainadmin.domains ORDER BY lower(domain_name)', { Slice => {} });
    return ([ map { my $r = $_; $J->encode({ domain => $r->{domain}, kind => $r->{kind}, owner => $r->{owner}, map { $_ => ($r->{$_} ? JSON::PP::true : JSON::PP::false) } qw(mail_enabled dns_managed active) }) } @$rows ], []);
}

# ---- main --------------------------------------------------------------------------------------------

sub main (@argv) {
    my %o = (dsn => 'dbi:Pg:dbname=homelab');
    GetOptionsFromArray(\@argv, \%o, 'dsn=s', 'domain=s', 'email=s', 'out=s', 'storage=s', 'copy', 'selector=s', 'kek-config=s' => \$o{kek_config}, 'forward-owner=s' => \$o{forward_owner}) or usage();
    my $what = shift @argv // usage();
    usage() if @argv;
    my $dbh = connect_db($o{dsn});
    my ($result, $notes);
    if    ($what eq 'accounts') { ($result, $notes) = export_accounts($dbh, %o); print "$_\n" for @$result }
    elsif ($what eq 'notes')    { ($result, $notes) = export_notes($dbh, %o);    print "$_\n" for @$result }
    elsif ($what eq 'domains')  { ($result, $notes) = export_domains($dbh, %o);  print "$_\n" for @$result }
    elsif ($what eq 'calendar') {
        my $out = $o{out} or die "calendar: --out DIR is required\n";
        ($result, $notes) = export_calendar($dbh, %o);
        make_path($out);
        for my $name (sort keys %$result) { open my $fh, '>:encoding(UTF-8)', "$out/$name" or die "$out/$name: $!\n"; print {$fh} $result->{$name}; close $fh; print STDERR "wrote $out/$name\n" }
        print STDERR "no calendars\n" unless %$result;
    }
    elsif ($what eq 'drive') { ($result, $notes) = export_drive($dbh, %o); print STDERR "$result->{files} files, $result->{bytes} bytes under $result->{out}\n" }
    elsif ($what eq 'dkim')  { ($result, $notes) = export_dkim($dbh, %o); print $result->{pem}; print STDERR "selector $result->{selector}: hearth mail dkim import $o{domain} $result->{selector} < this\n" }
    else { usage() }
    print STDERR "note: $_\n" for @$notes;
    return @$notes ? 1 : 0;
}

exit main(@ARGV) unless caller;
1;
