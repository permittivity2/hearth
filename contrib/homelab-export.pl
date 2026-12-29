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
#   homelab-export.pl zone     --domain example.com [--base-domain example.com] [--json] > zone.yml   # paste under features.dns.records (the DNS mirror); --json: one record per line
#   homelab-export.pl roundcube-contacts --email ann@example.com    > contacts.vcf   # hearth contacts import ann@example.com contacts.vcf
#
# Roles: site_admin -> admin, user -> user, anything else dropped. Aliases: domainadmin.mail_aliases
# whose destination is an account become its aliases (active = false -> paused; `@domain` is a
# catch-all); a destination that is no account is a forward and is attached to the account named by
# --forward-owner, else reported. Blocked recipients (domainadmin.recipient_access, action REJECT,
# user_email set) become paused aliases of that account; the ones without an owner are reported.
# The accounts are the domain's; the owners may be anyone's: the old fleet keeps all its accounts at one
# domain and routes the others into them (a catch-all `@other.example -> ann@home.example` and the blocks
# under other.example, owned by ann). What is under --domain but belongs to an account of another domain
# comes out as an alias-only line per owner after the accounts -- {"email": owner, "aliases": [...]}, no
# password_hash -- which `hearth account import` adds to the account that is there already (import the
# owner's own domain first); a domain with no accounts of its own exports only such lines.
# The old fleet's per-user masking domains (`@<label>.<domain>` catch-all rows, post-cutover #75) and
# the blocks under them come along too: in Hearth every account owns `<local>.<domain>` by rule
# (docs/mail.md), so a catch-all for exactly that domain is left out (nothing to import), one whose
# label differs from the account's local part (cleaned, or de-duplicated with a number) stays a
# catch-all alias, and a blocked address under either becomes a paused alias as any other block.
# Zone: the old fleet's PowerDNS keeps its own database (`powerdns`, the standard gpgsql schema in public), so `zone`
# connects there by default; every record but the SOA (Hearth derives it) comes out as features.dns.records takes
# it, the name relative to the zone ('@' the apex), TXT content quoted as PowerDNS holds it, sorted by name, type,
# content; a disabled record is left out and said on stderr; a type Hearth's dns feature does not take is a comment.
# NS rows stay -- an apex that names other nameservers than the realm's, a delegation inside the zone, their glue --
# except, with --base-domain B (or --realm B), the apex NS rows naming the realm's own nameservers (ns1.B, ns2.B): Hearth derives those.
# Roundcube contacts: the `roundcube` schema of the homelab database, the user matched by username = the email (case
# aside); each live contact's stored vCard as it is, its groups as CATEGORIES (Hearth's labels), a UID made from the
# row when the card has none -- one vCard 3.0 stream for hearth contacts import.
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
      . "       | zone --domain D [--base-domain|--realm B] [--json] | roundcube-contacts --email E\n"
      . "       common: --dsn dbi:Pg:dbname=homelab (default; zone: dbi:Pg:dbname=powerdns, PowerDNS's own database; PGUSER/PGPASSWORD from the environment)\n";
}

sub connect_db ($dsn) {
    require DBI;
    return DBI->connect($dsn, $ENV{PGUSER} // '', $ENV{PGPASSWORD} // '', { RaiseError => 1, AutoCommit => 1, pg_enable_utf8 => 1 });
}

# ---- accounts -------------------------------------------------------------------------------------

my %ROLE = (site_admin => 'admin', user => 'user');

sub export_accounts ($dbh, %o) {
    my $domain = lc($o{domain} // '') or die "accounts: --domain is required\n";
    # every account of the old fleet, not only the domain's: an alias or a block under this domain may belong
    # to an account of another domain (a catch-all domain with no accounts of its own, routed into one mailbox)
    my $users = $dbh->selectall_arrayref(<<'SQL', { Slice => {} });
SELECT u.id, lower(u.email) AS email, u.password_hash, u.active, u.created_at,
       coalesce(array_to_string(array_agg(r.name ORDER BY r.name) FILTER (WHERE r.name IS NOT NULL), ','), '') AS roles
  FROM api.users u
  LEFT JOIN api.user_roles ur ON ur.user_id = u.id
  LEFT JOIN api.roles r ON r.id = ur.role_id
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
    my %by_email = map { $_->{email} => $_ } @$users;                                        # every account
    my @here = grep { (split /\@/, $_->{email})[1] eq $domain } @$users;                   # the domain's own
    my $forward_owner = defined $o{forward_owner} ? lc $o{forward_owner} : undef;
    die "accounts: --forward-owner $forward_owner is no account of the old fleet\n" if defined $forward_owner && !$by_email{$forward_owner};
    my (%alias_of, @notes);
    for my $a (@$aliases) {
        my $owner = $by_email{ $a->{destination} } ? $a->{destination} : $forward_owner;
        if (!$owner) { push @notes, "alias $a->{source} -> $a->{destination}: the destination is no account and no --forward-owner was given; skipped"; next }
        # the account's own domain in Hearth is its address with the @ made a dot: a catch-all for exactly that is the rule
        # there already; one with another label (ann.smith -> ann-smith, a de-duplicating number) is kept as a catch-all alias
        if ($a->{source} eq '@' . ($owner =~ s/\@/./r)) { next }
        # an identity row (ann@home.test -> ann@home.test) punched through the old fleet's base-domain catch-all; Hearth maps an
        # account's own address to itself before any catch-all, so there is nothing to import
        if ($a->{source} eq $a->{destination}) { next }
        push @{ $alias_of{$owner} }, { address => $a->{source}, ($a->{destination} ne $owner ? (forward_to => $a->{destination}) : ()), ($a->{active} ? () : (enabled => JSON::PP::false)) };
    }
    for my $b (@$blocks) {
        next unless uc($b->{action} // '') =~ /^(REJECT|DISCARD)/;
        if (!$b->{user_email}) { push @notes, "blocked recipient $b->{recipient}: no owning account recorded; skipped (block it by hand: hearth account alias add + disable)"; next }
        if (!$by_email{ $b->{user_email} }) { push @notes, "blocked recipient $b->{recipient}: its owner $b->{user_email} is no account; skipped (block it by hand: hearth account alias add + disable)"; next }
        next if grep { $_->{address} eq $b->{recipient} } @{ $alias_of{ $b->{user_email} } // [] };
        push @{ $alias_of{ $b->{user_email} } }, { address => $b->{recipient}, enabled => JSON::PP::false };
    }
    my (@lines, @info);
    for my $u (@here) {
        my @roles = grep { defined } map { $ROLE{$_} } split /,/, $u->{roles};
        my %seen; @roles = grep { !$seen{$_}++ } @roles;
        push @lines, $J->encode({
            email => $u->{email}, roles => (@roles ? \@roles : ['user']), status => ($u->{active} ? 'active' : 'disabled'),
            password_hash => $u->{password_hash}, created_at => $u->{created_at},
            (@{ $alias_of{ $u->{email} } // [] } ? (aliases => $alias_of{ $u->{email} }) : ()),
        });
    }
    # what is under this domain but belongs to an account of another: an alias-only line per owner (no password_hash --
    # hearth account import adds the aliases to the account, which must be there already: import its own domain first)
    my %here = map { $_->{email} => 1 } @here;
    for my $owner (sort grep { !$here{$_} } keys %alias_of) {
        push @lines, $J->encode({ email => $owner, aliases => $alias_of{$owner} });
        my $n = @{ $alias_of{$owner} };
        push @info, "$owner (an account of " . (split /\@/, $owner)[1] . "): $n alias" . ($n == 1 ? '' : 'es') . " under $domain -- an alias-only line; import that account's own domain first";
    }
    push @info, "no account has $domain as its own domain" . (@lines ? '' : ' and nothing under it belongs to one: nothing to import') unless @here;
    return (\@lines, \@notes, \@info);
}

# ---- notes -----------------------------------------------------------------------------------------

sub export_notes ($dbh, %o) {
    my $email = lc($o{email} // '') or die "notes: --email is required\n";
    # the folder path (notes.folders nest by parent_id) comes along as "Parent/Child"; a note at the root has none
    my $rows = $dbh->selectall_arrayref(<<'SQL', { Slice => {} }, $email);
WITH RECURSIVE f AS (SELECT id, name::text AS path FROM notes.folders WHERE parent_id IS NULL
                     UNION ALL SELECT c.id, f.path || '/' || c.name FROM notes.folders c JOIN f ON c.parent_id = f.id)
SELECT n.title, n.body, n.format, n.pinned, n.created_at, n.updated_at, b.name AS notebook, f.path AS folder
  FROM notes.notes n JOIN notes.notebooks b ON b.id = n.notebook_id LEFT JOIN f ON f.id = n.folder_id
 WHERE lower(n.owner_email) = ? AND n.deleted_at IS NULL
 ORDER BY n.created_at
SQL
    my @lines = map { $J->encode({ title => $_->{title}, body => $_->{body}, notebook => $_->{notebook}, folder => $_->{folder}, pinned => ($_->{pinned} ? JSON::PP::true : JSON::PP::false),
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

# ---- zone: a domain's records as the old fleet's PowerDNS holds them ------------------------------------

# PowerDNS keeps its own database on the old fleet (`powerdns`, the standard gpgsql schema in its public
# schema: domains(id, name), records(domain_id, name, type, content, ttl, prio, disabled)), not the homelab one:
# the verb connects to dbi:Pg:dbname=powerdns unless --dsn says otherwise. Out come the records in the form
# features.dns.records takes (docs/dns.md): { zone, name, type, content, ttl }, the name relative to the zone
# ('@' the apex, '*' a wildcard, 'sel1._domainkey'), the content as PowerDNS stores it (TXT quoted), sorted
# by name, type, content so two dumps diff. The SOA is left out (Hearth derives it), a disabled record too
# (said on stderr); a record of a type Hearth's dns feature does not take (LUA, TLSA, ...) is a YAML
# comment, for a hand decision -- with --json every record is a line.
# NS rows: Hearth derives only the zone's apex NS, naming the realm's nameservers (features.dns.nameservers,
# ns1.<base_domain> ...). So with --base-domain B an apex NS row whose content is ns<N>.B is left out; every
# other NS row stays -- an apex that names other nameservers (pasted, it displaces the derived apex NS: a config
# record for a name+type replaces the derived ones), a delegation inside the zone (sub NS ns1.sub...) -- and the
# glue A/AAAA rows under them are ordinary rows of the zone, kept as any other. Without --base-domain the verb
# cannot tell the realm's nameservers apart: every NS row stays and the header comment says so.
my @HEARTH_DNS_TYPES = qw(A AAAA CNAME MX TXT SRV NS PTR CAA);

sub _yq ($s) { my $t = "$s"; $t =~ s/'/''/g; return "'$t'" }      # a YAML single-quoted scalar: anything goes but the quote, doubled

sub export_zone ($dbh, %o) {
    my $domain = lc($o{domain} // '') =~ s/\.$//r or die "zone: --domain is required\n";
    my $rows = $dbh->selectall_arrayref(<<'SQL', { Slice => {} }, $domain);
SELECT lower(r.name) AS name, upper(r.type) AS type, r.content, r.ttl, r.prio, r.disabled
  FROM records r JOIN domains d ON d.id = r.domain_id
 WHERE lower(rtrim(d.name, '.')) = ? AND r.type IS NOT NULL
 ORDER BY lower(r.name), upper(r.type), r.content
SQL
    die "zone: no records for $domain in this PowerDNS (not a zone there? the database is dbi:Pg:dbname=powerdns, not homelab)\n" unless @$rows;
    my $base = defined $o{base_domain} ? lc($o{base_domain}) =~ s/\.$//r : undef;
    my (@recs, @notes, @ns_out);
    for my $r (sort { ($a->{name} ne $domain) <=> ($b->{name} ne $domain) || $a->{name} cmp $b->{name} || $a->{type} cmp $b->{type} || ($a->{content} // '') cmp ($b->{content} // '') } @$rows) {
        my $content = $r->{content} // '';
        if ($r->{disabled}) { push @notes, "disabled record left out: $r->{name} $r->{type} $content"; next }
        next if $r->{type} eq 'SOA';
        # the apex NS rows naming the realm's nameservers are Hearth's to derive; every other NS row stays
        if ($r->{type} eq 'NS' && $r->{name} eq $domain && defined $base && lc($content) =~ s/\.$//r =~ /^ns\d*\.\Q$base\E$/) { push @ns_out, $content; next }
        my $name = $r->{name} eq $domain ? '@' : $r->{name} =~ /\.\Q$domain\E$/ ? $r->{name} =~ s/\.\Q$domain\E$//r : undef;
        if (!defined $name) { push @notes, "record outside its zone left out: $r->{name} $r->{type} $content"; next }
        # PowerDNS before 4.0 kept the priority of MX and SRV in its own column; since then it is the first word of the content
        if (($r->{type} eq 'MX' || $r->{type} eq 'SRV') && ($r->{prio} // 0) > 0) { $content = "$r->{prio} $content"; push @notes, "$r->{name} $r->{type}: the priority $r->{prio} came from the prio column (PowerDNS before 4.0); put in front of the content" }
        push @recs, { zone => $domain, name => $name, type => $r->{type}, content => $content, (defined $r->{ttl} ? (ttl => $r->{ttl}) : ()) };
    }
    my %takes = map { $_ => 1 } @HEARTH_DNS_TYPES;
    my @odd = grep { !$takes{ $_->{type} } } @recs;
    push @notes, "$_->{type} record " . ($_->{name} eq '@' ? $domain : "$_->{name}.$domain") . ": not a type Hearth's dns feature takes (@HEARTH_DNS_TYPES); " . ($o{json} ? 'in the output all the same' : 'a comment in the output') . ', decide by hand' for @odd;
    my $apex_ns = grep { $_->{type} eq 'NS' && $_->{name} eq '@' } @recs;
    my $ns_said = @ns_out ? 'the apex NS rows naming the realm\'s nameservers left out (' . join(', ', @ns_out) . '; Hearth derives them)'
                : defined $base ? "every NS row kept (no apex NS row names a nameserver of $base)"
                : 'every NS row kept (no --base-domain: with it the apex NS rows naming the realm\'s nameservers, ns1.<base> ns2.<base>, are left out -- Hearth derives them)';
    push @notes, "$apex_ns apex NS row" . ($apex_ns == 1 ? '' : 's') . " in the output: no --base-domain, so the ones naming the realm's nameservers (Hearth derives them) could not be told apart" if $o{json} && !defined $base && $apex_ns;
    my @lines;
    if ($o{json}) { @lines = map { $J->encode($_) } @recs }
    else {
        push @lines, sprintf('# %s: %d record%s as the old fleet\'s PowerDNS holds them%s; SOA left out (Hearth derives it); %s. Paste under features.dns.records.',
                             $domain, scalar @recs, @recs == 1 ? '' : 's', @odd ? ' (' . scalar(@odd) . ' as comments: types Hearth does not take)' : '', $ns_said);
        for my $r (@recs) {
            my $l = "- { zone: $r->{zone}, name: " . _yq($r->{name}) . ", type: $r->{type}, content: " . _yq($r->{content}) . (defined $r->{ttl} ? ", ttl: $r->{ttl}" : '') . ' }';
            push @lines, $takes{ $r->{type} } ? $l : "# $l   # $r->{type}: not a type Hearth's dns feature takes; decide by hand";
        }
    }
    return (\@lines, \@notes);
}

# ---- roundcube-contacts: the account's Roundcube address book as vCard 3.0 ---------------------------------

# Roundcube's own tables live in the `roundcube` schema of the homelab database (users, contacts,
# contactgroups, contactgroupmembers, the vendor's own layout). The user is the row whose username is the
# email (the old fleet logged people in by it; case aside; several rows -- one per mail_host -- are put
# together). Every live contact (del = 0) comes out as the vCard Roundcube stores for it, unfolded and
# folded again, its groups added to CATEGORIES (Hearth's labels, docs/contacts.md), a UID made from the row
# when the card has none (so a repeated import adds nothing); a contact without a stored vCard gets one
# from its name and addresses. One vCard 3.0 stream, for `hearth contacts import <email> <file.vcf>`.
sub _vcard_unescape ($s) { my $t = $s; $t =~ s/\\([\\,;nN])/$1 eq 'n' || $1 eq 'N' ? "\n" : $1/ge; return $t }

sub export_roundcube_contacts ($dbh, %o) {
    my $email = lc($o{email} // '') or die "roundcube-contacts: --email is required\n";
    my $users = $dbh->selectall_arrayref('SELECT user_id, username, mail_host FROM roundcube.users WHERE lower(username) = ? ORDER BY user_id', { Slice => {} }, $email);
    die "roundcube-contacts: no Roundcube user $email (roundcube.users.username, case aside)\n" unless @$users;
    my @ids = map { $_->{user_id} } @$users;
    my @notes;
    push @notes, "$email has " . scalar(@$users) . ' Roundcube user rows (mail_host ' . join(', ', map { $_->{mail_host} // '?' } @$users) . '); their address books are put together' if @$users > 1;
    my $contacts = $dbh->selectall_arrayref('SELECT contact_id, name, email, firstname, surname, vcard FROM roundcube.contacts WHERE user_id = ANY(?) AND del = 0 ORDER BY contact_id', { Slice => {} }, \@ids);
    my $members = $dbh->selectall_arrayref(<<'SQL', { Slice => {} }, \@ids);
SELECT m.contact_id, g.name
  FROM roundcube.contactgroupmembers m JOIN roundcube.contactgroups g ON g.contactgroup_id = m.contactgroup_id
 WHERE g.user_id = ANY(?) AND g.del = 0
 ORDER BY m.contact_id, g.name
SQL
    my %groups;
    push @{ $groups{ $_->{contact_id} } }, $_->{name} for grep { defined $_->{name} && $_->{name} =~ /\S/ } @$members;
    my (@cards, %labels);
    for my $c (@$contacts) {
        my $v = $c->{vcard} // '';
        if ($v !~ /BEGIN:VCARD/i) {
            push @notes, "contact $c->{contact_id} (" . ($c->{name} // '') . ") has no vCard stored; one was made from its name and addresses";
            my $fn = $c->{name} // ''; $fn = join(' ', grep { length } $c->{firstname} // '', $c->{surname} // '') unless length $fn;
            $v = join "\n", 'BEGIN:VCARD', 'VERSION:3.0', 'FN:' . _ical_text($fn), 'N:' . _ical_text($c->{surname} // '') . ';' . _ical_text($c->{firstname} // '') . ';;;',
                            (map { "EMAIL;TYPE=INTERNET:$_" } grep { length } map { s/^\s+|\s+$//gr } split /,/, $c->{email} // ''), 'END:VCARD';
        }
        $v =~ s/^\x{FEFF}//; $v =~ s/\r\n?/\n/g; $v =~ s/\n[ \t]//g;                     # one line per property
        my @l = grep { /\S/ } split /\n/, $v;
        shift @l while @l && $l[0] !~ /^BEGIN:VCARD\s*$/i;
        pop @l while @l && $l[-1] !~ /^END:VCARD\s*$/i;
        @l = @l >= 2 ? @l[1 .. $#l - 1] : ();                                               # the properties
        my (@cats, %seen_cat);
        for my $line (grep { /^(?:[^:;]*\.)?CATEGORIES[;:]/i } @l) {
            push @cats, grep { length && !$seen_cat{ lc $_ }++ } map { _vcard_unescape($_) =~ s/^\s+|\s+$//gr } split /(?<!\\),/, ($line =~ s/^[^:]*://r);
        }
        push @cats, grep { !$seen_cat{ lc $_ }++ } @{ $groups{ $c->{contact_id} } // [] };
        @l = grep { !/^(?:[^:;]*\.)?CATEGORIES[;:]/i } @l;
        unshift @l, 'VERSION:3.0' unless grep { /^VERSION:/i } @l;
        push @l, "UID:roundcube-$c->{contact_id}" unless grep { /^(?:[^:;]*\.)?UID[;:]/i } @l;
        push @l, 'CATEGORIES:' . join(',', map { _ical_text($_) } @cats) if @cats;
        $labels{$_}++ for @cats;
        push @cards, join('', map { _fold($_) . "\r\n" } 'BEGIN:VCARD', @l, 'END:VCARD');
    }
    return (\@cards, \@notes, { contacts => scalar @cards, labels => scalar keys %labels });
}

# ---- main --------------------------------------------------------------------------------------------

sub main (@argv) {
    my %o;
    GetOptionsFromArray(\@argv, \%o, 'dsn=s', 'json', 'domain=s', 'email=s', 'out=s', 'storage=s', 'copy', 'selector=s', 'kek-config=s' => \$o{kek_config}, 'forward-owner=s' => \$o{forward_owner}, 'base-domain|realm=s' => \$o{base_domain}) or usage();
    my $what = shift @argv // usage();
    usage() if @argv;
    $o{dsn} //= $what eq 'zone' ? 'dbi:Pg:dbname=powerdns' : 'dbi:Pg:dbname=homelab';     # PowerDNS keeps its own database on the old fleet
    my $dbh = connect_db($o{dsn});
    my ($result, $notes);
    if    ($what eq 'accounts') { my $info; ($result, $notes, $info) = export_accounts($dbh, %o); print "$_\n" for @$result; print STDERR "$_\n" for @$info }
    elsif ($what eq 'notes')    { ($result, $notes) = export_notes($dbh, %o);    print "$_\n" for @$result }
    elsif ($what eq 'domains')  { ($result, $notes) = export_domains($dbh, %o);  print "$_\n" for @$result }
    elsif ($what eq 'zone')     { ($result, $notes) = export_zone($dbh, %o); binmode STDOUT, ':encoding(UTF-8)' unless $o{json}; print "$_\n" for @$result }
    elsif ($what eq 'roundcube-contacts') {
        my $n; ($result, $notes, $n) = export_roundcube_contacts($dbh, %o);
        binmode STDOUT, ':encoding(UTF-8)'; print @$result;
        print STDERR "$n->{contacts} contacts, $n->{labels} labels: hearth contacts import $o{email} <this file>\n";
    }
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
