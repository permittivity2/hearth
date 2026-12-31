package ContactsFixture;
use v5.36;
use utf8;
use MIME::Base64 ();

# Synthetic address books in the shapes the big providers export (docs/contacts.md "Importing"): a Google-style vCard 3.0
# export -- no UID on any card (Google writes none), names outside ASCII, item1.X-ABLabel groups, CATEGORIES with
# myContacts, a base64 PHOTO on some cards folded at 75 octets, long NOTEs, CRLF -- and Google's CSV export of the same
# people. Deterministic: the same arguments give the same bytes, so a test can import a file twice and expect nothing new.
#
#   my $vcf = ContactsFixture::vcf(cards => 5000, photos => 50, uids => 0);   # bytes (UTF-8)
#   my $csv = ContactsFixture::csv(rows => 300);                              # bytes (UTF-8)
#   my ($given, $family) = ContactsFixture::name_of($i);

my @GIVEN  = ('José', 'Zoë', 'Åsa', 'Łukasz', 'Søren', 'Chloé', 'Mária', 'Иван', 'Ελένη', '美咲', 'Anna', 'Bob', 'Carlos', 'Dana', 'Émile', 'Fatma', 'Göran', 'Hiroshi', 'Ines', 'Jürgen');
my @FAMILY = ('Müller', 'García', 'Ødegård', 'Nowak', 'Dvořák', 'Brontë', 'Petrov', 'Papadopoulou', '佐藤', 'Smith', "O'Brien", 'Núñez', 'Lefèvre', 'Yılmaz', 'Kovač', 'Østergaard', 'Ferreira', 'Schröder', 'Ng', 'Wójcik');
my @ORGS   = ('Acme Corp', 'Société Générale', 'Universität Wien', 'Initech', 'Globex; Ltd', '', '', 'Umbrella', 'Hooli', '');

sub name_of ($i) { return ($GIVEN[$i % @GIVEN], $FAMILY[int($i / @GIVEN) % @FAMILY] . ($i >= @GIVEN * @FAMILY ? ' ' . (int($i / (@GIVEN * @FAMILY)) + 1) : '')) }

# a small, valid JPEG-looking payload: the bytes do not matter to an address book, their size does (~3 KB base64)
sub _photo ($i) { my $b = "\xFF\xD8\xFF\xE0" . pack('n', 16) . "JFIF\0" . join('', map { chr(($i * 31 + $_ * 7) % 256) } 1 .. 2200) . "\xFF\xD9"; return MIME::Base64::encode_base64($b, '') }
# fold a line at 75 octets as RFC 6350 asks (a continuation starts with a space)
sub _fold ($l) {
    my $b = $l; utf8::encode($b);
    return $l if length $b <= 75;
    my @out; my $cur = '';
    for my $ch (split //, $l) { my $e = $ch; utf8::encode($e); if (length(do { my $t = $cur; utf8::encode($t); $t }) + length $e > (@out ? 74 : 75)) { push @out, $cur; $cur = '' } $cur .= $ch }
    push @out, $cur;
    return join "\r\n ", @out;
}

sub card ($i, %o) {
    my ($g, $f) = name_of($i);
    my $local = lc(($g =~ s/[^A-Za-z]//gr || 'p') . '.' . ($f =~ s/[^A-Za-z]//gr || 'x')) . $i;
    my @l = ('BEGIN:VCARD', 'VERSION:3.0');
    push @l, "UID:fixture-$i" if $o{uids};
    push @l, "FN:$g $f", "N:$f;$g;;;";
    push @l, "NICKNAME:Nick$i" if $i % 7 == 0;
    push @l, "EMAIL;TYPE=INTERNET;TYPE=HOME:$local\@example.org" unless $i % 5 == 4;
    push @l, "EMAIL;TYPE=INTERNET;TYPE=WORK:$local\@work.example.com" if $i % 3 == 0;
    push @l, sprintf('TEL;TYPE=CELL:+1 555 %03d %04d', $i % 1000, $i % 10000) unless $i % 4 == 3;
    push @l, sprintf('item1.TEL:+44 20 7946 %04d', $i % 10000), 'item1.X-ABLabel:Büro' if $i % 11 == 0;
    push @l, "ADR;TYPE=HOME:;;$i Hauptstraße;München;BY;80331;Germany" if $i % 6 == 0;
    my $org = $ORGS[$i % @ORGS];
    push @l, 'ORG:' . ($org =~ s/;/\\;/gr), 'TITLE:Ingénieur' if length $org;
    push @l, sprintf('BDAY:%04d-%02d-%02d', 1950 + $i % 50, 1 + $i % 12, 1 + $i % 28) if $i % 9 == 0;
    push @l, 'item2.URL:https\://example.org/' . $i, 'item2.X-ABLabel:_$!<HomePage>!$_' if $i % 13 == 0;
    push @l, 'NOTE:' . join(' ', ('Met at the conférence\, then again in Zürich.') x (1 + $i % 4)) if $i % 8 == 0;
    push @l, 'CATEGORIES:myContacts' . ($i % 10 == 0 ? ',Friends' : '') . ($i % 17 == 0 ? ',starred' : '');
    push @l, 'PHOTO;ENCODING=b;TYPE=JPEG:' . _photo($i) if $o{photo};
    push @l, 'END:VCARD';
    return join '', map { _fold($_) . "\r\n" } @l;
}

sub vcf (%o) {
    my $n = $o{cards} // 100;
    my $every = ($o{photos} // 0) ? int($n / $o{photos}) || 1 : 0;
    my $t = join '', map { card($_, uids => $o{uids}, photo => ($every && $_ % $every == 0)) } 0 .. $n - 1;
    $t .= dups(%o) if $o{dups};
    utf8::encode($t);
    return $t;
}

# real duplicates, as a person's phone and an old export leave them: for one card in every 1/$o{dups} (0.05: one in twenty)
# a second card of the same person -- the same email address under a name written another way (a short form, upper case, a
# middle initial, the words swapped), or the same phone number with no email; a UID of its own when uids is asked for.
# Returns the text (not encoded); `vcf(dups => 0.05)` appends it, so 5,000 cards come with 250 duplicates more.
my %SHORT = (Bob => 'Robert', Anna => 'Ann', Carlos => 'Charles', Dana => 'Danielle');
sub dups (%o) {
    my $n = $o{cards} // 100;
    my $step = int(1 / $o{dups}) || 1;
    my $t = '';
    for (my $i = 0; $i < $n; $i += $step) {
        my ($g, $f) = name_of($i);
        my $local = lc(($g =~ s/[^A-Za-z]//gr || 'p') . '.' . ($f =~ s/[^A-Za-z]//gr || 'x')) . $i;
        my $v = ($i / $step) % 4;
        my $fn = $v == 0 ? uc("$g $f") : $v == 1 ? "$g Q. $f" : $v == 2 ? "$f $g" : "$g $f";
        my @l = ('BEGIN:VCARD', 'VERSION:3.0');
        push @l, "UID:fixture-dup-$i" if $o{uids};
        push @l, "FN:$fn";
        if ($i % 5 == 4 || $v == 3) { push @l, sprintf('TEL;TYPE=CELL:+1 (555) %03d-%04d', $i % 1000, $i % 10000) unless $i % 4 == 3; push @l, "EMAIL;TYPE=INTERNET:$local\@example.org" if $i % 4 == 3 && $i % 5 != 4 }
        else { push @l, "EMAIL;TYPE=INTERNET:\U$local\E\@example.org" }
        push @l, 'NOTE:a second card of the same person', 'CATEGORIES:myContacts', 'END:VCARD';
        $t .= join '', map { _fold($_) . "\r\n" } @l;
    }
    return $t;
}

sub _q ($v) { return $v =~ /[",\n]/ ? '"' . ($v =~ s/"/""/gr) . '"' : $v }
sub csv (%o) {
    my $n = $o{rows} // 100;
    my @h = ('Name', 'Given Name', 'Additional Name', 'Family Name', 'Nickname', 'Birthday', 'Notes', 'Group Membership', 'E-mail 1 - Type', 'E-mail 1 - Value', 'Phone 1 - Type', 'Phone 1 - Value', 'Organization 1 - Name', 'Organization 1 - Title');
    my @rows = (join ',', @h);
    for my $i (0 .. $n - 1) {
        my ($g, $f) = name_of($i);
        my $local = lc(($g =~ s/[^A-Za-z]//gr || 'p') . '.' . ($f =~ s/[^A-Za-z]//gr || 'x')) . $i;
        push @rows, join ',', map { _q($_) } ("$g $f", $g, '', $f, ($i % 7 ? '' : "Nick$i"), ($i % 9 ? '' : sprintf('%04d-%02d-%02d', 1950 + $i % 50, 1 + $i % 12, 1 + $i % 28)),
            ($i % 8 ? '' : "Line one, \"quoted\"\nline two"), '* myContacts' . ($i % 17 ? '' : ' ::: * starred'), '* Home', ($i % 5 == 4 ? '' : "$local\@example.org"),
            'Mobile', ($i % 4 == 3 ? '' : sprintf('+1 555 %03d %04d', $i % 1000, $i % 10000)), $ORGS[$i % @ORGS] =~ s/;/,/r, '');
    }
    my $t = join("\r\n", @rows) . "\r\n";
    utf8::encode($t);
    return $t;
}

1;
