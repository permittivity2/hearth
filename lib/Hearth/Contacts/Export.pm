package Hearth::Contacts::Export;
use v5.36;
use POSIX ();
use Mojo::Util ();
use Hearth::Util ();

# A person's contacts as a file (docs/contacts.md "Exporting"): the contacts page's Export (contacts.<bd>/export) and the API's
# contacts-export (relayed to /api/export) both come here, so the two answer the same bytes.
#
#   FORMATS                                   vcf (the default), csv, md
#   filter(\@rows, q => , label => , starred => , book => )   the rows the list page would show for the same words
#   my $x = Hearth::Contacts::Export->new(format => 'csv', rows => \@rows, bom => 0|1, now => time, title => 'Friends');
#   $x->content_type; $x->filename; $x->disposition     the headers
#   my $next = $x->chunks(per => 200);        a closure: the next piece of the file as bytes, undef at the end
#
# The rows are the list page's (Hearth::Contacts::Rows::row: the parsed card under `card`), sorted by name -- the daemon's card
# cache (Hearth::Contacts::Cache) brought up to date first, so a warm book is asked only what changed; nothing else is read and
# the rows, shared by every request, are never written to. The file goes out in pieces of `per` cards, so the bytes of the whole
# file are never held at once (the cards themselves are: the cache keeps them).
#
# vcf: every card as the address book keeps it (VCard::export_string: Hearth's own not-duplicates memory left out), one after
#   the other -- what any address book imports.
# csv: Google Contacts' own column names (the 2023 shape: First Name, Last Name, E-mail 1 - Label / Value, Phone 1 - ..., Address
#   1 - ..., Website 1 - ..., Organization Name, Labels "* myContacts ::: * starred ::: Friends"), plus Name (the old shape's: the
#   name as shown) and UID at the end, so contacts.google.com, Outlook.com and Hearth's own import read it: the numbered columns
#   go as far as the card with the most of each needs. RFC 4180 (CRLF, quotes where needed), UTF-8, a BOM only with bom => 1
#   (Excel wants one to read UTF-8); every cell guarded against a spreadsheet formula (Hearth::Util::csv_cell). Imported again
#   (Hearth::Contacts::VCard::google_csv_card), every card comes back with the same fields and the same UID.
# md: a GitHub-flavoured table -- Name | Email | Phone | Organisation | Birthday | Notes -- under a line with the count and the
#   date; several emails or phones in one cell with <br>; | and line breaks and < > in a cell escaped. No photos.

use constant FORMATS => qw(vcf csv md);
my %TYPE = (vcf => 'text/vcard; charset=utf-8', csv => 'text/csv; charset=utf-8; header=present', md => 'text/markdown; charset=utf-8');
use constant NOTE_MAX => 200;     # a note in the Markdown table: this many characters, then an ellipsis

sub valid_format ($f) { return defined $f && grep { $_ eq $f } FORMATS }

sub _trim ($s) { $s //= ''; $s =~ s/\s+/ /g; $s =~ s/^\s+|\s+$//g; return $s }

# the rows the list shows for the same q, label, starred and book (the list page's and contacts-list's rule: q looks at the name,
# nickname, company, title, emails, phones, labels and the note; three digits or more match inside a phone number)
sub filter ($rows, %o) {
    my @rows = @$rows;
    my ($q, $label, $book) = map { _trim($o{$_}) } qw(q label book);
    @rows = grep { $_->{book}{slug} eq $book } @rows if length $book;
    @rows = grep { my $r = $_; grep { lc $_ eq lc $label } @{ $r->{labels} } } @rows if length $label;
    @rows = grep { $_->{starred} } @rows if $o{starred};
    if (length $q) {
        my $lq = lc $q;
        my $digits = $q =~ s/\D//gr;
        @rows = grep { my $r = $_;
            CORE::index(lc join("\n", $r->{name}, $r->{nickname}, $r->{org}, $r->{title}, (map { $_->{value} } @{ $r->{emails} }, @{ $r->{tels} }), @{ $r->{labels} }, $r->{card}->note), $lq) >= 0
            || (length $digits >= 3 && grep { CORE::index($_->{value} =~ s/\D//gr, $digits) >= 0 } @{ $r->{tels} }) } @rows;
    }
    return \@rows;
}

sub new ($class, %o) {
    my $f = $o{format} // 'vcf';
    die "format is vcf, csv or md\n" unless valid_format($f);
    return bless { format => $f, rows => $o{rows} // [], bom => ($o{bom} ? 1 : 0), now => $o{now} // time, title => _trim($o{title}) }, $class;
}
sub format ($self) { return $self->{format} }
sub count ($self) { return scalar @{ $self->{rows} } }
sub content_type ($self) { return $TYPE{ $self->{format} } }
sub date ($self) { return POSIX::strftime('%Y-%m-%d', localtime $self->{now}) }

# contacts-2026-12-31.vcf; with a book, label or search: contacts-<that>-2026-12-31.csv (the words kept, / \ and controls as -)
sub filename ($self) {
    my $what = $self->{title} =~ s{[\x00-\x1f\x7f/\\:*?"<>|]+}{-}gr =~ s/\s+/-/gr =~ s/-{2,}/-/gr =~ s/^[-.]+|-+$//gr;
    $what = substr($what, 0, 60) =~ s/-+$//r;
    return join('-', 'contacts', (length $what ? $what : ()), $self->date) . ".$self->{format}";
}
# attachment; filename="<ASCII>" (anything else as _), and filename*=UTF-8''<the real name> when they differ (RFC 6266)
sub disposition ($self) {
    my $name = $self->filename;
    my $ascii = $name =~ s/[^\x20-\x7e]|["\\]/_/gr;
    return qq{attachment; filename="$ascii"} . ($ascii ne $name ? "; filename*=UTF-8''" . Mojo::Util::url_escape(Mojo::Util::encode('UTF-8', $name), '^A-Za-z0-9\-._~') : '');
}

# the file in pieces: a closure answering the next piece as bytes, undef once everything went
sub chunks ($self, %o) {
    my $per = $o{per} // 200;
    my $rows = $self->{rows};
    my $i = 0;
    my $head = $self->{format} eq 'csv' ? $self->_csv_head : $self->{format} eq 'md' ? $self->_md_head : '';
    my $line = $self->{format} eq 'csv' ? sub ($r) { $self->_csv_row($r) } : $self->{format} eq 'md' ? \&_md_row : sub ($r) { $r->{card}->export_string };
    my $done = 0;
    return sub {
        return undef if $done;
        my $out = $head; $head = '';
        my $end = $i + $per; $end = @$rows if $end > @$rows;
        $out .= $line->($rows->[$_]) for $i .. $end - 1;
        $i = $end;
        $done = 1 if $i >= @$rows;
        return Mojo::Util::encode('UTF-8', $out);
    };
}
# the whole file at once (the tests, the root verb)
sub bytes ($self) { my $next = $self->chunks(per => 1000); my $all = ''; while (defined(my $b = $next->())) { $all .= $b } return $all }

# ---- CSV -------------------------------------------------------------------------------------------------------------
my %EMAIL_WORD = (home => 'Home', work => 'Work');
my %TEL_WORD = (cell => 'Mobile', home => 'Home', work => 'Work', main => 'Main', fax => 'Fax', pager => 'Pager');
sub _word ($e, $words) { my $w = $words->{ $e->{type} // '' } // (length($e->{label} // '') ? $e->{label} : 'Other'); return ($e->{pref} ? '* ' : '') . $w }

sub _counts ($self) {
    return $self->{counts} //= do {
        my %n = (em => 1, tel => 1, adr => 1, url => 1);
        for my $r (@{ $self->{rows} }) {
            my $c = $r->{card};
            my %h = (em => scalar @{ $r->{emails} }, tel => scalar @{ $r->{tels} }, adr => scalar(() = $c->adrs), url => scalar(() = $c->urls));
            $n{$_} = $h{$_} > $n{$_} ? $h{$_} : $n{$_} for keys %h;
        }
        \%n;
    };
}
sub columns ($self) {
    my $n = $self->_counts;
    return ('Name', 'First Name', 'Middle Name', 'Last Name', 'Name Prefix', 'Name Suffix', 'Nickname', 'Organization Name', 'Organization Title', 'Organization Department', 'Birthday', 'Notes', 'Labels',
            (map { ("E-mail $_ - Label", "E-mail $_ - Value") } 1 .. $n->{em}),
            (map { ("Phone $_ - Label", "Phone $_ - Value") } 1 .. $n->{tel}),
            (map { my $i = $_; map { "Address $i - $_" } 'Label', 'Formatted', 'Street', 'City', 'PO Box', 'Region', 'Postal Code', 'Country', 'Extended Address' } 1 .. $n->{adr}),
            (map { ("Website $_ - Label", "Website $_ - Value") } 1 .. $n->{url}),
            'UID');
}
sub _csv_line (@cells) { return join(',', map { Hearth::Util::csv_cell($_) } @cells) . "\r\n" }
sub _csv_head ($self) { return ($self->{bom} ? "\x{FEFF}" : '') . _csv_line($self->columns) }
sub _csv_row ($self, $r) {
    my $n = $self->_counts;
    my $c = $r->{card};
    my $nm = $c->n;
    my @em = @{ $r->{emails} }; my @tel = @{ $r->{tels} }; my @adr = $c->adrs; my @url = $c->urls;
    # every contact is in Google's myContacts (written once, as Google does); a card from a Google vCard export carries it as
    # CATEGORIES:myContacts too, which the import drops again: written twice it would not come back the same
    my @labels = ('* myContacts', ($r->{starred} ? '* starred' : ()), grep { lc $_ ne 'mycontacts' } @{ $r->{labels} });
    return _csv_line(
        $c->fn, (map { $nm->{$_} // '' } qw(given additional family prefix suffix)), $c->nickname,
        $c->org, $c->title, join(', ', $c->org_units), $c->bday, $c->note, join(' ::: ', @labels),
        (map { my $e = $em[$_]; $e ? (_word($e, \%EMAIL_WORD), $e->{value}) : ('', '') } 0 .. $n->{em} - 1),
        (map { my $e = $tel[$_]; $e ? (_word($e, \%TEL_WORD), $e->{value}) : ('', '') } 0 .. $n->{tel} - 1),
        (map { my $a = $adr[$_]; $a ? (_word($a, \%EMAIL_WORD), $a->{text}, @$a{qw(street city pobox region code country ext)}) : (('') x 9) } 0 .. $n->{adr} - 1),
        (map { my $e = $url[$_]; $e ? (_word($e, \%EMAIL_WORD), $e->{value}) : ('', '') } 0 .. $n->{url} - 1),
        $r->{uid});
}

# ---- Markdown --------------------------------------------------------------------------------------------------------
# a cell: one line (line breaks as <br>), | escaped, < and > as entities, and nothing of a note can become a link or an
# image when the table is rendered: [ and ] are escaped (a link and an image both need them, so `[click](javascript:...)`
# and `![x](https://tracker)` read as the text they are; a phone number's parentheses stay as they are), < and > are
# entities (no autolink), and the schemes a renderer might run -- javascript:, data:, vbscript: -- lose their colon to an
# entity (a name is never markup in a rendered note)
sub md_cell ($v) {
    $v //= '';
    $v =~ s/&(?=[#A-Za-z0-9]+;)/&amp;/g;
    $v =~ s/</&lt;/g; $v =~ s/>/&gt;/g;
    $v =~ s/\\/\\\\/g;
    $v =~ s/([|\[\]])/\\$1/g;
    $v =~ s/\b(javascript|data|vbscript)\s*:/$1&#58;/gi;
    $v =~ s/\r\n?|\n/<br>/g;
    $v =~ s/[\x00-\x08\x0b-\x1f\x7f]//g;
    return $v;
}
sub _md_head ($self) {
    my $n = $self->count;
    my $what = length $self->{title} ? " ($self->{title})" : '';
    return "# Contacts$what\n\n" . ($n == 1 ? '1 contact' : "$n contacts") . ', exported ' . $self->date . ".\n\n"
         . "| Name | Email | Phone | Organisation | Birthday | Notes |\n| --- | --- | --- | --- | --- | --- |\n";
}
sub _md_row ($r) {
    my $note = $r->{card}->note;
    $note = substr($note, 0, NOTE_MAX) . "\x{2026}" if length $note > NOTE_MAX;
    my @cells = ($r->{name}, join('<br>', map { md_cell($_->{value}) } @{ $r->{emails} }), join('<br>', map { md_cell($_->{value}) } @{ $r->{tels} }), md_cell($r->{job}), md_cell($r->{bday}), md_cell($note));
    $cells[0] = md_cell(($r->{starred} ? "\x{2605} " : '') . $cells[0]);
    return '| ' . join(' | ', map { length $_ ? $_ : ' ' } @cells) . " |\n";
}

1;
