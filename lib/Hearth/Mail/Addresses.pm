package Hearth::Mail::Addresses;
use v5.36;
use Encode ();

# Names and addresses (docs/api.md "Names and addresses"): one lenient reader of address lists, shared by what the API
# takes (mail-send's and the drafts' to/cc/bcc/from) and what it answers (from_parsed, to_list, cc_list, reply_to_list), so
# an app never parses a header itself. It takes what real mail clients write and what people paste from them:
#
#   ann@example.com                              a bare address
#   <ann@example.com>                            an address alone in angle brackets
#   Ann Example <ann@example.com>                a display name and the address
#   "Example, Ann" <ann@example.com>             a quoted name with commas, semicolons, escaped quotes
#   Example, Ann <ann@example.com>               Outlook's style: the name's comma unquoted (the comma does not split)
#   ann@example.com (Ann Example)                an old-style comment as the name
#   =?UTF-8?B?...?= <ann@example.com>            an encoded-word name, decoded
#   undisclosed-recipients:;                     group syntax: the group's name dropped, its members kept (none here)
#   mailto:ann@example.com                       the mailto: prefix (and a ?query after it) dropped
#
# separated by `,` `;` or line ends (the full-width comma/semicolon and the ideographic comma too), any whitespace -- a
# non-breaking space included -- around them, trailing separators ignored, duplicates removed without regard to case (the
# first one kept, with the first name any of them gave). How: every address token -- `<...>` or a bare word with an @ -- is
# found, and the text since the previous address is its name; a piece between separators with no address in it is the
# start of the next one's name when that one is `Name <address>` (so `Example, Ann <a@x>` is one person), else a problem.
#
#   parse($text_or_list, strict => 1) -> ([ { name, address }, ... ], [ { piece, why }, ... ])
#
# $text_or_list is a string or a list of strings (each element parsed alone; a { name, address } hash is taken as it is,
# checked the same way). strict (what the API takes from a client): the address is checked hard -- the rule the API always
# kept (something@domain.tld, no spaces, quotes or angle brackets), at most 254 characters, no control characters and none
# of , ; ( ) [ ] \ : in it; a domain in letters outside ASCII goes out in its ASCII form (xn--, IDNA) when the stack has
# punycode, else is refused; letters outside ASCII before the @ are refused (that needs SMTPUTF8); a name holding a control
# character (a CR or LF smuggling a header in) is refused. Not strict (reading a header someone else wrote): whatever looks
# like name@domain is kept as written and control characters in names become spaces; problems are only reported.
#
#   header(\@items) -> one RFC 5322 mailbox list in ASCII for a To/Cc/Bcc/From line: a name quoted where it needs it,
#                      RFC 2047 encoded (Q) when it holds letters outside ASCII; the line is folded by the writer.
#   from_header($raw) -> parse of a header as stored (unfolded; 8-bit bytes read as UTF-8, else Latin-1), not strict.

use constant MAX_ADDRESS => 254;
use constant MAX_INPUT   => 100_000;

my $ADDRESS = qr/^[^\s@"<>]+@[^\s@"<>]+\.[^\s@"<>]+$/;    # Hearth::API::Mail's rule, kept
my $SEPCH   = qq{,;\x{ff0c}\x{ff1b}\x{3001}};
my $EWORD   = qr/=\?[^?\s]+\?[BbQq]\?[^?\s]*\?=/;

# ---- the reader ----------------------------------------------------------------------------------------------------

sub parse ($in, %o) {
    my (@items, @problems);
    my @inputs = ref $in eq 'ARRAY' ? @$in : (defined $in ? ($in) : ());
    for my $x (@inputs) {
        next unless defined $x;
        if (ref $x eq 'HASH') {
            my $one = { address => $x->{address}, name => $x->{name} };
            if (!defined $one->{address} || ref $one->{address} || (defined $one->{name} && ref $one->{name})) { push @problems, { piece => '', why => 'an entry is {name, address} with strings' }; next }
            my ($e, $p) = _entry($one->{address}, $one->{name}, %o);
            push @items, $e if $e; push @problems, $p if $p;
            next;
        }
        if (ref $x) { push @problems, { piece => '', why => 'an entry is a string' }; next }
        if (length $x > MAX_INPUT) { push @problems, { piece => substr($x, 0, 40), why => 'too long' }; next }
        my ($i, $p) = _parse_text($x, %o);
        push @items, @$i; push @problems, @$p;
    }
    # duplicates: the first one kept, with the first name any of them gave
    my (%at, @out);
    for my $e (@items) {
        my $k = lc $e->{address};
        if (defined $at{$k}) { $out[ $at{$k} ]{name} //= $e->{name}; next }
        $at{$k} = scalar @out;
        push @out, $e;
    }
    return (\@out, \@problems);
}

# a header as stored -> what parse makes of it, leniently
sub from_header ($raw) {
    return ([], []) unless defined $raw && length $raw;
    my $s = $raw;
    unless (utf8::is_utf8($s)) { my $c = $s; $s = eval { Encode::decode('UTF-8', $c, Encode::FB_CROAK()) } // Encode::decode('ISO-8859-1', $raw) }
    $s =~ s/\r?\n[ \t]+/ /g;
    return parse($s);
}

sub _parse_text ($s, %o) {
    $s =~ s/[\x{2028}\x{2029}\x{85}]/\n/g;
    $s =~ s/[\x{a0}\x{1680}\x{2000}-\x{200b}\x{202f}\x{205f}\x{3000}\x{feff}\t]/ /g;
    $s =~ s/\r?\n[ \t]+/ /g unless $o{strict};
    my @tok = _tokens($s);
    # segments between separators
    my @seg = ([]);
    for my $t (@tok) { if ($t->[0] eq 'sep') { push @seg, [] } else { push @{ $seg[-1] }, $t } }
    my @segs = map { _segment($_) } @seg;
    my (@items, @problems, $carry);
    for my $n (0 .. $#segs) {
        my $g = $segs[$n];
        next if $g->{empty};
        if (defined $g->{fragment}) {
            # a piece with no address: the start of a name (Outlook's "Last, First <address>") when a Name <address> follows
            my $next = (grep { !$_->{empty} && !defined $_->{fragment} } @segs[ $n + 1 .. $#segs ])[0];
            my $ok = 0;
            if ($next && $next->{entries}[0]{angle} && $next->{entries}[0]{named}) {
                # every piece in between is a fragment too
                my $j = $n + 1; $ok = 1;
                while ($segs[$j] != $next) { $ok = 0 unless $segs[$j]{empty} || defined $segs[$j]{fragment}; $j++ }
            }
            if ($ok && $g->{fragment} !~ /@/) { $carry = defined $carry ? "$carry, $g->{fragment}" : $g->{fragment} }
            else { push @problems, { piece => $g->{fragment}, why => 'not an address' }; $carry = undef }
            next;
        }
        my @e = @{ $g->{entries} };
        if (defined $carry) { $e[0]{name} = "$carry, " . ($e[0]{name} // ''); $carry = undef }
        for my $e (@e) {
            my ($x, $p) = _entry($e->{address}, $e->{name}, %o, piece => $e->{piece}, mailto => $e->{mailto});
            push @items, $x if $x; push @problems, $p if $p;
        }
    }
    return (\@items, \@problems);
}

# the tokens: [ws] [sep] [q, text] [c, text] [angle, text, mailto] [word, text, mailto] [ew, text] [colon]
sub _tokens ($s) {
    my @t;
    pos($s) = 0;
    while (pos($s) < length $s) {
        if ($s =~ /\G[ ]+/gc) { push @t, ['ws']; next }
        if ($s =~ /\G(?:[\r\n]+|[$SEPCH])/gc) { push @t, ['sep']; next }
        my $at = pos($s);
        if ($s =~ /\G"/gc) {
            my ($q, $done) = ('', 0);
            while (1) {
                if    ($s =~ /\G\\(.)/gcs)    { $q .= $1 }
                elsif ($s =~ /\G"/gc)         { $done = 1; last }
                elsif ($s =~ /\G([^"\\]+)/gc) { $q .= $1 }
                else                          { last }
            }
            if ($done) { push @t, [ 'q', $q ] } else { pos($s) = $at + 1 }      # a stray quote: dropped
            next;
        }
        if ($s =~ /\G\(/gc) {
            my ($c, $depth) = ('', 1);
            while ($depth) {
                if    ($s =~ /\G\\(.)/gcs)     { $c .= $1 }
                elsif ($s =~ /\G\(/gc)         { $depth++; $c .= '(' }
                elsif ($s =~ /\G\)/gc)         { $depth--; $c .= ')' if $depth }
                elsif ($s =~ /\G([^()\\]+)/gc) { $c .= $1 }
                else                           { last }
            }
            if ($depth) { pos($s) = $at + 1 } else { push @t, [ 'c', $c ] }      # a stray parenthesis: dropped
            next;
        }
        if ($s =~ /\G<([^<>]*)>/gc || $s =~ /\G<([^<>$SEPCH\r\n]*)/gc) {
            my $a = $1;
            $a =~ s/^\s+|\s+$//g;
            my $m = $a =~ s/^mailto://i ? 1 : 0;
            push @t, [ 'angle', $a, $m ];
            next;
        }
        if ($s =~ /\G>/gc) { next }                                             # a stray bracket
        if ($s =~ /\G($EWORD)/gc) { push @t, [ 'ew', $1 ]; next }
        if ($s =~ /\Gmailto:/igc) {
            if ($s =~ /\G([^\s"()<>$SEPCH]+)/gc) { push @t, [ 'word', $1, 1 ] }
            next;
        }
        if ($s =~ /\G:/gc) { push @t, ['colon']; next }
        if ($s =~ /\G([^\s"()<>:$SEPCH]+)/gc) { push @t, [ 'word', $1, 0 ]; next }
        pos($s) = $at + 1;                                                      # never stuck
    }
    return @t;
}

# one piece between separators -> { empty } | { fragment => text } | { entries => [ { address, name, angle, named, piece, mailto } ] }
sub _segment ($toks) {
    my (@entries, @pending);
    my $text = sub { my $n = join '', map { $_->[0] eq 'ws' ? ' ' : $_->[1] } @pending; $n =~ s/^\s+|\s+$//g; return $n };
    for my $i (0 .. $#$toks) {
        my $t = $toks->[$i];
        my $k = $t->[0];
        if ($k eq 'ws') { push @pending, ['ws'] if @pending }
        elsif ($k eq 'q' || $k eq 'ew') { push @pending, [ "x", $t->[1] ] }
        elsif ($k eq 'colon') { @pending = () }                                 # a group's name: dropped
        elsif ($k eq 'c') {
            # an old-style comment: the name of the bare address just before it, when it has none
            my $last = $entries[-1];
            if ($last && !$last->{angle} && !defined $last->{name} && !length $text->()) { my $c = $t->[1]; $c =~ s/^\s+|\s+$//g; $last->{name} = $c if length $c; @pending = () }
        }
        elsif ($k eq 'word' && $t->[1] =~ /@/) {
            # an address -- unless an <address> follows (only spaces or comments between): then it is the name written as an address
            my $j = $i + 1;
            $j++ while $j <= $#$toks && ($toks->[$j][0] eq 'ws' || $toks->[$j][0] eq 'c');
            if ($j <= $#$toks && $toks->[$j][0] eq 'angle') { push @pending, [ 'x', $t->[1] ]; next }
            my $name = $text->();
            push @entries, { address => $t->[1], name => (length $name ? $name : undef), angle => 0, named => (length $name ? 1 : 0), piece => $t->[1], mailto => $t->[2] };
            @pending = ();
        }
        elsif ($k eq 'word') { push @pending, [ 'x', $t->[1] ] }
        elsif ($k eq 'angle') {
            my $name = $text->();
            push @entries, { address => $t->[1], name => (length $name ? $name : undef), angle => 1, named => (length $name ? 1 : 0), piece => length $t->[1] ? $t->[1] : '<>', mailto => $t->[2] };
            @pending = ();
        }
    }
    my $rest = $text->();
    if (@entries) {
        # text after the last address: its name when it has none (`ann@example.com Ann`)
        $entries[-1]{name} = $rest if length $rest && !defined $entries[-1]{name};
        return { entries => \@entries };
    }
    return length $rest ? { fragment => $rest } : { empty => 1 };
}

# one address with its name -> ($entry, undef) or (undef, { piece, why })
sub _entry ($address, $name, %o) {
    my $piece = $o{piece} // $address;
    my $a = $address // '';
    $a =~ s/^\s+|\s+$//g;
    $a =~ s/^mailto://i and $o{mailto} = 1;
    $a =~ s/\?.*\z//s if $o{mailto};
    $name = _name($name, $a);
    if (defined $name && $name =~ /[\x00-\x1f\x7f]/) {
        return (undef, { piece => $piece, why => 'the name holds control characters' }) if $o{strict};
        $name =~ s/[\x00-\x1f\x7f]+/ /g; $name =~ s/^\s+|\s+$//g; $name = undef unless length $name;
    }
    unless ($o{strict}) {
        return (undef, { piece => $piece, why => 'not an address' }) unless $a =~ /^[^\s@<>"]+@[^\s@<>"]+$/;
        return ({ name => $name, address => $a }, undef);
    }
    return (undef, { piece => $piece, why => 'not an address' }) unless length $a && $a =~ /^([^@]+)@([^@]+)$/;
    my ($local, $domain) = ($1, $2);
    return (undef, { piece => $piece, why => 'not an address' }) if "$local\@$domain" =~ /[\x00-\x1f\x7f,;()\[\]\\:\s]/;
    return (undef, { piece => $piece, why => 'letters outside ASCII before the @ need SMTPUTF8, which this server does not send' }) if $local =~ /[^\x00-\x7f]/;
    if ($domain =~ /[^\x00-\x7f]/) {
        my $ascii = idn_domain($domain);
        return (undef, { piece => $piece, why => 'a domain in letters outside ASCII cannot be written here (no punycode on this node)' }) unless defined $ascii;
        $domain = $ascii;
    }
    $a = "$local\@$domain";
    return (undef, { piece => $piece, why => 'not an address' }) unless $a =~ $ADDRESS && length $a <= MAX_ADDRESS && length $local <= 64;
    $name = undef if defined $name && lc $name eq lc $a;
    return ({ name => $name, address => $a }, undef);
}

# the name as a person reads it: encoded words decoded, quotes around it off, spaces collapsed; undef when empty or the address itself
sub _name ($n, $a) {
    return undef unless defined $n;
    $n =~ s{($EWORD(?:\s+$EWORD)*)}{ my $w = $1; my $d = eval { Encode::decode('MIME-Header', $w) }; defined $d ? $d : $w }ge;
    $n =~ s/[ \t]+/ /g; $n =~ s/^\s+|\s+$//g;
    $n = $1 while $n =~ /^'(.*)'$/s || $n =~ /^"(.*)"$/s;
    $n =~ s/^\s+|\s+$//g;
    return undef unless length $n;
    return undef if lc $n eq lc $a || lc $n eq lc "<$a>";
    return $n;
}

# a domain in letters outside ASCII -> its ASCII form (each such label xn--<punycode>), or undef when this node has no punycode
sub idn_domain ($d) {
    my $enc = eval { require Mojo::Util; Mojo::Util->can('punycode_encode') } or return undef;
    $d =~ s/[\x{3002}\x{ff0e}\x{ff61}]/./g;
    my @out;
    for my $l (split /\./, lc $d, -1) {
        return undef unless length $l;
        if ($l =~ /[^\x00-\x7f]/) { my $p = eval { $enc->($l) } // return undef; $l = "xn--$p" }
        push @out, $l;
    }
    return join '.', @out;
}

# ---- the writer ------------------------------------------------------------------------------------------------------

my $ATOMS = qr{^[A-Za-z0-9!#\$%&'*+/=?^_`{|}~ -]+$};
sub phrase ($name) {
    return undef unless defined $name && length $name;
    if ($name =~ /[^\x20-\x7e]/) {
        my $e = Encode::encode('MIME-Q', $name);
        $e =~ s/\r?\n[ \t]+/ /g;
        return $e;
    }
    return $name if $name =~ $ATOMS && $name !~ /^ | $/;
    (my $q = $name) =~ s/(["\\])/\\$1/g;
    return qq("$q");
}
sub mailbox ($e) {
    my $p = phrase(ref $e eq 'HASH' ? $e->{name} : undef);
    my $a = ref $e eq 'HASH' ? $e->{address} : $e;
    return defined $p ? "$p <$a>" : $a;
}
sub header ($items) { return join ', ', map { mailbox($_) } grep { defined && (!ref $_ || defined $_->{address}) } @{ $items // [] } }

1;
