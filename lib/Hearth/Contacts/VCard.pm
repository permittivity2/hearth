package Hearth::Contacts::VCard;
use v5.36;
use Exporter 'import';
use MIME::Base64 ();
use Digest::SHA qw(sha1_hex);
use Hearth::Calendar::ICal qw(fold escape unescape);

# One vCard, read and written without loss. The contacts page edits what a phone wrote and a
# phone syncs what the page wrote, so a card is kept as the list of its property lines: a
# property the page does not know (X-ABLabel, X-ANDROID-CUSTOM, KEY, GEO, a photo the form left
# alone) goes back out exactly as it came in, and only the properties the form manages are
# replaced -- in place, so the order a client wrote stays too. Both vCard 3.0 (what phones and
# Google write) and 4.0 are read; a card is written back in the version it had, a new one as 3.0,
# the version every client takes.
#
#   my @cards = Hearth::Contacts::VCard::parse_vcards($text);      # every VCARD in a .vcf
#   my $card  = Hearth::Contacts::VCard->parse($text);             # the first one (undef if none)
#   my $card  = Hearth::Contacts::VCard->new(uid => $uid);         # a new 3.0 card
#   $card->fn, ->n, ->emails, ->tels, ->adrs, ->urls, ->org, ->title, ->bday, ->note, ->nickname,
#   ->categories, ->photo, ->uid, ->rev, ->version, ->starred, ->trashed, ->display_name
#   ->not_dups (the UIDs Merge & fix must not pair this card with), ->add_not_dup($uid), ->export_string
#   $card->set_fn($t), ->set_n(%parts), ->set_emails([{value,type,pref}]), ->set_tels(...), ->set_adrs([...]),
#   ->set_urls([...]), ->set_org($t), ->set_title($t), ->set_bday($ymd), ->set_note($t), ->set_nickname($t),
#   ->set_categories([...]), ->set_photo($mime, $bytes) / ->set_photo(undef), ->set_starred($on), ->set_trashed($stamp)
#   $card->touch;  $card->to_string;                                # REV now; the text, CRLF, folded
#   Hearth::Contacts::VCard::from_google_csv($text)                 # Google's CSV export as 3.0 cards
#
# Values are characters (the caller decodes the file); the text written is characters too.

our @EXPORT_OK = qw(parse_vcards from_google_csv parse_csv normal_phone normal_email);

# ---- reading ------------------------------------------------------------------------------------
# a property line, unfolded: [group.]NAME[;param[=value[,value]]...]:value -- parameters may be
# quoted ("a;b"), v2.1 style bare words (TEL;HOME;VOICE:) count as TYPE values
my $PARAM = qr/;(?:[A-Za-z0-9-]+=)?(?:"[^"]*"|[^";:,]*)(?:,(?:"[^"]*"|[^";:,]*))*/;
sub _line ($l) {
    my ($group, $name, $params, $value) = $l =~ /^(?:([A-Za-z0-9-]+)\.)?([A-Za-z0-9-]+)((?:$PARAM)*):(.*)$/s or return undef;
    my %p;
    while ($params =~ /;(?:([A-Za-z0-9-]+)=)?((?:"[^"]*"|[^";:,]*)(?:,(?:"[^"]*"|[^";:,]*))*)/g) {
        my ($k, $v) = (defined $1 ? uc $1 : 'TYPE', $2);
        my @v = map { s/^"(.*)"$/$1/r } grep { length } split /,(?=(?:[^"]*"[^"]*")*[^"]*$)/, $v;
        @v = map { split /,/ } @v if $k eq 'TYPE';          # TYPE="voice,cell" (RFC 6350's own example) is two types, not one with a comma
        push @{ $p{$k} }, @v;
    }
    return { group => $group, name => uc $name, params => \%p, value => $value, raw => $l };
}
# the text of a .vcf -> every card in it, as objects; CRLF or LF, folded lines, anything outside BEGIN/END ignored.
# What Radicale's parser (vobject) will not read is smoothed here, so a phone's export can be stored at all; a line so
# changed remembers how it came (`orig`, and the card its `orig_version`: Hearth::Contacts::Import derives a UID-less
# card's UID from the lines as they were, so the smoothing does not change it):
#   - a vCard 2.1 (Android's, Outlook's and Windows' exports) is read as 3.0: ENCODING=QUOTED-PRINTABLE values decoded
#     (their CHARSET honoured, soft line breaks joined) and escaped the 3.0 way, ENCODING=BASE64 written as ENCODING=b,
#     a bare-word type (TEL;CELL:) as TYPE=CELL, CHARSET dropped;
#   - an empty parameter (EMAIL;TYPE=INTERNET;X-FOO=;:x@example.org) is dropped from the line.
sub parse_vcards ($raw) {
    $raw //= '';
    $raw =~ s/^\x{FEFF}//;
    $raw =~ s/\r\n?/\n/g;
    $raw =~ s/\n[ \t]//g;
    my (@cards, $cur);
    my @lines = split /\n/, $raw;
    for (my $i = 0; $i < @lines; $i++) {
        my $l = $lines[$i];
        next unless $l =~ /\S/;
        if ($l =~ /^BEGIN:VCARD\s*$/i) { $cur = { version => '3.0', props => [] }; next }
        if ($l =~ /^END:VCARD\s*$/i) { if ($cur) { _smooth($cur); push @cards, bless($cur, __PACKAGE__) } $cur = undef; next }
        next unless $cur;
        my $p = _line($l) or next;
        if ($p->{name} eq 'VERSION') { $cur->{version} = $p->{value} =~ s/\s+//gr; next }
        # a 2.1 quoted-printable value goes on over the next line while it ends with '=' (a soft line break)
        if (lc(($p->{params}{ENCODING} // [''])->[0] // '') eq 'quoted-printable') {
            while ($p->{value} =~ /=$/ && $i < $#lines) { my $more = $lines[ ++$i ]; $p->{value} =~ s/=$//; $p->{value} .= $more; $p->{raw} .= "\n$more" }
        }
        push @{ $cur->{props} }, $p;
    }
    return @cards;
}
# the smoothing above, once a card is whole: a changed line loses its `raw` (it is rebuilt from its parts when written) and
# keeps the original in `orig`
my %STRUCTURED = map { $_ => 1 } qw(N ADR ORG CATEGORIES NICKNAME GEO);
sub _smooth ($c) {
    my $v21 = ($c->{version} // '') =~ /^2(?:\.|$)/;
    for my $p (@{ $c->{props} }) {
        my $dirty = $v21;
        my $enc = lc(($p->{params}{ENCODING} // [''])->[0] // '');
        if ($enc eq 'quoted-printable') {
            my $v = $p->{value};
            $v =~ s/=([0-9A-Fa-f]{2})/chr hex $1/ge;
            my $cs = lc(($p->{params}{CHARSET} // ['utf-8'])->[0] // 'utf-8');
            if ($cs =~ /^utf-?8$/) { utf8::decode($v) }
            elsif (my $e = eval { require Encode; Encode::find_encoding($cs) }) { $v = eval { $e->decode($v) } // $v }
            $v =~ s/\\/\\\\/g;
            $v =~ s/\r?\n/\\n/g;
            $v =~ s/([,;])/\\$1/g unless $STRUCTURED{ $p->{name} };
            $p->{value} = $v;
            delete $p->{params}{ENCODING};
            $dirty = 1;
        }
        elsif ($enc eq 'base64') { $p->{params}{ENCODING} = ['b']; $dirty = 1 }
        if (exists $p->{params}{CHARSET}) { delete $p->{params}{CHARSET}; $dirty = 1 }
        $dirty = 1 if !$dirty && defined $p->{raw} && $p->{raw} =~ /^(?:[A-Za-z0-9-]+\.)?[A-Za-z0-9-]+(?:;[^:"]*)?(?:;;|;:|=;|=:)/;    # an empty parameter
        if ($dirty) { $p->{orig} //= $p->{raw}; delete $p->{raw} }
    }
    if ($v21) { $c->{orig_version} = $c->{version}; $c->{version} = '3.0' }
    return $c;
}
sub parse ($class, $text) { my ($c) = parse_vcards($text); return $c }
# a copy to change: every property its own hash, its parameters their own lists (the original is left as it was)
sub clone ($self) {
    return bless { %$self, props => [ map { my $p = $_; +{ %$p, params => { map { $_ => [ @{ $p->{params}{$_} // [] } ] } keys %{ $p->{params} // {} } } } } @{ $self->{props} } ] }, ref $self;
}
sub new ($class, %o) {
    my $self = bless { version => $o{version} // '3.0', props => [] }, $class;
    $self->add('UID', $o{uid}) if defined $o{uid};
    $self->add('PRODID', '-//Hearth//contacts//EN');
    return $self;
}

# ---- the properties, generally ---------------------------------------------------------------
sub version ($self) { return $self->{version} }
sub props ($self) { return $self->{props} }
sub all ($self, $name) { return grep { $_->{name} eq uc $name } @{ $self->{props} } }
sub first ($self, $name) { my ($p) = $self->all($name); return $p }
sub value ($self, $name) { my $p = $self->first($name) or return undef; return unescape($p->{value}) }
sub has ($self, $name) { return $self->first($name) ? 1 : 0 }
# add a property at the end (the value given raw: escaped already, or structured); params as NAME => 'v' | [v, v]
sub add ($self, $name, $value, %params) {
    my %p = map { $_ => (ref $params{$_} ? $params{$_} : [ $params{$_} ]) } grep { defined $params{$_} && (ref $params{$_} ? @{ $params{$_} } : length $params{$_}) } keys %params;
    my $prop = { group => undef, name => uc $name, params => \%p, value => $value };
    push @{ $self->{props} }, $prop;
    return $prop;
}
sub add_text ($self, $name, $text, %params) { return $self->add($name, escape($text), %params) }
sub remove ($self, $name) { my $n = uc $name; @{ $self->{props} } = grep { $_->{name} ne $n } @{ $self->{props} }; return $self }
# replace every property of that name with the new ones, where the first one stood (a client's
# order is kept: a phone that wrote N before FN sees them come back that way)
sub replace ($self, $name, @new) {
    my $n = uc $name;
    my @props = @{ $self->{props} };
    my ($at) = grep { $props[$_]{name} eq $n } 0 .. $#props;
    @props = grep { $_->{name} ne $n } @props;
    splice @props, $at // scalar @props, 0, @new;
    $self->{props} = \@props;
    return $self;
}
sub set_text ($self, $name, $text, %params) {
    return $self->remove($name) unless defined $text && $text =~ /\S/;
    $text =~ s/^\s+|\s+$//g;
    return $self->replace($name, { group => undef, name => uc $name, params => { map { $_ => (ref $params{$_} ? $params{$_} : [ $params{$_} ]) } grep { defined $params{$_} } keys %params }, value => escape($text) });
}
# the first value of a parameter, lower-cased (TYPE=HOME, type=home, HOME alike); every value with _all
sub param ($p, $k) { my $v = $p->{params}{uc $k} or return undef; return lc $v->[0] }
sub param_all ($p, $k) { return map { lc } @{ $p->{params}{uc $k} // [] } }

# structured values (N, ADR, ORG): components split on unescaped ';', each unescaped; written back escaped
sub split_structured ($raw) {
    my @out;
    my $cur = "";
    my @c = split //, $raw // "";
    for (my $i = 0; $i < @c; $i++) {
        if ($c[$i] eq '\\' && $i < $#c) { $cur .= $c[$i] . $c[ $i + 1 ]; $i++; next }
        if ($c[$i] eq ';') { push @out, unescape($cur); $cur = ''; next }
        $cur .= $c[$i];
    }
    push @out, unescape($cur);
    return @out;
}
sub join_structured (@parts) { return join ';', map { escape($_ // '') =~ s/\\;/;/gr =~ s/;/\\;/gr } @parts }

# ---- the fields the page knows --------------------------------------------------------------------
sub uid ($self) { return $self->value('UID') }
sub rev ($self) { return $self->value('REV') }
sub fn  ($self) { return _trim($self->value('FN')) }
sub nickname ($self) { return _trim($self->value('NICKNAME')) }
sub title ($self) { return _trim($self->value('TITLE')) }
sub note  ($self) { my $n = $self->value('NOTE') // ''; $n =~ s/\r\n?/\n/g; $n =~ s/^\s+|\s+$//g; return $n }
sub org   ($self) { my $p = $self->first('ORG') or return ''; my ($o) = split_structured($p->{value}); return _trim($o) }
sub org_units ($self) { my $p = $self->first('ORG') or return (); my (undef, @u) = split_structured($p->{value}); return grep { length } map { _trim($_) } @u }
sub n ($self) {
    my $p = $self->first('N');
    my @c = $p ? split_structured($p->{value}) : ();
    return { family => _trim($c[0]), given => _trim($c[1]), additional => _trim($c[2]), prefix => _trim($c[3]), suffix => _trim($c[4]) };
}
# what the card is called: FN, else the name's parts, else the company, else an address or a number
sub display_name ($self) {
    my $fn = $self->fn;
    return $fn if length $fn;
    my $n = $self->n;
    my $parts = join ' ', grep { length } @$n{qw(prefix given additional family suffix)};
    return $parts if length $parts;
    return $self->org if length $self->org;
    my ($e) = $self->emails; return $e->{value} if $e;
    my ($t) = $self->tels; return $t->{value} if $t;
    return '';
}
sub initial ($self) { my $n = $self->display_name; my ($c) = $n =~ /(\p{L}|\p{N})/; return defined $c ? uc $c : '#' }
# emails and phones: { value, type => home|work|cell|main|fax|pager|other, pref => 0|1, label }; the label is
# an Apple-style item1.X-ABLabel of the same group when the TYPE says nothing
my %EMAIL_TYPE = (home => 'home', work => 'work');
my %TEL_TYPE = (cell => 'cell', mobile => 'cell', home => 'home', work => 'work', main => 'main', fax => 'fax', pager => 'pager');
sub _typed ($self, $name, $known) {
    my @out;
    for my $p ($self->all($name)) {
        my @t = param_all($p, 'TYPE');
        my ($type) = grep { defined } map { $known->{$_} } @t;
        my $pref = (grep { $_ eq 'pref' } @t) || (defined param($p, 'PREF') && param($p, 'PREF') eq '1') ? 1 : 0;
        my $label = $p->{group} ? _trim($self->_group_label($p->{group})) : '';
        push @out, { value => _trim(unescape($p->{value})), type => ($type // "other"), pref => $pref, label => $label, prop => $p };
    }
    @out = grep { length $_->{value} } @out;
    return @out;
}
sub _group_label ($self, $group) {
    my ($l) = grep { ($_->{group} // '') eq $group && $_->{name} eq 'X-ABLABEL' } @{ $self->{props} };
    return $l ? (unescape($l->{value}) =~ s/^_\$!<(.*)>!\$_$/$1/r) : '';
}
sub emails ($self) { return $self->_typed('EMAIL', \%EMAIL_TYPE) }
sub tels   ($self) { return $self->_typed('TEL', \%TEL_TYPE) }
sub urls   ($self) { return map { { value => $_->{value}, type => (param($_->{prop}, 'TYPE') // 'other') } } $self->_typed('URL', { home => 'home', work => 'work' }) }
# ADR: pobox;extended;street;city;region;code;country
sub adrs ($self) {
    my @out;
    for my $p ($self->all('ADR')) {
        my @c = map { _trim_lines($_) } split_structured($p->{value});
        my %a = (pobox => $c[0] // '', ext => $c[1] // '', street => $c[2] // '', city => $c[3] // '', region => $c[4] // '', code => $c[5] // '', country => $c[6] // '');
        my @t = param_all($p, 'TYPE');
        $a{type} = (grep { $_ eq 'home' } @t) ? 'home' : (grep { $_ eq 'work' } @t) ? 'work' : 'other';
        $a{text} = join "\n", grep { length } $a{pobox}, $a{ext}, $a{street}, join(' ', grep { length } $a{city}, $a{region}, $a{code}), $a{country};
        $a{text} =~ s/\\n/\n/g;
        push @out, \%a if length $a{text};
    }
    return @out;
}
# BDAY as YYYY-MM-DD, or --MM-DD without a year (v4's --MMDD, Apple's 1604 placeholder year); '' when none or unreadable
sub bday ($self) {
    my $p = $self->first('BDAY') or return '';
    my $v = $p->{value} =~ s/\s+//gr;
    my $omit = param($p, 'X-APPLE-OMIT-YEAR');
    return sprintf('--%02d-%02d', $1, $2) if $v =~ /^--(\d\d)-?(\d\d)$/;
    return (defined $omit && $omit eq $1 ? sprintf('--%02d-%02d', $2, $3) : sprintf('%04d-%02d-%02d', $1, $2, $3)) if $v =~ /^(\d{4})-?(\d\d)-?(\d\d)(?:T.*)?$/;
    return '';
}
sub categories ($self) {
    my (@c, %seen);
    for my $p ($self->all('CATEGORIES')) { push @c, grep { length && !$seen{ lc $_ }++ } map { _trim($_) } _split_unescaped($p->{value}, ',') }
    return @c;
}
sub labels  ($self) { return grep { lc $_ ne 'starred' } $self->categories }
sub starred ($self) { return (grep { lc $_ eq 'starred' } $self->categories) ? 1 : 0 }
sub trashed ($self) { return $self->value('X-HEARTH-TRASHED') }
# X-HEARTH-NOT-DUP: one line per card Merge & fix must not pair this one with again (its UID); the memory lives on the
# cards because the page keeps nothing of its own. A UID of a card since trashed or deleted is a harmless leftover.
sub not_dups ($self) { return grep { length } map { _trim(unescape($_->{value})) } $self->all('X-HEARTH-NOT-DUP') }
sub add_not_dup ($self, $uid) { return $self if grep { $_ eq $uid } $self->not_dups; $self->add_text('X-HEARTH-NOT-DUP', $uid); return $self }
# PHOTO: { mime, data } for one carried in the card (v3 ENCODING=b, v4 data: URI), { uri } for a link -- only an http(s) one, the
# kind a browser may be sent to fetch; a javascript:, file: or other scheme is no picture and is left out -- undef for none
sub photo ($self) {
    my $p = $self->first('PHOTO') or return undef;
    my $v = $p->{value} =~ s/\s+//gr;
    my $enc = param($p, 'ENCODING') // '';
    if ($v =~ m{^data:([a-z0-9.+/-]+)?(?:;[^,]*)?;base64,(.*)$}is) { return { mime => lc($1 // 'image/jpeg'), data => MIME::Base64::decode_base64($2) } }
    if ($enc eq 'b' || $enc eq 'base64') {
        my $t = param($p, 'TYPE') // param($p, 'MEDIATYPE') // 'jpeg';
        $t = "image/$t" unless $t =~ m{/};
        return { mime => lc $t, data => MIME::Base64::decode_base64($v) };
    }
    return { uri => $v } if $v =~ m{^https?://}i;
    return undef;
}

sub _trim ($s) { $s //= ''; $s =~ s/\s+/ /g; $s =~ s/^\s+|\s+$//g; return $s }
sub _trim_lines ($s) { $s //= ''; $s =~ s/\r\n?/\n/g; $s =~ s/[ \t]+/ /g; $s =~ s/^\s+|\s+$//g; return $s }     # a street keeps its line breaks
sub _split_unescaped ($raw, $sep) {
    my @out;
    my $cur = "";
    my @c = split //, $raw // "";
    for (my $i = 0; $i < @c; $i++) {
        if ($c[$i] eq '\\' && $i < $#c) { $cur .= $c[$i] . $c[ $i + 1 ]; $i++; next }
        if ($c[$i] eq $sep) { push @out, unescape($cur); $cur = ''; next }
        $cur .= $c[$i];
    }
    push @out, unescape($cur);
    return @out;
}

# ---- writing the fields ----------------------------------------------------------------------------
sub set_fn ($self, $t) { return $self->set_text('FN', $t) }
sub set_nickname ($self, $t) { return $self->set_text('NICKNAME', $t) }
sub set_title ($self, $t) { return $self->set_text('TITLE', $t) }
sub set_note ($self, $t) { return $self->set_text('NOTE', $t) }
sub set_n ($self, %n) {
    my @c = map { _trim($n{$_}) } qw(family given additional prefix suffix);
    return $self->remove('N') unless grep { length } @c;
    return $self->replace('N', { group => undef, name => 'N', params => {}, value => join_structured(@c) });
}
sub set_org ($self, $org, @units) {
    my @c = grep { defined } (_trim($org), map { _trim($_) } @units);
    return $self->remove('ORG') unless length $c[0] || grep { length } @c;
    return $self->replace('ORG', { group => undef, name => 'ORG', params => {}, value => join_structured(@c) });
}
# YYYY-MM-DD, or --MM-DD for a birthday without a year; '' takes it off
sub set_bday ($self, $ymd) {
    $ymd = _trim($ymd);
    return $self->remove('BDAY') unless length $ymd;
    my $v4 = $self->{version} =~ /^4/;
    my $v = $ymd =~ /^(\d{4})-(\d\d)-(\d\d)$/ ? ($v4 ? "$1$2$3" : "$1-$2-$3") : $ymd =~ /^--(\d\d)-(\d\d)$/ ? ($v4 ? "--$1$2" : "--$1-$2") : return $self;
    return $self->replace('BDAY', { group => undef, name => 'BDAY', params => {}, value => $v });
}
# [ { value, type => home|work|other, pref } ]: TYPE as v3 writes it (pref among the types), PREF=1 in v4
sub _typed_props ($self, $name, $list, $types) {
    my $v4 = $self->{version} =~ /^4/;
    my @p;
    for my $e (@$list) {
        my $v = _trim($e->{value});
        next unless length $v;
        my @t = grep { defined } $types->{ lc($e->{type} // '') };
        push @t, 'pref' if $e->{pref} && !$v4;
        push @p, { group => undef, name => $name, params => { (@t ? (TYPE => \@t) : ()), ($e->{pref} && $v4 ? (PREF => ['1']) : ()) }, value => escape($v) };
    }
    return @p;
}
my %EMAIL_OUT = (home => 'home', work => 'work');
my %TEL_OUT = (cell => 'cell', mobile => 'cell', home => 'home', work => 'work', main => 'main', fax => 'fax', pager => 'pager');
sub set_emails ($self, $list) { my @p = $self->_typed_props('EMAIL', $list, \%EMAIL_OUT); return @p ? $self->replace('EMAIL', @p) : $self->remove('EMAIL') }
sub set_tels   ($self, $list) { my @p = $self->_typed_props('TEL', $list, \%TEL_OUT); return @p ? $self->replace('TEL', @p) : $self->remove('TEL') }
sub set_urls   ($self, $list) { my @p = $self->_typed_props('URL', $list, \%EMAIL_OUT); return @p ? $self->replace('URL', @p) : $self->remove('URL') }
# [ { type, pobox, ext, street, city, region, code, country } ]
sub set_adrs ($self, $list) {
    my @p;
    for my $a (@$list) {
        my @c = map { $_ eq 'street' ? _trim_lines($a->{$_}) : _trim($a->{$_}) } qw(pobox ext street city region code country);
        next unless grep { length } @c;
        my $t = $EMAIL_OUT{ lc($a->{type} // '') };
        push @p, { group => undef, name => 'ADR', params => { ($t ? (TYPE => [$t]) : ()) }, value => join_structured(@c) };
    }
    return @p ? $self->replace('ADR', @p) : $self->remove('ADR');
}
sub set_categories ($self, $list) {
    my (%seen, @c);
    push @c, $_ for grep { length && !$seen{ lc $_ }++ } map { _trim($_) =~ s/,/ /gr } @$list;
    return $self->remove('CATEGORIES') unless @c;
    return $self->replace('CATEGORIES', { group => undef, name => 'CATEGORIES', params => {}, value => join(',', map { escape($_) } @c) });
}
sub set_starred ($self, $on) { return $self->set_categories([ $self->labels, ($on ? 'Starred' : ()) ]) }
sub set_trashed ($self, $stamp) { return defined $stamp ? $self->set_text('X-HEARTH-TRASHED', $stamp) : $self->remove('X-HEARTH-TRASHED') }
# a photo carried in the card: v3 as ENCODING=b with its TYPE, v4 as a data: URI; undef takes it off
sub set_photo ($self, $mime, $bytes = undef) {
    return $self->remove('PHOTO') unless defined $mime && defined $bytes && length $bytes;
    my $b64 = MIME::Base64::encode_base64($bytes, '');
    return $self->replace('PHOTO', { group => undef, name => 'PHOTO', params => {}, value => "data:$mime;base64,$b64" }) if $self->{version} =~ /^4/;
    my ($sub) = $mime =~ m{/([a-z0-9.+-]+)$}i;
    return $self->replace('PHOTO', { group => undef, name => 'PHOTO', params => { ENCODING => ['b'], TYPE => [ uc($sub // 'JPEG') ] }, value => $b64 });
}
sub touch ($self) {
    my @t = gmtime;
    my $v4 = $self->{version} =~ /^4/;
    my $stamp = sprintf('%04d%02d%02dT%02d%02d%02dZ', $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]);
    $stamp = sprintf('%04d-%02d-%02dT%02d:%02d:%02dZ', $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]) unless $v4;
    return $self->replace('REV', { group => undef, name => 'REV', params => {}, value => $stamp });
}
# The other card folded into this one (a merge: Hearth::Contacts::Merge). This card keeps every line it has exactly as it
# is -- its itemN groups and their X-ABLabel custom labels, TYPE=IPHONE, TYPE=INTERNET, PREF, LABEL= on an address: nothing
# of the keeper is rewritten. What comes over from the other card, as new lines with their own parameters:
#   - its emails, phones, websites and postal addresses this card lacks (by normal form: the address lower-cased, the
#     number's last ten digits, the website lower-cased, the address's parts);
#   - every other property this card has no line of the same name and value for -- X-ANDROID-CUSTOM events, X-ABDATE,
#     X-ABRELATEDNAMES, IMPP, X-SOCIALPROFILE, GEO, KEY, ROLE, RELATED, ... -- except the lines that are the card's own
#     (UID, REV, PRODID, KIND) and Hearth's X-HEARTH- memory;
#   - a line that stands in an itemN group brings its group's X-ABLabel and X-ABADR with it, the group renamed to one this
#     card does not use when the names collide (item1 of the other becomes item5 here); a line whose group is not carried
#     leaves its label behind.
# The single-valued fields -- FN, N, NICKNAME, ORG, TITLE, BDAY, PHOTO and the like -- keep THIS card's value when it has
# one and take the other's line otherwise; the labels (CATEGORIES) are joined; the notes are joined with a line break
# when the other's is not already in this one. Only CATEGORIES and NOTE of the keeper are ever rewritten, and only when
# the other card adds to them.
my %OWN = map { $_ => 1 } qw(UID REV PRODID VERSION KIND MEMBER);                  # never taken from the other card
my %COMPANION = map { $_ => 1 } qw(X-ABLABEL X-ABADR);                             # Apple's: ride with their group's line
my %SINGLE = map { $_ => 1 } qw(FN N NICKNAME ORG TITLE ROLE BDAY ANNIVERSARY PHOTO LOGO SOUND GENDER TZ CLASS SORT-STRING MAILER PROFILE NAME SOURCE X-ABSHOWAS X-ABUID);
my %NORMAL = (EMAIL => sub ($p) { normal_email(unescape($p->{value})) }, TEL => sub ($p) { normal_phone($p->{value}) }, URL => sub ($p) { lc _trim(unescape($p->{value})) },
              ADR => sub ($p) { lc join ';', map { _trim_lines($_) } split_structured($p->{value}) });
sub absorb ($self, $other) {
    my %groups = map { $_->{group} => 1 } grep { $_->{group} } @{ $self->{props} };
    my (%renamed, $n);
    my $free = sub { my $g; do { $g = 'item' . ++$n } while $groups{$g}; $groups{$g} = 1; return $g };
    # what this card has, by name: the normal form of its emails, phones, websites and addresses; the value of everything else
    my %have;
    for my $p (@{ $self->{props} }) { my $k = $NORMAL{ $p->{name} } ? $NORMAL{ $p->{name} }->($p) : lc _trim(unescape($p->{value})); $have{ $p->{name} }{$k} = 1 if length $k }
    my %filled = map { $_ => 1 } grep { $SINGLE{$_} && $self->_single_filled($_) } map { $_->{name} } @{ $other->{props} };
    my (@carry, %carry_group);
    for my $p (@{ $other->{props} }) {
        my $name = $p->{name};
        next if $OWN{$name} || $name =~ /^X-HEARTH-/ || $COMPANION{$name} || $name eq 'CATEGORIES' || $name eq 'NOTE';
        my $k = $NORMAL{$name} ? $NORMAL{$name}->($p) : lc _trim(unescape($p->{value}));
        next unless length $k;
        if ($SINGLE{$name}) { next if $filled{$name}; $filled{$name} = 1 }
        next if $have{$name}{$k}++;
        push @carry, $p;
        $carry_group{ $p->{group} } = 1 if $p->{group};
    }
    push @carry, grep { $COMPANION{ $_->{name} } && $_->{group} && $carry_group{ $_->{group} } } @{ $other->{props} };
    # a PHOTO line of ours that reads as no picture gives way to the other's
    $self->remove('PHOTO') if $self->has('PHOTO') && !$self->photo && grep { $_->{name} eq 'PHOTO' } @carry;
    # in the other card's order, each a copy of its own; a group that collides with one of ours is renamed on every line
    my %at = map { $other->{props}[$_] => $_ } 0 .. $#{ $other->{props} };     # the other card's order: a label right after its line
    my %adopted;
    for my $p (sort { $at{$a} <=> $at{$b} } @carry) {
        my %c = (%$p, params => { map { $_ => [ @{ $p->{params}{$_} // [] } ] } keys %{ $p->{params} // {} } });
        if (my $g = $c{group}) {
            # the line as it came, under the group's new name (only the name in front changes)
            my $rename = sub ($to) { $c{group} = $to; $c{raw} =~ s/^\Q$g\E\./$to./i if defined $c{raw} };
            if ($renamed{$g}) { $rename->($renamed{$g}) }
            elsif (!$adopted{$g} && $groups{$g}) { $rename->($renamed{$g} = $free->()) }
            else { $groups{$g} = 1; $adopted{$g} = 1 }                                            # a free name: the line byte for byte
        }
        push @{ $self->{props} }, \%c;
    }
    $self->set_categories([ $self->categories, $other->categories ]) if grep { my $l = lc $_; !grep { lc $_ eq $l } $self->categories } $other->categories;
    if (length $other->note && index($self->note, $other->note) < 0) { $self->set_note(length $self->note ? $self->note . "\n" . $other->note : $other->note) }
    return $self;
}
# does this card have a value for a single-valued field: a line with something in it (a PHOTO that reads as a picture)
sub _single_filled ($self, $name) {
    return $self->photo ? 1 : 0 if $name eq 'PHOTO';
    return length($self->bday) ? 1 : 0 if $name eq 'BDAY';
    return (grep { length } values %{ $self->n }) ? 1 : 0 if $name eq 'N';
    return (grep { length _trim(unescape($_->{value})) } $self->all($name)) ? 1 : 0;
}

# ---- writing -------------------------------------------------------------------------------------
sub _param_text ($p) {
    my $out = '';
    for my $k (sort keys %{ $p->{params} }) {
        my @v = map { /[;:,"]/ ? '"' . (s/"//gr) . '"' : $_ } @{ $p->{params}{$k} };
        next unless @v;
        $out .= ";$k=" . join(',', @v);
    }
    return $out;
}
sub _prop_line ($p) { return $p->{raw} if defined $p->{raw};     # as it came in: a property the page did not touch goes back out byte for byte
    return ($p->{group} ? "$p->{group}." : '') . $p->{name} . _param_text($p) . ':' . ($p->{value} // '') }
sub to_string ($self) {
    my @lines = ('BEGIN:VCARD', 'VERSION:' . $self->{version}, (map { _prop_line($_) } @{ $self->{props} }), 'END:VCARD');
    return join '', map { fold($_) . "\r\n" } @lines;
}
# the card for a file that leaves this address book (the export, a download): without the not-duplicate memory, which
# names cards of this book and means nothing anywhere else; everything else as stored
sub export_string ($self) { my $copy = bless { version => $self->{version}, props => [ grep { $_->{name} ne 'X-HEARTH-NOT-DUP' } @{ $self->{props} } ] }, ref $self; return $copy->to_string }

# ---- comparing --------------------------------------------------------------------------------------
sub normal_email ($e) { return lc _trim($e) }
# the digits, the last ten of them when there are more (a country code or a trunk prefix in front)
sub normal_phone ($t) { my $d = ($t // '') =~ s/\D//gr; return length $d > 10 ? substr($d, -10) : $d }
sub normal_name ($n) { return lc _trim($n) =~ s/[^\p{L}\p{N} ]//gr }

# ---- Google's CSV export ------------------------------------------------------------------------------
# contacts.google.com exports two shapes of CSV: the older one (Name, Given Name, Family Name, E-mail 1 - Type /
# Value, Phone 1 - Type / Value, Organization 1 - Name / Title, Group Membership) and the 2023 one (First Name,
# Last Name, E-mail 1 - Label / Value, Organization Name, Labels). Both become 3.0 cards: Group Membership /
# Labels "* myContacts ::: * starred" is the Starred label (myContacts, every contact's group, is dropped),
# "* Friends" a label; a UID is made from the row, so the same export imported twice adds nothing.
sub parse_csv ($text) {
    $text //= '';
    my $rows = csv_rows(\$text);
    my @rows;
    while (my $r = $rows->()) { push @rows, $r }
    return () unless @rows;
    my $head = shift @rows;
    return ($head, @rows);
}
# the rows of a CSV text one at a time (a closure answering an array of fields, undef at the end), read the way the
# exports write them: a field in double quotes may hold commas and line breaks, "" inside it is one quote; a row with no
# field filled in is passed over; a BOM goes (as a character, or as the three bytes of a text not decoded). Walks the text
# with anchored, possessive patterns, so 50 MB reads in about a second -- an unclosed quote too. With yield => 1 a row with
# no field filled in answers [] instead of being passed over (the scan's slices: a file of nothing but empty rows hands the
# event loop back between them too).
sub csv_rows ($tref, %o) {
    pos($$tref) = 0;
    pos($$tref) = substr($$tref, 0, 1) eq "\x{FEFF}" ? 1 : substr($$tref, 0, 3) eq "\xEF\xBB\xBF" ? 3 : 0;
    return sub {
        while (1) {
            # empty rows (nothing but commas) passed over ten thousand at a time
            if ($$tref =~ /\G(?:,*+(?:\r\n|\r|\n)){1,10000}/gc) { return [] if $o{yield}; next }
            return undef if pos($$tref) >= length $$tref;
            my (@row, $field);
            $field = '';
            while (1) {
                if ($$tref =~ /\G([^",\r\n]++)/gc) { $field .= $1; next }
                if ($$tref =~ /\G"/gc) {
                    # a quoted field, by index() from quote to quote ("" is one quote; an unclosed one runs to the end)
                    my $p = pos($$tref);
                    while (1) {
                        my $q = index($$tref, '"', $p);
                        if ($q < 0) { $field .= substr($$tref, $p); pos($$tref) = length $$tref; last }
                        $field .= substr($$tref, $p, $q - $p);
                        if (substr($$tref, $q + 1, 1) eq '"') { $field .= '"'; $p = $q + 2; next }
                        pos($$tref) = $q + 1;
                        last;
                    }
                    next;
                }
                if ($$tref =~ /\G,/gc) { push @row, $field; $field = ''; next }
                $$tref =~ /\G(?:\r\n|\r|\n)/gc;
                push @row, $field;
                last;
            }
            return \@row if grep { length } @row;
            return [] if $o{yield};
        }
    };
}
sub is_google_csv ($text) { my $head = csv_rows(\$text)->(); return $head && (grep { /^(?:E-mail 1 - Value|Phone 1 - Value|Given Name|First Name|Group Membership|Labels)$/ } @$head) ? 1 : 0 }
my %G_EMAIL = (home => 'home', work => 'work');
my %G_TEL = (mobile => 'cell', home => 'home', work => 'work', main => 'main', 'home fax' => 'fax', 'work fax' => 'fax', fax => 'fax', pager => 'pager');
sub _gtype ($label, $map) { my $l = lc _trim($label) =~ s/^\*\s*//r; return $map->{$l} // 'other' }
sub from_google_csv ($text) {
    my ($head, @rows) = parse_csv($text);
    return () unless $head;
    my @h = map { _trim($_) } @$head;
    return grep { defined } map { google_csv_card(\@h, $_) } @rows;
}
# one row of Google's CSV as a card, the header's names trimmed; undef for a row with no name, email or phone
sub google_csv_card ($hdr, $r) {
    my @h = @$hdr;
    {
        # a cell a spreadsheet export guarded against a formula (' in front of = + - @: Hearth::Util::csv_cell) loses the '; the
        # note and a street keep their line breaks (Hearth's own export round-trips them)
        my %raw = map { $h[$_] => (($r->[$_] // '') =~ s/^'(?=[=+\-\@\t])//r) } grep { length $h[$_] } 0 .. $#h;
        my %f = map { $_ => _trim($raw{$_}) } keys %raw;
        my $get = sub (@names) { for (@names) { return $f{$_} if defined $f{$_} && length $f{$_} } return '' };
        my $lines = sub ($name) { return _trim_lines($raw{$name}) };
        my %n = (given => $get->('Given Name', 'First Name'), additional => $get->('Additional Name', 'Middle Name'), family => $get->('Family Name', 'Last Name'), prefix => $get->('Name Prefix'), suffix => $get->('Name Suffix'));
        my $fn = $get->('Name') || join(' ', grep { length } @n{qw(prefix given additional family suffix)});
        my $key = join "\x1f", @$r; utf8::encode($key);
        my $uid = $get->('UID');      # Hearth's export writes the card's own UID last: imported again, the same cards
        my $card = __PACKAGE__->new(uid => (length $uid ? $uid : "hearth-" . substr(sha1_hex($key), 0, 32)));
        $card->set_fn($fn);
        $card->set_n(%n);
        $card->set_nickname($get->('Nickname'));
        $card->set_org($get->('Organization 1 - Name', 'Organization Name'), grep { length } $get->('Organization 1 - Department', 'Organization Department'));
        $card->set_title($get->('Organization 1 - Title', 'Organization Title'));
        my $b = $get->('Birthday');
        $card->set_bday($b =~ /^(\d{4})-(\d\d)-(\d\d)$/ ? $b : $b =~ /^--?(\d\d)-(\d\d)$/ ? "--$1-$2" : $b =~ /^(\d{1,2})\/(\d{1,2})\/(\d{4})$/ ? sprintf('%04d-%02d-%02d', $3, $1, $2) : '');
        $card->set_note($lines->('Notes'));
        my (@em, @tel, @adr, @url);
        for my $i (1 .. 20) {
            # Google marks the primary one with a * in front of its type ("* Home")
            my $v = $get->("E-mail $i - Value"); my $l = $get->("E-mail $i - Type", "E-mail $i - Label");
            push @em, { value => $v, type => _gtype($l, \%G_EMAIL), pref => ($l =~ /^\*/ ? 1 : 0) } if length $v;
            $v = $get->("Phone $i - Value"); $l = $get->("Phone $i - Type", "Phone $i - Label");
            push @tel, { value => $v, type => _gtype($l, \%G_TEL), pref => ($l =~ /^\*/ ? 1 : 0) } if length $v;
            $v = $get->("Website $i - Value"); push @url, { value => $v, type => _gtype($get->("Website $i - Type", "Website $i - Label"), \%G_EMAIL), pref => 0 } if length $v;
            my %a = (street => $lines->("Address $i - Street"), city => $get->("Address $i - City"), pobox => $get->("Address $i - PO Box"), region => $get->("Address $i - Region"), code => $get->("Address $i - Postal Code"), country => $get->("Address $i - Country"), ext => $get->("Address $i - Extended Address"));
            if (!grep { length } values %a) { my $t = $get->("Address $i - Formatted"); $a{street} = $t if length $t }
            push @adr, { %a, type => _gtype($get->("Address $i - Type", "Address $i - Label"), \%G_EMAIL) } if grep { length } values %a;
        }
        $card->set_emails(\@em); $card->set_tels(\@tel); $card->set_adrs(\@adr); $card->set_urls(\@url);
        # a label that names no kind ("Büro": a custom label in Google's CSV, or a phone's item1.X-ABLabel as Hearth's export
        # writes it) stays the entry's label: an itemN group with its X-ABLabel, the way a phone writes one
        my $item = 0;
        for my $set ([ 'EMAIL', 'E-mail', \%G_EMAIL ], [ 'TEL', 'Phone', \%G_TEL ]) {
            my ($name, $col, $map) = @$set;
            my @p = grep { $_->{name} eq $name } @{ $card->{props} };
            my $k = 0;
            for my $i (1 .. 20) {
                next unless length $get->("$col $i - Value");
                my $p = $p[ $k++ ] or last;
                my $l = _trim($get->("$col $i - Type", "$col $i - Label")) =~ s/^\*\s*//r;
                next if !length $l || exists $map->{ lc $l } || lc $l eq 'other';
                $p->{group} = 'item' . ++$item;
                push @{ $card->{props} }, { group => $p->{group}, name => 'X-ABLABEL', params => {}, value => escape($l) };
            }
        }
        my @labels = map { s/^\*\s*//r } grep { length } map { _trim($_) } split /\s*:::\s*/, $get->('Group Membership', 'Labels');
        @labels = map { lc $_ eq 'starred' ? 'Starred' : $_ } grep { lc $_ ne 'mycontacts' } @labels;
        $card->set_categories(\@labels);
        return undef unless length $card->display_name || @em || @tel;
        $card->touch;
        return $card;
    }
}

1;
