package Hearth::Markdown;
use v5.36;
use Exporter 'import';
our @EXPORT_OK = qw(markdown escape_html wikilink_html);

# A small, strictly safe Markdown renderer for the notes app: a CommonMark
# subset -- ATX headings, paragraphs, *em* / **strong**, `code`, fenced and
# indented code blocks, ordered and unordered lists (nested), blockquotes,
# horizontal rules, pipe tables (GitHub's: a header row, a row of dashes with
# optional colons for the alignment, rows until a blank line or another block;
# it may follow a paragraph line directly), <autolinks>, bare
# http(s) URLs, [text](url) links, hard line breaks (two spaces or a backslash
# before the newline), backslash escapes.
#
# Nothing of the source reaches the page as markup: every character is
# HTML-escaped as it is emitted (raw HTML in a note shows as the text that was
# typed; `&amp;` stays `&amp;` on the screen), and a link keeps its href only
# when the URL is http:, https: or mailto: -- a javascript: or data: link, or
# an image, is rendered as the text that was written. Not supported, on
# purpose: raw HTML, setext headings, reference links, entities.
# Debian's Text::Markdown passes raw HTML through, which is why this exists.
#
#   use Hearth::Markdown qw(markdown);
#   my $html = markdown($text);
#   my $html = markdown($text, resolver => sub ($title) { ... });   # with [[Title]] links between notes
#
# Links between notes: `[[Title]]` and `[[Title|shown as]]` are looked up through
# the caller's resolver, which answers { href => '/n/5' } for a note that exists,
# { href => '/new?title=...', missing => 1 } for one that does not (the page
# offers to make it), or undef for a plain span (a public page, where nothing
# of the owner's is reachable). Without a resolver `[[Title]]` is text, as
# typed. The same markup is written by Hearth::Notes::Wikitext through
# wikilink_html(), so the two formats link alike.

my $DEPTH = 8;        # lists and quotes nest this deep at most; deeper markers are text
my $SPAN  = 4000;     # a code span or an emphasis closes within this many characters (keeps the scan linear)
our $RESOLVER;        # the [[Title]] resolver of the rendering under way (local to markdown())

sub escape_html ($s) {
    $s //= '';
    $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s =~ s/"/&quot;/g; $s =~ s/'/&#39;/g;
    return $s;
}

sub markdown ($text, %o) {
    $text //= '';
    $text =~ s/\r\n?/\n/g;
    $text =~ s/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]//g;     # control characters never render; \x00 is the placeholder marker below
    my @lines = split /\n/, $text;
    s/^(\t+)/' ' x (4 * length $1)/e for @lines;       # tabs in the indentation count as four columns
    local $RESOLVER = $o{resolver};
    return _blocks(\@lines, 0, 0);
}

# a link between notes as HTML, for this module and the wiki renderer: $title is the title as
# typed (the lookup key, its spaces squeezed), $shown the HTML to show (rendered or escaped by
# the caller already), $resolver as described above
sub wikilink_html ($title, $shown, $resolver) {
    my $key = $title =~ s/\s+/ /gr =~ s/^ | $//gr;
    my $r = ref $resolver eq 'CODE' && length $key ? $resolver->($key) : undef;
    return '<span class="wikilink">' . $shown . '</span>' unless ref $r eq 'HASH' && defined $r->{href} && length $r->{href};
    return '<a class="wikilink wikilink--missing" href="' . escape_html($r->{href}) . '" title="' . escape_html($r->{title} // 'No note has this title yet: make it') . '">' . $shown . '</a>' if $r->{missing};
    return '<a class="wikilink" href="' . escape_html($r->{href}) . '"' . (defined $r->{title} ? ' title="' . escape_html($r->{title}) . '"' : '') . '>' . $shown . '</a>';
}

# ---- blocks -------------------------------------------------------------------------------

my $HR     = qr/^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$/;
my $ATX    = qr/^ {0,3}(#{1,6})(?:[ \t]+(.*?))?[ \t]*$/;
my $FENCE  = qr/^( {0,3})(`{3,}|~{3,})[ \t]*(.*)$/;
my $ITEM   = qr/^( {0,3})([-*+]|\d{1,9}[.)])(?:( {1,4})(?=\S)|( +)|$)(.*)$/;
my $QUOTE  = qr/^ {0,3}>/;
my $BLANK  = qr/^[ \t]*$/;
my $INDENT = qr/^ {4}/;
my $DELIM  = qr/^ {0,3}\|?[ \t]*:?-+:?[ \t]*(?:\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*$/;    # a table's second row: dashes, colons for the alignment

# a fence line: (indent, fence, info string), or nothing (a backtick fence's info may not hold a backtick)
sub _fence ($l) {
    my ($ind, $fence, $info) = $l =~ $FENCE or return ();
    return () if $fence =~ /^`/ && $info =~ /`/;
    return (length $ind, $fence, $info);
}

# does this line open a block that interrupts a paragraph?
sub _starts_block ($l, $depth) {
    return 1 if $l =~ $HR || $l =~ $ATX || $l =~ $QUOTE || _fence($l);
    return 0 unless $depth < $DEPTH && $l =~ $ITEM;
    my ($marker, $rest) = ($2, $5);
    return length($rest) && !($marker =~ /^\d/ && $marker !~ /^1[.)]$/) ? 1 : 0;    # only `1.` opens an ordered list mid-paragraph
}

# $tight: inside a tight list item, a paragraph is bare text (no <p>)
sub _blocks ($lines, $depth, $tight) {
    my $out = '';
    my $i = 0;
    my $n = @$lines;
    while ($i < $n) {
        my $l = $lines->[$i];
        if ($l =~ $BLANK) { $i++; next }
        # fenced code: until a fence of the same kind at least as long, or the end
        if (my ($ind, $fence, $info) = _fence($l)) {
            my ($char, $len) = (substr($fence, 0, 1), length $fence);
            my $close = qr/^ {0,3}\Q$char\E{$len,}[ \t]*$/;
            my @code;
            $i++;
            while ($i < $n && $lines->[$i] !~ $close) { push @code, $lines->[$i] =~ s/^ {0,$ind}//r; $i++ }     # the fence's indentation comes off the content
            $i++;    # the closing fence
            ($info) = split ' ', $info; $info //= '';
            my $class = $info =~ /^[A-Za-z0-9_+.#-]{1,40}$/ ? ' class="language-' . escape_html($info) . '"' : '';
            $out .= "<pre><code$class>" . escape_html(join "\n", @code) . (@code ? "\n" : '') . "</code></pre>\n";
            next;
        }
        if ($l =~ $ATX) {
            my ($level, $txt) = (length $1, $2 // '');
            $txt =~ s/(?:^|[ \t]+)#+$//;       # an optional closing sequence
            $txt =~ s/^\s+|\s+$//g;
            $out .= "<h$level>" . _inline($txt) . "</h$level>\n";
            $i++; next;
        }
        if ($l =~ $HR) { $out .= "<hr>\n"; $i++; next }
        if ($depth < $DEPTH && $l =~ $QUOTE) {
            my @q;
            while ($i < $n && $lines->[$i] =~ $QUOTE) { push @q, $lines->[$i] =~ s/^ {0,3}> ?//r; $i++ }
            $out .= "<blockquote>\n" . _blocks(\@q, $depth + 1, 0) . "</blockquote>\n";
            next;
        }
        if ($depth < $DEPTH && $l =~ $ITEM) { $out .= _list($lines, \$i, $depth); next }
        if (my ($head, $align) = _table_head($lines, $i)) {
            my @rows;
            $i += 2;
            while ($i < $n && $lines->[$i] !~ $BLANK && !_starts_block($lines->[$i], $depth)) { push @rows, _cells($lines->[$i]); $i++ }
            $out .= _table($head, $align, \@rows);
            next;
        }
        if ($l =~ $INDENT) {
            my @code;
            while ($i < $n && ($lines->[$i] =~ $INDENT || $lines->[$i] =~ $BLANK)) { push @code, $lines->[$i] =~ s/^ {4}//r; $i++ }
            pop @code while @code && $code[-1] =~ $BLANK;     # blank lines between the code and what follows are not code
            $out .= "<pre><code>" . escape_html(join "\n", @code) . "\n</code></pre>\n";
            next;
        }
        # a paragraph: up to a blank line or a line that opens another block
        my @p = ($l); $i++;
        # (a table may begin on the line after a paragraph line, as on GitHub)
        while ($i < $n && $lines->[$i] !~ $BLANK && !_starts_block($lines->[$i], $depth) && !_table_head($lines, $i)) { push @p, $lines->[$i]; $i++ }
        $p[-1] =~ s/\s+$//;
        my $html = _inline(join "\n", map { s/^\s+//r } @p);
        $out .= $tight ? "$html\n" : "<p>$html</p>\n";
    }
    return $out;
}

# ---- tables -------------------------------------------------------------------------------

# a row's cells: an unescaped | separates them, one at either edge is the edge, a \| is a pipe
sub _cells ($l) {
    $l =~ s/^ {0,3}//; $l =~ s/[ \t]+$//;
    $l =~ s/^\|//; $l =~ s/(?<!\\)\|$//;
    return [ map { s/^[ \t]+|[ \t]+$//gr =~ s/\\\|/|/gr } split /(?<!\\)\|/, $l, -1 ];
}

# is a table starting at $i? the header row holds a pipe and the next row is dashes with the same
# number of cells; returns (header cells, alignments) or nothing
sub _table_head ($lines, $i) {
    return () unless $i + 1 < @$lines && $lines->[$i] =~ /(?<!\\)\|/ && $lines->[$i + 1] =~ $DELIM && $lines->[$i] !~ $BLANK;
    my ($head, $delim) = (_cells($lines->[$i]), _cells($lines->[$i + 1]));
    return () unless @$head == @$delim;
    my @align = map { /^:-+:$/ ? 'center' : /^-+:$/ ? 'right' : /^:-+$/ ? 'left' : '' } @$delim;
    return ($head, \@align);
}

# the header's width rules: a short row is padded with empty cells, a long one is cut
sub _table ($head, $align, $rows) {
    my $cell = sub ($tag, $j, $text) { my $a = $align->[$j] ? qq{ class="align-$align->[$j]"} : ''; return "<$tag$a>" . _inline($text) . "</$tag>" };
    my $row = sub ($tag, $cells) { return "<tr>\n" . join('', map { $cell->($tag, $_, $cells->[$_] // '') . "\n" } 0 .. $#$head) . "</tr>\n" };
    my $html = "<table>\n<thead>\n" . $row->('th', $head) . "</thead>\n";
    $html .= "<tbody>\n" . join('', map { $row->('td', $_) } @$rows) . "</tbody>\n" if @$rows;
    return $html . "</table>\n";
}

# a list starting at $$i: every item's content (the lines indented to its text) parsed
# as blocks of its own, which is where nested lists come from
sub _list ($lines, $i, $depth) {
    my $n = @$lines;
    my ($ordered, $start, $loose, @items);
    while ($$i < $n && $lines->[$$i] =~ $ITEM) {
        my ($ind, $marker, $gap, $wide, $rest) = ($1, $2, $3, $4, $5);
        my $is_ordered = $marker =~ /^\d/ ? 1 : 0;
        last if @items && $is_ordered != $ordered;    # a bullet after numbers (or the reverse) is a new list
        unless (@items) { $ordered = $is_ordered; ($start) = $marker =~ /^(\d+)/ if $ordered }
        # the content starts after the marker and 1-4 spaces; 5+ spaces or an empty line: one space (the rest is code / nothing)
        my $w = length($ind) + length($marker) + (defined $gap ? length $gap : 1);
        $rest = (' ' x (length($wide) - 1)) . $rest if defined $wide && length $rest;
        my @content = ($rest);
        $$i++;
        my $blank_run = 0;
        while ($$i < $n) {
            my $c = $lines->[$$i];
            if ($c =~ $BLANK) { push @content, ''; $blank_run++; $$i++; next }
            if ($c =~ /^ {$w}/) { $c =~ s/^ {$w}//; $loose = 1 if $blank_run; push @content, $c; $blank_run = 0; $$i++; next }
            last if $blank_run;                                         # a blank line, then something less indented: the item is over
            last if $c =~ $ITEM || _starts_block($c, $depth + 1);
            push @content, $c; $$i++;                                   # a lazy continuation line of the paragraph
        }
        pop @content while @content > 1 && $content[-1] eq '';
        $loose = 1 if $blank_run && $$i < $n && $lines->[$$i] =~ $ITEM && ($2 =~ /^\d/ ? 1 : 0) == $ordered;     # a blank line between items of this list
        push @items, \@content;
    }
    my $tag = $ordered ? 'ol' : 'ul';
    my $attr = $ordered && $start != 1 ? qq{ start="$start"} : '';
    my $out = "<$tag$attr>\n";
    for my $c (@items) {
        my $html = _blocks($c, $depth + 1, !$loose);
        $html =~ s/\n\z//;
        # a tight item that is one paragraph closes on the same line; one with blocks in it does not
        $out .= $loose ? "<li>\n$html\n</li>\n" : $html =~ /^<(?:h[1-6]|pre|blockquote|ul|ol|hr)\b/m ? "<li>$html\n</li>\n" : "<li>$html</li>\n";
    }
    return $out . "</$tag>\n";
}

# ---- inline -------------------------------------------------------------------------------

# One pass over the raw text lifts out what must not be touched by the emphasis step
# (code spans, links, backslash escapes) as finished HTML behind placeholders; the
# rest is escaped, then *em* / **strong** and hard breaks are marked, then the
# placeholders go back. The source never meets the page unescaped.
my $URL_SCHEME = qr/^(?:https?|mailto):/i;
my $LINK_TEXT  = qr/((?:[^\[\]\\]|\\.|\[[^\[\]]*\])*)/;
my $LINK_DEST  = qr/\s*(?:<([^<>\n]*)>|([^\s()<>]*(?:\([^\s()]*\)[^\s()<>]*)*))(?:\s+("[^"]*"|'[^']*'))?\s*/;

sub _inline ($text) {
    my @ph;
    my $keep = sub ($html) { push @ph, $html; return "\x00" . $#ph . "\x00" };
    $text =~ s{
        \\([[:punct:]])                                            # a backslash escape
      | (?<!`)(`+)(?!`)(.{1,$SPAN}?)(?<!`)\2(?!`)                   # a code span
      | <((?:https?|mailto):[^\s<>]*)>                              # an autolink
      | <([A-Za-z0-9._%+-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+)>   # <address>
      | \[\[([^\[\]|\n]+?)(?:\|([^\[\]\n]*?))?\]\]                  # [[Title]] / [[Title|shown as]]: a link between notes
      | !\[$LINK_TEXT\]\($LINK_DEST\)                                # an image: shown as what was typed
      | \[$LINK_TEXT\]\($LINK_DEST\)                                 # a link
      | (?<![\w/@.-])(https?://[^\s<>]+)                            # a bare URL
    }{
        my ($esc, $code, $auto, $addr, $wtitle, $wshown, $img, $ltext, $langle, $lplain, $ltitle, $bare) = ($1, $3, $4, $5, $6, $7, $8, $12, $13, $14, $15, $16);
        my $all = $&;
        defined $esc   ? $keep->(escape_html($esc))
      : defined $code  ? $keep->('<code>' . escape_html(_trim_code($code)) . '</code>')
      : defined $auto  ? $keep->(_link($auto, escape_html($auto)))
      : defined $addr  ? $keep->(_link("mailto:$addr", escape_html($addr)))
      : defined $wtitle ? $keep->($RESOLVER ? wikilink_html($wtitle, _inline(defined $wshown && $wshown =~ /\S/ ? $wshown : $wtitle), $RESOLVER) : escape_html($all))
      : defined $img   ? $keep->(escape_html($all))
      : defined $ltext ? $keep->(_link(_dest($langle, $lplain), _inline($ltext), $ltitle) // escape_html($all))
      : $keep->(_bare($bare))
    }gexs;
    $text = escape_html($text);
    $text =~ s/\*\*\*(?=\S)(.{1,$SPAN}?)(?<=\S)\*\*\*/<strong><em>$1<\/em><\/strong>/gs;
    $text =~ s/\*\*(?=\S)(.{1,$SPAN}?)(?<=\S)\*\*/<strong>$1<\/strong>/gs;
    $text =~ s/(?<![A-Za-z0-9_])__(?=\S)(.{1,$SPAN}?)(?<=\S)__(?![A-Za-z0-9_])/<strong>$1<\/strong>/gs;
    $text =~ s/\*(?=[^\s*])(.{1,$SPAN}?)(?<=[^\s*])\*/<em>$1<\/em>/gs;
    $text =~ s/(?<![A-Za-z0-9_])_(?=[^\s_])(.{1,$SPAN}?)(?<=[^\s_])_(?![A-Za-z0-9_])/<em>$1<\/em>/gs;
    $text =~ s/(?: {2,}|\\)\n/<br>\n/g;        # a hard line break
    $text =~ s/[ \t]+\n/\n/g;
    $text =~ s/\x00(\d+)\x00/$ph[$1]/g;
    return $text;
}

sub _trim_code ($c) {
    $c =~ s/\n/ /g;
    $c = substr $c, 1, -1 if $c =~ /^ .* $/ && $c =~ /\S/;    # one space each side comes off
    return $c;
}
sub _dest ($angle, $plain) { my $d = $angle // $plain // ''; $d =~ s/\\([[:punct:]])/$1/g; return $d }

# <a> when the scheme is one of ours; undef (the caller shows the text) otherwise
sub _link ($url, $html, $title = undef) {
    return undef unless $url =~ $URL_SCHEME;
    my $t = defined $title ? ' title="' . escape_html(substr($title, 1, -1) =~ s/\\([[:punct:]])/$1/gr) . '"' : '';
    return '<a href="' . escape_html($url) . "\"$t>$html</a>";
}
# a URL in running text: trailing punctuation belongs to the sentence, a closing
# parenthesis only when the URL did not open one
sub _bare ($url) {
    my $tail = '';
    while (1) {
        if ($url =~ s/([.,;:!?'"*_~])$//) { $tail = "$1$tail"; next }
        if ($url =~ /\)$/ && (() = $url =~ /\(/g) < (() = $url =~ /\)/g)) { $url =~ s/\)$//; $tail = ")$tail"; next }
        last;
    }
    return _link($url, escape_html($url)) . escape_html($tail);
}

1;
