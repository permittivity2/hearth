package Hearth::Notes::Clean;
use v5.36;
use Exporter 'import';
use Mojo::DOM;
our @EXPORT_OK = qw(clean_html text_to_html safe_url);

# The gate between HTML a person typed (an `html` note, the tags a `wiki` note
# may carry) and the browser: an ALLOWLIST on Mojo::DOM. A tag not listed is
# stripped with its text kept; the active ones (script, style, iframe, object,
# form, svg, math ...) go with everything inside them; an attribute stays only
# when the tag may have that one and its value passes; a URL must be http,
# https, mailto, a fragment or a path on this site. No style, no id, no event
# handler, no data: URL, no class but the code language and the note-link ones.
# Comments, processing instructions and CDATA are dropped. t/60-notes-render.t
# holds the list of things that must never come through.
#
#   use Hearth::Notes::Clean qw(clean_html text_to_html);
#   my $safe = clean_html($typed);        # an html note's body for the page
#   my $pre  = text_to_html($typed);      # a text note: escaped, in a <pre>, bare URLs made links

my %KEEP = map { $_ => 1 } qw(
    a abbr address article aside b blockquote br caption cite code dd del details dfn div dl dt em
    figcaption figure footer h1 h2 h3 h4 h5 h6 header hr i img input ins kbd li main mark nav ol p pre q
    s samp section small span strong sub summary sup table tbody td tfoot th thead time tr u ul var wbr
);
# gone with their content: nothing inside them is text a reader meant to see
my %DROP = map { $_ => 1 } qw(
    script style iframe object embed noscript template svg math head title meta link base form button
    select textarea option optgroup canvas audio video source track frame frameset applet xmp plaintext
    listing noembed noframes dialog slot portal
);
# what each tag may carry, and the rule its value must pass
my %ATTR = (
    a          => { href => 'url', title => 'text', class => 'wikiclass' },
    span       => { class => 'wikiclass' },
    img        => { src => 'imgurl', alt => 'text', title => 'text', width => 'int', height => 'int' },
    td         => { colspan => 'int', rowspan => 'int', align => 'align' },
    th         => { colspan => 'int', rowspan => 'int', align => 'align', scope => 'scope' },
    ol         => { start => 'int', reversed => 'flag' },
    li         => { value => 'int' },
    time       => { datetime => 'text' },
    abbr       => { title => 'text' },
    dfn        => { title => 'text' },
    blockquote => { cite => 'url' },
    q          => { cite => 'url' },
    details    => { open => 'flag' },
    code       => { class => 'codelang' },
    input      => { type => 'checkbox', checked => 'flag', disabled => 'flag' },
);
my %GLOBAL = (title => 'text', lang => 'lang', dir => 'dir');

sub clean_html ($html) {
    my $dom = Mojo::DOM->new($html // '');
    _walk($dom);
    return $dom->to_string;
}

sub _walk ($node) {
    for my $n (@{ $node->child_nodes }) {
        my $type = $n->type;
        if ($type eq 'tag') {
            my $tag = lc $n->tag;
            if ($DROP{$tag}) { $n->remove; next }
            unless ($KEEP{$tag}) { _walk($n); $n->strip; next }
            if ($tag eq 'input') {
                # only a task box: a checkbox that cannot be changed
                unless (lc($n->attr('type') // '') eq 'checkbox') { $n->remove; next }
                $n->attr(disabled => undef);
            }
            _attrs($n, $tag);
            _walk($n);
        }
        elsif ($type eq 'text') { next }
        else { $n->remove }    # comment, cdata, pi, doctype, raw
    }
    return;
}

sub _attrs ($n, $tag) {
    my $attrs = $n->attr;
    for my $name (keys %$attrs) {
        my $l = lc $name;
        my $rule = $ATTR{$tag}{$l} // $GLOBAL{$l};
        my $val = $attrs->{$name};
        if ($rule && _ok($rule, $val) && !($l =~ /^on/ || $l eq 'style' || $l eq 'id')) {
            next if $name eq $l;
            $attrs->{$l} = $val;
        }
        delete $attrs->{$name};
    }
    $attrs->{rel} = 'noopener noreferrer' if $tag eq 'a' && defined $attrs->{href} && $attrs->{href} =~ /^\s*(?:https?|mailto):/i;
    $attrs->{loading} = 'lazy' if $tag eq 'img';
    return;
}

sub _ok ($rule, $v) {
    return 1 if $rule eq 'flag';                                   # presence is the value
    return 0 unless defined $v;
    return length($v) <= 2000 if $rule eq 'text';
    return safe_url($v) if $rule eq 'url';
    return ($v =~ s/[\x00-\x20\x7f-\x9f]//gr) =~ /^https?:/i ? 1 : 0 if $rule eq 'imgurl';
    return $v =~ /^\d{1,5}$/ ? 1 : 0 if $rule eq 'int';
    return $v =~ /^(?:left|center|right|justify|char)$/i ? 1 : 0 if $rule eq 'align';
    return $v =~ /^(?:row|col|rowgroup|colgroup)$/i ? 1 : 0 if $rule eq 'scope';
    return $v =~ /^[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8})*$/ ? 1 : 0 if $rule eq 'lang';
    return $v =~ /^(?:ltr|rtl|auto)$/i ? 1 : 0 if $rule eq 'dir';
    return $v =~ /^language-[a-zA-Z0-9_+#.-]{1,30}$/ ? 1 : 0 if $rule eq 'codelang';
    return $v =~ /^wikilink(?: wikilink--missing)?$/ ? 1 : 0 if $rule eq 'wikiclass';    # a link between notes
    return lc($v) eq 'checkbox' ? 1 : 0 if $rule eq 'checkbox';
    return 0;
}

# a URL a note may point at: the web, mail, a place on the page, or a path on this site.
# Control characters and spaces are ignored for the test, so "java\tscript:" is read as what it is.
sub safe_url ($u) {
    return 0 unless defined $u;
    my $t = $u =~ s/[\x00-\x20\x7f-\x9f]//gr;
    return 0 unless length $t;
    return 1 if $t =~ /^#/;
    return 1 if $t =~ m{^/(?!/)};
    return 1 if $t =~ /^(?:https?|mailto):/i;
    return 0;
}

# a plain-text note: escaped, line breaks kept, bare URLs made links
sub text_to_html ($text) {
    $text //= '';
    $text =~ s/\r\n?/\n/g;
    my $out = '';
    for my $piece (split m{(https?://[^\s<]*[^\s<.,:;"'\)\]!?])}, $text) {
        if ($piece =~ m{^https?://}) { my $e = _esc($piece); $out .= qq{<a href="$e" rel="noopener noreferrer">$e</a>} }
        else { $out .= _esc($piece) }
    }
    return qq{<pre class="text">$out</pre>};
}

sub _esc ($s) { $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s =~ s/"/&quot;/g; return $s }

1;
