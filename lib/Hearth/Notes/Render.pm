package Hearth::Notes::Render;
use v5.36;
use Exporter 'import';
use Hearth::Markdown qw(markdown escape_html);
use Hearth::Notes::Wikitext qw(wikitext);
use Hearth::Notes::Clean qw(clean_html text_to_html);
our @EXPORT_OK = qw(render_note clean_format excerpt FORMATS);

# A note's body as the browser gets it, by format. markdown is Hearth::Markdown
# (escapes everything, needs no gate); wiki and html end in Hearth::Notes::Clean,
# the one gate for typed HTML; text is escaped in a <pre>. The resolver answers
# the [[Title]] links of markdown and wiki bodies (Hearth::Markdown explains it).
#
#   use Hearth::Notes::Render qw(render_note clean_format excerpt);
#   my $html = render_note($note->{format}, $note->{body}, $resolver);

use constant FORMATS => qw(markdown text html wiki);
my %FORMAT = map { $_ => 1 } FORMATS;
my %ALIAS = (md => 'markdown', txt => 'text', plain => 'text', htm => 'html', wikitext => 'wiki', mediawiki => 'wiki');

sub render_note ($format, $body, $resolver = undef) {
    $format = clean_format($format) // 'markdown';
    $body //= '';
    return markdown($body, resolver => $resolver)             if $format eq 'markdown';
    return clean_html(wikitext($body, resolver => $resolver)) if $format eq 'wiki';
    return clean_html($body)                                  if $format eq 'html';
    return text_to_html($body);
}

# the canonical format name for what was typed or imported (md, txt, htm ... too), or undef
sub clean_format ($f) {
    return undef unless defined $f && length $f;
    $f = lc($f) =~ s/^\s+|\s+$//gr;
    $f = $ALIAS{$f} // $f;
    return $FORMAT{$f} ? $f : undef;
}

# the first words of a body as plain text, for a list row (the markup of its format taken off)
sub excerpt ($format, $body, $max = 160) {
    my $t = $body // '';
    $format = clean_format($format) // 'markdown';
    if ($format eq 'html') { $t = Mojo::DOM->new(clean_html($t) =~ s{<}{ <}gr)->all_text }
    elsif ($format eq 'wiki') {
        1 while $t =~ s/\{\{[^{}]*\}\}//g;
        $t =~ s{<(script|style)\b[^>]*>.*?</\1\s*>}{ }gis;     # what Clean drops whole, the excerpt drops too
        $t =~ s/<[^>]+>//g;
        $t =~ s/^\s*=+\s*|\s*=+\s*$//mg;
        $t =~ s/'{2,}//g;
        $t =~ s/^[*#;:]+\s*//mg;
        $t =~ s/\[\[(?:[^\]|]*\|)?([^\]]*)\]\]/$1/g;
        $t =~ s/\[\S+\s+([^\]]*)\]/$1/g;
    }
    elsif ($format eq 'markdown') {
        $t =~ s/```.*?(?:```|\z)/ /gs;
        $t =~ s/^\s*#+\s*//mg;
        $t =~ s/\[\[(?:[^\]|]*\|)?([^\]]*)\]\]/$1/g;
        $t =~ s/!?\[([^\]]*)\]\([^)]*\)/$1/g;
        $t =~ s/[*_`>~]//g;
    }
    $t =~ s/\s+/ /g;
    $t =~ s/^\s+|\s+$//g;
    return length($t) > $max ? substr($t, 0, $max - 3) . '...' : $t;
}

1;
