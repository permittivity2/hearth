# The notes' renderers beside Markdown: Hearth::Notes::Clean (the one gate for typed HTML:
# what stays, what goes, what must never come through), Hearth::Notes::Wikitext (the
# MediaWiki subset) and Hearth::Notes::Render (a body by its format; the [[links]]).
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
plan skip_all => 'Mojolicious is not installed (apt install libmojolicious-perl)' unless eval { require Mojo::DOM; 1 };
use Hearth::Notes::Clean qw(clean_html text_to_html safe_url);
use Hearth::Notes::Wikitext qw(wikitext);
use Hearth::Notes::Render qw(render_note clean_format excerpt);

# ---- Clean: the allowlist
is clean_html('<p>a <b>b</b> <em>e</em> <code class="language-perl">c</code></p>'), '<p>a <b>b</b> <em>e</em> <code class="language-perl">c</code></p>', 'plain markup stays';
is clean_html('<p onclick="x()" style="color:red" id="p1" data-x="1">a</p>'), '<p>a</p>', 'handlers, style, id and data attributes go';
is clean_html('<p>a<script>alert(1)</script>b<style>p{}</style>c</p>'), '<p>abc</p>', 'script and style go with their content';
is clean_html('<div>x<iframe src="https://x"></iframe><object data="x"></object><embed src="x"><form action="x"><input type="text"><button>b</button></form></div>'), '<div>x</div>', 'iframe, object, embed, form and its controls go';
is clean_html('<svg onload="x"><script>alert(1)</script></svg><math><mi>x</mi></math>after'), 'after', 'svg and math go whole';
is clean_html('<custom-tag>kept text</custom-tag><blink>b</blink>'), 'kept textb', 'an unknown tag is stripped, its text kept';
is clean_html('<!-- a comment --><p>x</p><![CDATA[y]]><?php z ?>'), '<p>x</p>', 'comments, CDATA and processing instructions go';
is clean_html('<a href="https://x.test/p?a=1&amp;b=2" title="t">l</a>'), '<a href="https://x.test/p?a=1&amp;b=2" rel="noopener noreferrer" title="t">l</a>', 'a web link keeps href and title and gets rel';
is clean_html('<a href="mailto:a@x.test">m</a> <a href="#top">f</a> <a href="/n/5">here</a>'), '<a href="mailto:a@x.test" rel="noopener noreferrer">m</a> <a href="#top">f</a> <a href="/n/5">here</a>', 'mailto, a fragment and a path on this site are fine';
is clean_html('<a href="javascript:alert(1)">j</a>'), '<a>j</a>', 'javascript: goes';
is clean_html(qq{<a href="java\tscript:alert(1)">j</a> <a href=" JAVASCRIPT:x">k</a> <a href="data:text/html,x">d</a> <a href="//evil.test/">e</a> <a href="vbscript:x">v</a>}), '<a>j</a> <a>k</a> <a>d</a> <a>e</a> <a>v</a>', 'nor with a tab, in caps, data:, protocol-relative or vbscript';
is clean_html('<img src="https://x.test/i.png" alt="a" width="10" height="20" onerror="x">'), '<img alt="a" height="20" loading="lazy" src="https://x.test/i.png" width="10">', 'a web image: src, alt, size; lazy; no handler';
is clean_html('<img src="data:image/png;base64,AAAA"> <img src="/local.png"> <img src="javascript:x">'), '<img loading="lazy"> <img loading="lazy"> <img loading="lazy">', 'an image needs an http(s) source';
is clean_html('<td colspan="2" rowspan="x" align="center" style="x">c</td>'), '<td align="center" colspan="2">c</td>', 'table attributes by rule';
is clean_html('<ol start="3" reversed><li value="7">x</li></ol>'), '<ol reversed start="3"><li value="7">x</li></ol>', 'list attributes';
is clean_html('<input type="checkbox" checked onclick="x"> <input type="text" value="x"> <input type="checkbox">'), '<input checked disabled type="checkbox">  <input disabled type="checkbox">', 'a task box stays, disabled; any other input goes';
is clean_html('<span class="wikilink wikilink--missing">w</span> <span class="x">y</span> <a class="wikilink" href="/n/1">l</a> <a class="btn" href="/n/1">m</a>'), '<span class="wikilink wikilink--missing">w</span> <span>y</span> <a class="wikilink" href="/n/1">l</a> <a href="/n/1">m</a>', 'only the note-link classes stay';
is clean_html('<p lang="en" dir="rtl" title="t">x</p> <p lang="<x>" dir="up">y</p>'), '<p dir="rtl" lang="en" title="t">x</p> <p>y</p>', 'global attributes by rule';
is clean_html('<P ONCLICK="x">upper</P>'), '<p>upper</p>', 'case does not matter';
is clean_html('<details open><summary>s</summary>d</details><abbr title="t">a</abbr><time datetime="2025-01-01">t</time>'), '<details open><summary>s</summary>d</details><abbr title="t">a</abbr><time datetime="2025-01-01">t</time>', 'details, abbr, time';
is clean_html(''), '', 'empty'; is clean_html(undef), '', 'undef';
is clean_html('plain & <text>'), 'plain &amp; ', 'text is escaped on the way out (an unknown empty tag goes)';
like clean_html('<a href="https://x.test/" title="' . ('t' x 2001) . '">l</a>'), qr/^<a href="https:\/\/x\.test\/" rel="noopener noreferrer">l<\/a>$/, 'an attribute value that is too long goes';
{   # what must never come through, in any wrapping
    my @never = ('<script>alert(1)</script>', '<img src=x onerror=alert(1)>', '<svg><script>alert(1)</script></svg>', '<a href="javascript:alert(1)">x</a>', '<iframe srcdoc="<script>alert(1)</script>"></iframe>',
                 '<math><mtext><script>alert(1)</script></mtext></math>', '<style>@import "x"</style>', '<base href="https://evil.test/">', '<meta http-equiv="refresh" content="0;url=x">', '<form><button formaction="javascript:alert(1)">x</button></form>',
                 '<p onmouseover="alert(1)">x</p>', '<a href="&#106;avascript:alert(1)">x</a>', '<div style="background:url(javascript:alert(1))">x</div>', '<object data="data:text/html,x"></object>', '<link rel="stylesheet" href="x">');
    for my $bad (@never) {
        my $out = clean_html("<p>before</p>$bad<p>after</p>");
        unlike $out, qr/script|javascript|onerror|onmouseover|formaction|srcdoc|style=|<base|<meta|<link|<object|<iframe|<svg|<math/i, "never: $bad";
        like $out, qr/^<p>before<\/p>.*<p>after<\/p>$/s, 'the rest of the page stays';
    }
}
ok safe_url('https://x.test/'), 'safe_url: https'; ok safe_url('HTTP://x.test/'), 'http, any case'; ok safe_url('mailto:a@x.test'), 'mailto'; ok safe_url('#frag'), 'a fragment'; ok safe_url('/n/1'), 'a path';
ok !safe_url('javascript:x'), 'not javascript'; ok !safe_url("java\nscript:x"), 'not with a newline'; ok !safe_url('//x.test/'), 'not protocol-relative'; ok !safe_url('ftp://x'), 'not ftp'; ok !safe_url(''), 'not empty'; ok !safe_url(undef), 'not undef'; ok !safe_url('n/1'), 'not a relative path';

# ---- text: escaped in a <pre>, URLs linked
is text_to_html("a <b> & \"q\"\nline two https://x.test/p, and http://y.test/q."), qq{<pre class="text">a &lt;b&gt; &amp; &quot;q&quot;\nline two <a href="https://x.test/p" rel="noopener noreferrer">https://x.test/p</a>, and <a href="http://y.test/q" rel="noopener noreferrer">http://y.test/q</a>.</pre>}, 'text: escaped, line breaks kept, bare URLs linked without their trailing punctuation';
is text_to_html("crlf\r\nx"), qq{<pre class="text">crlf\nx</pre>}, 'CRLF normalised';
is text_to_html('<script>alert(1)</script>'), qq{<pre class="text">&lt;script&gt;alert(1)&lt;/script&gt;</pre>}, 'a script is text';

# ---- Wikitext: the subset
sub wt ($text, $want, $name) { is wikitext($text), $want, $name }
wt("== Head ==\n", '<h2>Head</h2>', 'a heading');
wt("= One =\n====== Six ======\n", "<h1>One</h1>\n<h6>Six</h6>", 'levels');
wt("para one\nstill one\n\npara two\n", "<p>para one\nstill one</p>\n<p>para two</p>", 'paragraphs: single newlines join');
wt("'''bold''' ''em'' '''''both'''''\n", '<p><strong>bold</strong> <em>em</em> <strong><em>both</em></strong></p>', 'emphasis by quotes');
wt("* a\n* b\n** b1\n*** b11\n* c\n", '<ul><li>a</li><li>b<ul><li>b1<ul><li>b11</li></ul></li></ul></li><li>c</li></ul>', 'bullets nested by repeating the marker');
wt("# one\n# two\n", '<ol><li>one</li><li>two</li></ol>', 'numbered');
wt("; term : def\n; t2\n: d2\n: indented\n", '<dl><dt>term</dt><dd>def</dd><dt>t2</dt><dd>d2</dd><dd>indented</dd></dl>', 'definition lists, and : as an indent');
wt("----\n", '<hr>', 'a rule');
wt("{|\n|+ Caption\n! h1 !! h2\n|-\n| a || b\n|-\n| style=\"x\" | c\n| d\n|}\n", "<table>\n<caption>Caption</caption>\n<tr><th>h1</th><th>h2</th></tr>\n<tr><td>a</td><td>b</td></tr>\n<tr><td>c</td><td>d</td></tr>\n</table>", 'a table: caption, header cells, rows, an attribute part dropped');
wt(" pre line\n two\n", "<pre>pre line\ntwo\n</pre>", 'leading-space lines are preformatted');
wt("<pre>kept <b>as is</b>\n</pre>\n", '<pre>kept &lt;b&gt;as is&lt;/b&gt;\n</pre>' =~ s/\\n/\n/gr, '<pre> is verbatim, escaped');
wt("<nowiki>'''not bold''' [[not a link]]</nowiki>\n", "'''not bold''' [[not a link]]", 'nowiki is verbatim (a line that is only nowiki is a block of its own)');
wt("say <nowiki>''x''</nowiki> here\n", "<p>say ''x'' here</p>", 'nowiki inside a paragraph');
wt("[https://x.test/ the site] and [https://y.test/] and bare https://z.test/p.\n", '<p><a href="https://x.test/">the site</a> and <a href="https://y.test/">https://y.test/</a> and bare <a href="https://z.test/p">https://z.test/p</a>.</p>', 'external links and bare URLs');
wt("text {{template|x}} __TOC__ ~~~~ <ref>r</ref> <!-- c -->\n", '<p>text</p>', 'templates, magic words, signatures, refs and comments are dropped');
wt("<div class=\"x\">typed <b>html</b></div>\n", '<div class="x">typed <b>html</b></div>', 'typed HTML passes through (Clean is the gate after this)');
wt("a <script>alert(1)</script> b\n", '<p>a <script>alert(1)</script> b</p>', 'this module alone is NOT safe: the script passes here');
wt("[[File:x.png]] [[Category:Y]] text\n", '<p>  text</p>', 'file and category links are dropped');
wt("&amp; &lt; &#39; & <\n", '<p>&amp; &lt; &#39; &amp; &lt;</p>', 'entities stay, bare characters are escaped');
wt("", '', 'empty'); wt("\n\n", '', 'blank');
{   # [[links]] through a resolver, as Markdown has them
    my $r = sub ($t) { $t eq 'Plan' ? { href => '/n/5' } : { href => "/new?title=$t", missing => 1 } };
    is wikitext("[[Plan]] [[plan|shown]]s [[Nope]] [[ Plan ]]", resolver => $r), '<p><a class="wikilink" href="/n/5">Plan</a> <a class="wikilink wikilink--missing" href="/new?title=plan" title="No note has this title yet: make it">showns</a> <a class="wikilink wikilink--missing" href="/new?title=Nope" title="No note has this title yet: make it">Nope</a> <a class="wikilink" href="/n/5"> Plan </a></p>', 'links: found, shown-as with trailing letters, missing; spaces squeezed for the lookup';
    is wikitext("[[Plan]]"), '<p><span class="wikilink">Plan</span></p>', 'no resolver: a plain span';
    is wikitext("[[A &amp; B]]", resolver => sub ($t) { { href => "/t/$t" } }), '<p><a class="wikilink" href="/t/A &amp; B">A &amp; B</a></p>', 'the lookup key has its entities undone';
}

# ---- Render: by format, through the gate
my $r = sub ($t) { $t eq 'Plan' ? { href => '/n/5' } : undef };
is render_note('markdown', "# H\n[[Plan]] <b>x</b>", $r), "<h1>H</h1>\n<p><a class=\"wikilink\" href=\"/n/5\">Plan</a> &lt;b&gt;x&lt;/b&gt;</p>\n", 'markdown: Hearth::Markdown, with the links';
is render_note('wiki', "== H ==\n[[Plan]] <b onclick=\"x\">x</b><script>alert(1)</script>", $r), "<h2>H</h2>\n<p><a class=\"wikilink\" href=\"/n/5\">Plan</a> <b>x</b></p>", 'wiki: rendered, then cleaned';
is render_note('html', '<p>x</p><script>alert(1)</script>'), '<p>x</p>', 'html: cleaned';
is render_note('text', 'a <b>'), '<pre class="text">a &lt;b&gt;</pre>', 'text: escaped';
is render_note(undef, '*x*'), "<p><em>x</em></p>\n", 'no format: markdown'; is render_note('bogus', '*x*'), "<p><em>x</em></p>\n", 'an unknown format: markdown';
is render_note('html', '[[Plan]]', $r), '[[Plan]]', 'no [[links]] in html notes (text as typed)';
is_deeply [ map { clean_format($_) } qw(markdown MARKDOWN md text txt plain html htm wiki wikitext mediawiki), ' Text ' ], [ ('markdown') x 3, ('text') x 3, ('html') x 2, ('wiki') x 3, 'text' ], 'clean_format: the names and their aliases';
is clean_format('rtf'), undef, 'not a format'; is clean_format(''), undef, 'empty'; is clean_format(undef), undef, 'undef';
is excerpt('html', '<h1>Head</h1><p>para <b>x</b><script>alert(1)</script></p>'), 'Head para x', 'excerpt: html as text';
is excerpt('wiki', "== H ==\n'''b''' [[Plan|p]] [https://x.test/ ext] {{t}}\n* item"), 'H b p ext item', 'wiki markup off';
is excerpt('markdown', "# H\n**b** [[Plan]] [l](https://x) `c`\n```\ncode\n```"), 'H b Plan l c', 'markdown markup off';
is excerpt('text', "  plain\n\ttext  "), 'plain text', 'text: whitespace squeezed';
is excerpt('text', 'x' x 200, 20), ('x' x 17) . '...', 'cut to the length';

done_testing;
