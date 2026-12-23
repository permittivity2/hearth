# Hearth::Markdown: the CommonMark subset the notes app renders, and the rule
# that matters more than any construct -- nothing of the source reaches the
# page as markup, and a link keeps its href only for http:, https: and mailto:.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Markdown qw(markdown escape_html);

sub md ($text, $want, $name) { is markdown($text), $want, $name }

# ---- blocks
md("# Title\n", "<h1>Title</h1>\n", 'ATX h1');
md("### Three ###\n", "<h3>Three</h3>\n", 'closing hashes come off');
md("###### Six\n####### seven\n", "<h6>Six</h6>\n<p>####### seven</p>\n", 'six levels at most');
md("#hashtag\n", "<p>#hashtag</p>\n", 'a heading needs a space after the marks');
md("# *em* in a heading\n", "<h1><em>em</em> in a heading</h1>\n", 'inline markup in headings');
md("one\ntwo\n\nthree\n", "<p>one\ntwo</p>\n<p>three</p>\n", 'paragraphs: a blank line apart, soft breaks kept');
md("  indented a bit\n   so is this\n", "<p>indented a bit\nso is this</p>\n", 'up to three spaces are nothing');
md("line one  \nline two\\\nline three\n", "<p>line one<br>\nline two<br>\nline three</p>\n", 'hard breaks: two spaces or a backslash');
md("trailing   \n", "<p>trailing</p>\n", 'spaces at the end of a paragraph are dropped');
md("---\n* * *\n___\n", "<hr>\n<hr>\n<hr>\n", 'horizontal rules');
md("para\n---\n", "<p>para</p>\n<hr>\n", 'a rule interrupts a paragraph (no setext headings here)');
md("> quoted\n> *line*\n\nafter\n", "<blockquote>\n<p>quoted\n<em>line</em></p>\n</blockquote>\n<p>after</p>\n", 'blockquote');
md("> # h\n> - a\n> - b\n", "<blockquote>\n<h1>h</h1>\n<ul>\n<li>a</li>\n<li>b</li>\n</ul>\n</blockquote>\n", 'blocks inside a quote');
md(">> twice\n", "<blockquote>\n<blockquote>\n<p>twice</p>\n</blockquote>\n</blockquote>\n", 'nested quotes');

# tables (GitHub's pipe tables)
md("| a | b |\n|---|---|\n| 1 | 2 |\n", "<table>\n<thead>\n<tr>\n<th>a</th>\n<th>b</th>\n</tr>\n</thead>\n<tbody>\n<tr>\n<td>1</td>\n<td>2</td>\n</tr>\n</tbody>\n</table>\n", 'a table');
md("a | b\n-|-\nc | d\n", "<table>\n<thead>\n<tr>\n<th>a</th>\n<th>b</th>\n</tr>\n</thead>\n<tbody>\n<tr>\n<td>c</td>\n<td>d</td>\n</tr>\n</tbody>\n</table>\n", 'the edge pipes are optional');
md("| a | b | c |\n|:--|:-:|--:|\n| 1 | 2 | 3 |\n", "<table>\n<thead>\n<tr>\n<th class=\"align-left\">a</th>\n<th class=\"align-center\">b</th>\n<th class=\"align-right\">c</th>\n</tr>\n</thead>\n<tbody>\n<tr>\n<td class=\"align-left\">1</td>\n<td class=\"align-center\">2</td>\n<td class=\"align-right\">3</td>\n</tr>\n</tbody>\n</table>\n", 'colons set the alignment');
md("| a | b |\n|---|---|\n| only\n| x | y | z |\n", "<table>\n<thead>\n<tr>\n<th>a</th>\n<th>b</th>\n</tr>\n</thead>\n<tbody>\n<tr>\n<td>only</td>\n<td></td>\n</tr>\n<tr>\n<td>x</td>\n<td>y</td>\n</tr>\n</tbody>\n</table>\n", 'a short row is padded, a long one cut to the header');
md("| a |\n|---|\n", "<table>\n<thead>\n<tr>\n<th>a</th>\n</tr>\n</thead>\n</table>\n", 'a header alone has no body');
md("| a | b |\n|---|\n| 1 | 2 |\n", "<p>| a | b |\n|---|\n| 1 | 2 |</p>\n", 'the dashes must match the header in cells, else no table');
md("a b\n---\n", "<p>a b</p>\n<hr>\n", 'no pipe in the first line: no table (and no setext heading)');
md("| `x\\|y` | *em* \\| <b> |\n|--:|--|\n", "<table>\n<thead>\n<tr>\n<th class=\"align-right\"><code>x|y</code></th>\n<th><em>em</em> | &lt;b&gt;</th>\n</tr>\n</thead>\n</table>\n", 'cells: inline markup, escaped pipes (in code too), HTML escaped');
md("| a |\n|---|\n| 1 |\n\n| 2 |\n", "<table>\n<thead>\n<tr>\n<th>a</th>\n</tr>\n</thead>\n<tbody>\n<tr>\n<td>1</td>\n</tr>\n</tbody>\n</table>\n<p>| 2 |</p>\n", 'a blank line ends the table');
md("| a |\n|---|\n| 1 |\n# head\n", "<table>\n<thead>\n<tr>\n<th>a</th>\n</tr>\n</thead>\n<tbody>\n<tr>\n<td>1</td>\n</tr>\n</tbody>\n</table>\n<h1>head</h1>\n", 'another block ends the table');
md("text\nx | y\n-|-\n1|2\n", "<p>text</p>\n<table>\n<thead>\n<tr>\n<th>x</th>\n<th>y</th>\n</tr>\n</thead>\n<tbody>\n<tr>\n<td>1</td>\n<td>2</td>\n</tr>\n</tbody>\n</table>\n", 'a table may follow a paragraph line directly');
md("- item\n  | a |\n  |---|\n  | 1 |\n", "<ul>\n<li>item\n<table>\n<thead>\n<tr>\n<th>a</th>\n</tr>\n</thead>\n<tbody>\n<tr>\n<td>1</td>\n</tr>\n</tbody>\n</table></li>\n</ul>\n", 'a table inside a list item');
md("> | a |\n> |---|\n", "<blockquote>\n<table>\n<thead>\n<tr>\n<th>a</th>\n</tr>\n</thead>\n</table>\n</blockquote>\n", 'a table inside a quote');
md("| [x](javascript:alert(1)) | <script>s</script> |\n|---|---|\n", "<table>\n<thead>\n<tr>\n<th>[x](javascript:alert(1))</th>\n<th>&lt;script&gt;s&lt;/script&gt;</th>\n</tr>\n</thead>\n</table>\n", 'a cell is as safe as a paragraph');

# code
md("    code <x>\n    more\n\nafter\n", "<pre><code>code &lt;x&gt;\nmore\n</code></pre>\n<p>after</p>\n", 'indented code, escaped');
md("para\n    not code\n", "<p>para\nnot code</p>\n", 'indentation does not interrupt a paragraph');
md("```\nraw <b>&amp;</b>\n**not em**\n```\n", "<pre><code>raw &lt;b&gt;&amp;amp;&lt;/b&gt;\n**not em**\n</code></pre>\n", 'fenced code: escaped, no inline markup');
md("``` perl extra\nmy \$x;\n```\n", "<pre><code class=\"language-perl\">my \$x;\n</code></pre>\n", 'the first word of the info string is the language');
md("```<script>\nx\n```\n", "<pre><code>x\n</code></pre>\n", 'an info string that is not a word gives no class');
md("~~~\ntilde\n~~~~\n", "<pre><code>tilde\n</code></pre>\n", 'tilde fences, a longer closing fence');
md("````\n```\ninner\n```\n````\n", "<pre><code>```\ninner\n```\n</code></pre>\n", 'a shorter fence inside is content');
md("```\nunterminated\n", "<pre><code>unterminated\n</code></pre>\n", 'an unterminated fence runs to the end');
md("```\n```\n", "<pre><code></code></pre>\n", 'an empty fenced block');
md("  ```\n  indented fence\n   by two\n  ```\n", "<pre><code>indented fence\n by two\n</code></pre>\n", 'the fence indentation comes off the content');
md("``` a`b\nx\n", "<p>``` a`b\nx</p>\n", 'a backtick fence may not have backticks in its info string');

# lists
md("- a\n- b\n- c\n", "<ul>\n<li>a</li>\n<li>b</li>\n<li>c</li>\n</ul>\n", 'tight bullet list');
md("* a\n+ b\n", "<ul>\n<li>a</li>\n<li>b</li>\n</ul>\n", 'any bullet');
md("1. a\n2. b\n", "<ol>\n<li>a</li>\n<li>b</li>\n</ol>\n", 'ordered');
md("3) a\n4) b\n", "<ol start=\"3\">\n<li>a</li>\n<li>b</li>\n</ol>\n", 'ordered from a number');
md("- a\n  - a1\n  - a2\n- b\n", "<ul>\n<li>a\n<ul>\n<li>a1</li>\n<li>a2</li>\n</ul>\n</li>\n<li>b</li>\n</ul>\n", 'one level of nesting');
md("1. a\n   - x\n2. b\n", "<ol>\n<li>a\n<ul>\n<li>x</li>\n</ul>\n</li>\n<li>b</li>\n</ol>\n", 'a bullet list inside an ordered item');
md("- a\n\n- b\n", "<ul>\n<li>\n<p>a</p>\n</li>\n<li>\n<p>b</p>\n</li>\n</ul>\n", 'a blank line between items makes the list loose');
md("- a\n  wrapped\n- b\n", "<ul>\n<li>a\nwrapped</li>\n<li>b</li>\n</ul>\n", 'a continuation line');
md("- a\nlazy\n- b\n", "<ul>\n<li>a\nlazy</li>\n<li>b</li>\n</ul>\n", 'a lazy continuation line');
md("- a\n\n  second para\n- b\n", "<ul>\n<li>\n<p>a</p>\n<p>second para</p>\n</li>\n<li>\n<p>b</p>\n</li>\n</ul>\n", 'two paragraphs in an item');
md("- a\n- b\n\n1. c\n", "<ul>\n<li>a</li>\n<li>b</li>\n</ul>\n<ol>\n<li>c</li>\n</ol>\n", 'a different kind of list is a new list, and the first stays tight');
md("para\n- a\n- b\n", "<p>para</p>\n<ul>\n<li>a</li>\n<li>b</li>\n</ul>\n", 'a bullet interrupts a paragraph');
md("in 2024\n3. not a list\n", "<p>in 2024\n3. not a list</p>\n", 'only 1. starts an ordered list mid-paragraph');
md("-not a list\n", "<p>-not a list</p>\n", 'a marker needs a space');
md("- **bold** item with `code`\n", "<ul>\n<li><strong>bold</strong> item with <code>code</code></li>\n</ul>\n", 'inline markup in items');
md("-\n- b\n", "<ul>\n<li></li>\n<li>b</li>\n</ul>\n", 'an empty item');
md("1.  a\n\n        code\n", "<ol>\n<li>\n<p>a</p>\n<pre><code>code\n</code></pre>\n</li>\n</ol>\n", 'indented code in an item');
md("- a\n\n\n- b\n\n", "<ul>\n<li>\n<p>a</p>\n</li>\n<li>\n<p>b</p>\n</li>\n</ul>\n", 'blank lines at the end are nothing');
md("* * *\n- item\n", "<hr>\n<ul>\n<li>item</li>\n</ul>\n", 'a rule beats a list of stars');
{   # very deep nesting stops being a list
    my $deep = join '', map { ('  ' x $_) . "- l$_\n" } 0 .. 10;
    my $html = markdown($deep);
    is scalar(() = $html =~ /<ul>/g), 8, 'eight levels of lists, then text';
    like $html, qr/- l8/, 'the deeper markers are text';
}

# ---- inline
md("*em* and _em_\n", "<p><em>em</em> and <em>em</em></p>\n", 'emphasis');
md("**strong** and __strong__\n", "<p><strong>strong</strong> and <strong>strong</strong></p>\n", 'strong');
md("***both***\n", "<p><strong><em>both</em></strong></p>\n", 'both');
md("a * b * c and 2*3*4\n", "<p>a * b * c and 2<em>3</em>4</p>\n", 'a star between spaces is a star');
md("snake_case_name and __init__\n", "<p>snake_case_name and <strong>init</strong></p>\n", 'underscores inside a word are not emphasis');
md("`code <b>&amp;</b>` and `` a ` b `` and ` `` `\n", "<p><code>code &lt;b&gt;&amp;amp;&lt;/b&gt;</code> and <code>a ` b</code> and <code>``</code></p>\n", 'code spans: escaped, backticks inside, one space trimmed');
md("`*not em*` and `[not](https://a.link)`\n", "<p><code>*not em*</code> and <code>[not](https://a.link)</code></p>\n", 'nothing is parsed inside a code span');
md("\\*not em\\* \\# not a heading \\`not code\\`\n", "<p>*not em* # not a heading `not code`</p>\n", 'backslash escapes');
md("\\# escaped heading\n", "<p># escaped heading</p>\n", 'an escaped hash is not a heading (inline only, so the paragraph stays)');
md("a\\b and C:\\path\n", "<p>a\\b and C:\\path</p>\n", 'a backslash before a letter stays');
md("[text](https://example.com/a?b=1&c=2)\n", "<p><a href=\"https://example.com/a?b=1&amp;c=2\">text</a></p>\n", 'a link, href escaped');
md("[*em* text](http://x.test/ \"the title\")\n", "<p><a href=\"http://x.test/\" title=\"the title\"><em>em</em> text</a></p>\n", 'link text is inline, a title');
md("[mail](mailto:ann\@home.test)\n", "<p><a href=\"mailto:ann\@home.test\">mail</a></p>\n", 'mailto links');
md("[angle](<https://x.test/a b>)\n", "<p><a href=\"https://x.test/a b\">angle</a></p>\n", 'a destination in angle brackets');
md("[HTTPS](HTTPS://X.TEST)\n", "<p><a href=\"HTTPS://X.TEST\">HTTPS</a></p>\n", 'the scheme check ignores case');
md("<https://auto.test/x?y=1>\n", "<p><a href=\"https://auto.test/x?y=1\">https://auto.test/x?y=1</a></p>\n", 'an autolink');
md("<ann\@home.test>\n", "<p><a href=\"mailto:ann\@home.test\">ann\@home.test</a></p>\n", 'an address in angle brackets');
md("see https://bare.test/path(1)/x, and http://b.test.\n", "<p>see <a href=\"https://bare.test/path(1)/x\">https://bare.test/path(1)/x</a>, and <a href=\"http://b.test\">http://b.test</a>.</p>\n", 'bare URLs: trailing punctuation stays text, a balanced parenthesis stays in');
md("(see https://bare.test/x)\n", "<p>(see <a href=\"https://bare.test/x\">https://bare.test/x</a>)</p>\n", 'an unbalanced parenthesis stays out');
md("xhttps://not.test/ and a/https://not.test\n", "<p>xhttps://not.test/ and a/https://not.test</p>\n", 'a URL glued to a word is text');
md("[not a link]\n[nor](this one\n", "<p>[not a link]\n[nor](this one</p>\n", 'brackets without a destination are text');
md("*em across\nlines*\n", "<p><em>em across\nlines</em></p>\n", 'emphasis across a soft break');
md("*[link](https://a.test/)*\n", "<p><em><a href=\"https://a.test/\">link</a></em></p>\n", 'emphasis around a link');
md("a <b> c\n", "<p>a &lt;b&gt; c</p>\n", 'angle brackets that are not autolinks are text');
md("AT&T and &amp; and &lt;b&gt; and &#x27;\n", "<p>AT&amp;T and &amp;amp; and &amp;lt;b&amp;gt; and &amp;#x27;</p>\n", 'entities in the source are shown as typed, never decoded');
md("\"quotes\" and 'single'\n", "<p>&quot;quotes&quot; and &#39;single&#39;</p>\n", 'quotes escaped');

# ---- safety: raw HTML never passes, dangerous URLs become text
md("<script>alert(1)</script>\n", "<p>&lt;script&gt;alert(1)&lt;/script&gt;</p>\n", 'a script tag is text');
md("<img src=x onerror=alert(1)>\n", "<p>&lt;img src=x onerror=alert(1)&gt;</p>\n", 'an img with a handler is text');
md("# <b>bold</b> heading\n", "<h1>&lt;b&gt;bold&lt;/b&gt; heading</h1>\n", 'HTML in a heading is text');
md("- <li>x</li>\n", "<ul>\n<li>&lt;li&gt;x&lt;/li&gt;</li>\n</ul>\n", 'HTML in a list item is text');
md("> <iframe src=x></iframe>\n", "<blockquote>\n<p>&lt;iframe src=x&gt;&lt;/iframe&gt;</p>\n</blockquote>\n", 'HTML in a quote is text');
md("<div>\nblock\n</div>\n", "<p>&lt;div&gt;\nblock\n&lt;/div&gt;</p>\n", 'an HTML block is a paragraph of text');
md("<!-- comment -->\n", "<p>&lt;!-- comment --&gt;</p>\n", 'a comment is text');
md("[click](javascript:alert(1))\n", "<p>[click](javascript:alert(1))</p>\n", 'a javascript: link is text');
md("[click](JavaScript:alert(1))\n", "<p>[click](JavaScript:alert(1))</p>\n", 'in any case');
md("[click](data:text/html;base64,PHNjcmlwdD4=)\n", "<p>[click](data:text/html;base64,PHNjcmlwdD4=)</p>\n", 'a data: link is text');
md("[click](vbscript:x) [rel](/n/1) [frag](#x) [ftp](ftp://x.test/) [none]()\n", "<p>[click](vbscript:x) [rel](/n/1) [frag](#x) [ftp](ftp://x.test/) [none]()</p>\n", 'only http, https and mailto keep their href');
md("[x](java\\script:alert(1))\n", "<p>[x](java\\script:alert(1))</p>\n", 'a backslash in the scheme does not help: text, as typed');
md("[x](https://a.test/\"x)\n", "<p><a href=\"https://a.test/&quot;x\">x</a></p>\n", 'a quote in the URL is escaped in the attribute');
{
    my $html = markdown("[x](https://a.test/\" onclick=\"alert(1))\n");
    unlike $html, qr/onclick=\"/, 'a URL that tries to close the attribute cannot';
    like $html, qr/^<p>\[x\]\(<a href="https:\/\/a\.test\/">https:\/\/a\.test\/<\/a>&quot; onclick=&quot;alert\(1\)\)<\/p>$/m, 'it is text (the URL in it an autolink)';
}
md("[x](https://a.test/ \"t <b> 'q'\")\n", "<p><a href=\"https://a.test/\" title=\"t &lt;b&gt; &#39;q&#39;\">x</a></p>\n", 'the title is escaped');
unlike markdown("[x](https://a.test/ \"t\\\" onmouseover=\\\"alert(1)\")\n"), qr/onmouseover=\"/, 'a title that tries to close the attribute cannot';
md("[<b>x</b>](https://a.test/)\n", "<p><a href=\"https://a.test/\">&lt;b&gt;x&lt;/b&gt;</a></p>\n", 'HTML in link text is text');
md("<javascript:alert(1)>\n", "<p>&lt;javascript:alert(1)&gt;</p>\n", 'an autolink with a bad scheme is text');
md("![alt](https://a.test/x.png) ![alt](javascript:x)\n", "<p>![alt](https://a.test/x.png) ![alt](javascript:x)</p>\n", 'images are shown as what was typed');
md("`<script>` and `&lt;`\n", "<p><code>&lt;script&gt;</code> and <code>&amp;lt;</code></p>\n", 'entities and tags in code are escaped');
md("```html\n<script>alert('x')</script>\n```\n", "<pre><code class=\"language-html\">&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;\n</code></pre>\n", 'HTML in a fenced block is escaped');
md("a\x00b\x07c\x1Bd\n", "<p>abcd</p>\n", 'control characters are dropped');
md("\x001\x00 placeholder-looking text\n", "<p>1 placeholder-looking text</p>\n", 'the placeholder marker cannot be injected');
{
    my $html = markdown("<a href=\"https://ok.test\">ok</a>\n");
    like $html, qr/^<p>&lt;a href=&quot;/, 'a hand-written anchor is text';
    unlike $html, qr/<a href="https:\/\/ok\.test">ok</, 'and not the anchor that was written (the URL in it is autolinked, nothing more)';
}
{
    my $text = join '', map { "line $_ with <b>$_</b> and *em*\n\n" } 1 .. 200;
    my $html = markdown($text);
    unlike $html, qr/<b>/, 'no <b> from the source survives in a long document';
    is scalar(() = $html =~ /<em>/g), 200, 'every *em* rendered';
    is scalar(() = $html =~ /&lt;b&gt;/g), 200, 'every <b> escaped';
}
{   # every output tag is one of ours
    my $text = "# H <x>\n\n> q <y>\n\n- a <z>\n\n1. b\n\n```\n<w>\n```\n\n    <v>\n\n**s** *e* `c` [l](https://l.test) <https://a.test> ---\n\n---\n";
    my %ok = map { $_ => 1 } qw(h1 h2 h3 h4 h5 h6 p em strong code pre blockquote ul ol li a hr br);
    my @tags = markdown($text) =~ m{<(/?[a-z0-9]+)}g;
    my @bad = grep { !$ok{ s{^/}{}r } } @tags;
    is_deeply \@bad, [], 'only known tags in the output';
}


# ---- [[links]] between notes, through a resolver (without one they are text, as typed)
{
    my $r = sub ($t) { $t eq 'Plan' ? { href => '/n/5' } : $t eq 'Tip' ? { href => '/n/6', title => 'a tip' } : { href => "/new?title=$t", missing => 1 } };
    is markdown("See [[Plan]] and [[Plan|the *plan*]]x.\n", resolver => $r), qq{<p>See <a class="wikilink" href="/n/5">Plan</a> and <a class="wikilink" href="/n/5">the <em>plan</em></a>x.</p>\n}, 'a link per [[Title]], shown-as text rendered inline';
    is markdown("[[Nope]]\n", resolver => $r), qq{<p><a class="wikilink wikilink--missing" href="/new?title=Nope" title="No note has this title yet: make it">Nope</a></p>\n}, 'a missing title offers to make the note';
    is markdown("[[Tip]]\n", resolver => $r), qq{<p><a class="wikilink" href="/n/6" title="a tip">Tip</a></p>\n}, 'a title attribute when the resolver gives one';
    is markdown("[[  a  b  ]]\n", resolver => sub ($t) { { href => "/t/$t" } }), qq{<p><a class="wikilink" href="/t/a b">  a  b  </a></p>\n}, 'the lookup key has its spaces squeezed, the shown text is as typed';
    is markdown("[[Plan]]\n"), "<p>[[Plan]]</p>\n", 'no resolver: text';
    is markdown("[[Plan]]\n", resolver => sub { undef }), qq{<p><span class="wikilink">Plan</span></p>\n}, 'a resolver that knows nothing: a plain span (the public page)';
    is markdown("`[[Plan]]` and [[|x]] and [[]] and [[a\nb]]\n", resolver => $r), qq{<p><code>[[Plan]]</code> and [[|x]] and [[]] and [[a\nb]]</p>\n}, 'not in code, not empty, not across lines';
    is markdown("[[<b>x</b>|<i>y</i>]]\n", resolver => sub ($t) { { href => "/t/$t" } }), qq{<p><a class="wikilink" href="/t/&lt;b&gt;x&lt;/b&gt;">&lt;i&gt;y&lt;/i&gt;</a></p>\n}, 'HTML in a link is text, in the href escaped';
    is markdown("- [[Plan]]\n\n> [[Plan]]\n\n# [[Plan]]\n", resolver => $r), qq{<ul>\n<li><a class="wikilink" href="/n/5">Plan</a></li>\n</ul>\n<blockquote>\n<p><a class="wikilink" href="/n/5">Plan</a></p>\n</blockquote>\n<h1><a class="wikilink" href="/n/5">Plan</a></h1>\n}, 'in lists, quotes and headings';
    is markdown("[[Plan]](https://x.test/)\n", resolver => $r), qq{<p><a class="wikilink" href="/n/5">Plan</a>(<a href="https://x.test/">https://x.test/</a>)</p>\n}, 'a [[link]] is not the text of a markdown link';
}

# ---- odds and ends
md("", "", 'empty');
md("\n\n", "", 'blank');
md("plain", "<p>plain</p>\n", 'no final newline');
md("crlf\r\nlines\r\n", "<p>crlf\nlines</p>\n", 'CRLF');
md("\t- tab item\n", "<pre><code>- tab item\n</code></pre>\n", 'a leading tab is four columns: indented code');
md("- a\n\t- nested by a tab\n", "<ul>\n<li>a\n<ul>\n<li>nested by a tab</li>\n</ul>\n</li>\n</ul>\n", 'a tab indents a nested item');
is escape_html(q{<&>"'}), '&lt;&amp;&gt;&quot;&#39;', 'escape_html';
is escape_html(undef), '', 'escape_html(undef)';
md("x" x 5000 . "\n", '<p>' . ('x' x 5000) . "</p>\n", 'a long line');
{
    my $t0 = time;
    my $html = markdown(('` ' x 20000) . "\n" . ('**' x 20000) . "\n" . ('[a](' x 5000) . "\n");
    ok time - $t0 < 10, 'pathological delimiters finish in reasonable time';
    like $html, qr/^<p>/, 'and render as text';
}

done_testing;
