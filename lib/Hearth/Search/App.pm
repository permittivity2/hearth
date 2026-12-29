package Hearth::Search::App;
use Mojo::Base 'Hearth::App', -signatures;
use Hearth;
use Hearth::Search::Sources;
use Hearth::Search::AI;
use Mojo::Util ();

# The search page: one box, every app the node runs, the signed-in account's
# own things -- asked live (Hearth::Search::Sources), nothing indexed or copied.
# Runs as hearth-search behind nginx (search.<base_domain>, a web site with
# auth); reads the session cookie itself and sends strangers to sign in.
#
#   GET  /healthz           {"ok":true,"hearthd":"0.40.0","db":"ok","sources":["notes","files","calendar","contacts","mail"]}
#   GET  /?q=words[&in=notes&in=files...][&from=YYYY-MM-DD][&to=YYYY-MM-DD]  the page; from/to: a date range
#                                          (a bad date is ignored, from after to is swapped; contacts have no date)
#   GET  /api/search?q=words[&in=...][&from=..&to=..]  the same as JSON, with the range echoed (cookie or Authorization: Bearer);
#                                          &ai=1 is Ask mode: `answer` { state, answer, cited, queries, sources } beside the results --
#                                          409 { consent_required, use: search, notice, sha } before the agreement, 503 with Ask off
#   GET  /?q=words&ask=1                   Ask mode (features.search.ai.enabled): the question goes to the AI
#                                          service -- after the person agreed to the notice -- which names the
#                                          sources and the words to search for; the sources are asked live as
#                                          always and the answer is shown above the results (docs/search.md)
#   POST /ai/consent                       agree to (granted=1, notice_sha256=<what the page showed>) or withdraw
#                                          from (granted=0) the notice; stored in search.ai_consent
#
# Which sources exist here comes from the config: notes when its table is in the
# database, files when the drive feature is enabled on this node (asked of the drive
# daemon over the loopback, as the person: it owns the folder), calendar and contacts when the calendar feature is
# here, mail when features.search.mail_host names the mail server (by default the mail feature's
# vip when it runs here): IMAP over TLS as the person, XOAUTH2 with a token minted for the signed-in
# session and deleted after the search (docs/search.md, "Mail").

has config_ttl => 60;      # which apps are here changes with `hearth enable`: look again every minute
sub fcfg ($self) { return $self->feature('search') }

# the sources for this request: built every time (the database handle is the checked one, the
# links into the other apps carry the request's scheme, the set of apps follows the config); a fake in tests
sub sources ($self, $scheme = 'https', @set) {
    if (@set) { $self->{sources} = $set[0]; return $self }
    return $self->{sources} if $self->{sources};
    my $bd = $self->base_domain;
    my %urls = map { $_->[0] => "$scheme://$_->[1].$bd" } grep { $self->on($_->[0]) } ([ notes => 'notes' ], [ drive => 'drive' ], [ calendar => 'calendar' ], [ contacts => 'contacts' ]);
    my $dbh = eval { $self->identity->dbh };
    my $notes_ok = $dbh && eval { my ($ok) = $dbh->selectrow_array("SELECT to_regclass('notes.notes') IS NOT NULL"); $ok };
    $urls{notes} //= "$scheme://notes.$bd" if $notes_ok;     # the notes app is somewhere in the suite whenever its table is: a hit links to it even from a node that does not run it
    my $drive = $self->on('drive');
    my $cal = $self->on('calendar');
    return Hearth::Search::Sources->new(
        dbh => ($notes_ok ? $dbh : undef), urls => \%urls,
        mail => Hearth::Search::Sources::mail_settings($self->hearth), store => ($dbh ? $self->identity : undef), redirect_uri => "https://search.$bd/",
        drive_url => ($drive ? ($drive->{listen} // 'http://127.0.0.1:8083') =~ s{/+$}{}r : undef),      # files: asked of the drive daemon as the person
        radicale => ($cal ? ($cal->{listen} // 'http://127.0.0.1:5232') =~ s{/+$}{}r : undef),
    );
}

# Ask mode: Hearth::Search::AI on the suite's AI service (Hearth::AI::Client) and the database's
# consent table; a test sets a fake with ->ai($fake). Built for each request: the config is current.
sub ai ($self, @set) {
    if (@set) { $self->{ai} = $set[0]; return $self }
    return $self->{ai} if $self->{ai};
    my $cfg = $self->fcfg->{ai};
    $cfg = {} unless ref $cfg eq 'HASH';
    my $client = eval { require Hearth::AI::Client; Hearth::AI::Client->new(cfg => $self->hearth) };
    my $on = Hearth::Search::AI->new(config => $cfg)->enabled;
    return Hearth::Search::AI->new(client => $client, config => $cfg, store => ($on ? Hearth::Search::AI::Store->new(dbh => $self->identity->dbh) : undef));
}

sub startup ($self) {
    $self->hearth_startup(__PACKAGE__);
    my $r = $self->routes;
    $r->get('/healthz')->to('main#healthz');
    my $me = $r->under('/')->to('main#signed_in');
    $me->get('/')->to('main#index');
    $me->get('/api/search')->to('main#api');
    $me->under('/')->to('main#same_origin')->post('/ai/consent')->to('main#ai_consent');
}

package Hearth::Search::App::Controller::Main;
use Mojo::Base 'Hearth::App::Controller', -signatures;
use Hearth;

my %LABEL = (notes => 'Notes', files => 'Files', calendar => 'Calendar', contacts => 'Contacts', mail => 'Mail');
my @ORDER = qw(notes files calendar contacts mail);

# " between A and B" for the results line
sub range_text ($r) {
    return $r->{from} && $r->{to} ? " between $r->{from} and $r->{to}" : $r->{from} ? " since $r->{from}" : $r->{to} ? " until $r->{to}" : '';
}

sub healthz ($c) { my @k = eval { $c->app->sources('https')->kinds }; return $c->health(1, sources => \@k) }

# the question, the sources asked, the answers (search => 0: only the question and the sources)
sub ask ($c, %o) {
    my $q = $c->param('q') // '';
    $q =~ s/\s+/ /g; $q =~ s/^\s+|\s+$//g;
    $q = substr($q, 0, 200) if length $q > 200;
    my $src = $c->app->sources($c->req->url->to_abs->scheme // 'https');
    my $range = Hearth::Search::Sources::parse_range($c->param('from'), $c->param('to'));
    $src->range({ %$range }) if $src->can('range');           # every source (and Ask mode, which calls `all`) is asked within it
    $c->stash(range => $range);
    # what the files should say about themselves (kind, camera, person, tag): the drive's index answers
    my %ff = map { my $v = $c->param($_); (defined $v && length $v) ? ($_ => $v) : () } qw(kind camera person tag);
    $src->file_filters({ %ff }) if $src->can('file_filters');
    $c->stash(ffilters => $src->can('file_filters') ? { %{ $src->file_filters } } : {});
    my @avail = $src->kinds;
    my %want = map { $_ => 1 } grep { $LABEL{$_} } @{ $c->every_param('in') };
    my @kinds = %want ? grep { $want{$_} } @avail : @avail;
    @kinds = grep { $_ eq 'files' } @avail if !length $q && %ff;       # filters alone ("photos with Ada") ask only the files
    my $results = ((length $q || %ff) && ($o{search} // 1)) ? $src->all($c->current, $q, @kinds) : {};
    return ($q, \@avail, \@kinds, $results, $src, $range);
}
sub index ($c) {
    my ($q, $avail, $kinds, $results, $src) = $c->ask(search => 0);
    my $me = $c->current;
    # Ask mode: nothing leaves the node unless the box is ticked, the person agreed, the cap allows
    my $ai = $c->app->ai;
    my $st = $ai->status($me->{account_id});
    my $asked = ($st->{enabled} && $c->param('ask') && length $q) ? 1 : 0;
    my $filtered = %{ $c->stash('ffilters') // {} } ? 1 : 0;
    my $answer;
    if ($asked) {
        $answer = $st->{configured} ? ($st->{consented} ? $ai->ask($me, $q, $src, @$kinds) : { state => 'not_consented' }) : { state => 'not_configured' };
        $c->app->log->warn("ask: $answer->{state}: $answer->{error}") if ($answer->{state} // '') eq 'error';
    }
    if ($answer && $answer->{results}) { $results = $answer->{results} }
    else { $results = (length $q || $filtered) ? $src->all($me, $q, @$kinds) : {} }
    my $total = 0; $total += $_->{total} for values %$results;
    $c->stash(q => $q, avail => $avail, kinds => $kinds, results => $results, total => $total, labels => \%LABEL, order => [ grep { exists $results->{$_} } @ORDER ], range => $c->stash('range'), range_text => range_text($c->stash('range')),
              ai => $st, answer => $answer, asked => $asked, notice => Hearth::Search::AI::notice_text(), notice_sha => Hearth::Search::AI::notice_sha256(), stale => ($c->param('ai_notice') // '') eq 'stale' ? 1 : 0);
    return $c->render('index');
}
# agree to the notice the page showed (its sha256 must be the current one), or withdraw
sub ai_consent ($c) {
    my $me = $c->current;
    my $ai = $c->app->ai;
    return $c->redirect_to('/') unless $ai->enabled;
    my $q = $c->param('q') // ''; $q = substr($q, 0, 200);
    my $go = sub ($ask) { return '/?' . join '&', grep { length } (length $q ? 'q=' . Mojo::Util::url_escape($q) : ''), ($ask ? 'ask=1' : '') };
    if ($c->param('granted')) {
        return $c->redirect_to('/?ai_notice=stale') unless lc($c->param('notice_sha256') // '') eq Hearth::Search::AI::notice_sha256();
        eval { $ai->store->agree($me->{account_id}, Hearth::Search::AI::consent_tag()) } or do { $c->app->log->error("ask: could not record consent: $@"); return $c->render(text => "Could not record your agreement.\n", status => 503) };
        return $c->redirect_to($go->(length $q ? 1 : 0));
    }
    eval { $ai->store->withdraw($me->{account_id}) };
    return $c->redirect_to($go->(0));
}
sub api ($c) {
    my $want_ai = ($c->param('ai') // '') =~ /^(?:1|true|yes|on)$/i ? 1 : 0;
    my ($q, $avail, $kinds, $results, $src, $range) = $c->ask(search => !$want_ai);
    return $c->render(json => { error => 'q is required' }, status => 400) unless length $q;
    # ai=1: Ask mode, as the page's box (docs/search.md "Ask over the API"): only with the account's agreement to the notice,
    # refused in a sentence that names it otherwise; the answer rides beside the results it relied on
    my $answer;
    if ($want_ai) {
        my $ai = $c->app->ai;
        my $me = $c->current;
        my $st = $ai->status($me->{account_id});
        return $c->render(json => { error => 'Ask (the search\'s AI) is off in this suite: features.search.ai.enabled is not set on the search nodes', ai => \0 }, status => 503) unless $st->{enabled};
        return $c->render(json => { error => 'Ask has no AI service to ask in this suite (the ai feature, or fleet.ai)', ai => \0 }, status => 503) unless $st->{configured};
        return $c->render(json => { error => 'Ask needs your agreement to the search\'s AI notice first: read it with ai-consents and agree with ai-consent-agree (use "search"), or on the search page', consent_required => \1, use => 'search',
                                    notice => Hearth::Search::AI::notice_text(), sha => Hearth::Search::AI::notice_sha256() }, status => 409) unless $st->{consented};
        $answer = $ai->ask($me, $q, $src, @$kinds);
        $c->app->log->warn("ask: $answer->{state}: " . ($answer->{error} // '')) if ($answer->{state} // '') eq 'error';
        $results = $answer->{results} ? $answer->{results} : $src->all($me, $q, @$kinds);
        $answer = { state => $answer->{state}, answer => $answer->{answer}, error => ($answer->{state} eq 'error' ? 'the AI did not answer' : undef),
                    cited => [ map { my %h = %$_; delete $h{snippet_html}; \%h } @{ $answer->{cited} // [] } ], queries => $answer->{queries}, sources => $answer->{kinds} };
    }
    # the flags as JSON booleans (the sources carry 0/1, which the pages test; a typed client wants true/false)
    for my $r (grep { ref $_ eq 'HASH' } values %{ $results // {} }) {
        $r->{$_} = $r->{$_} ? \1 : \0 for grep { exists $r->{$_} } qw(more truncated indexed needs_index);
        $_->{snippet_html} = $_->{snippet_html} ? \1 : \0 for grep { ref $_ eq 'HASH' && exists $_->{snippet_html} } @{ $r->{hits} // [] };
    }
    return $c->render(json => { q => $q, sources => $kinds, range => $range, results => $results, ($answer ? (answer => $answer) : ()) });
}

1;

package Hearth::Search::App;   # the templates below belong to the app class, not the controller

__DATA__

@@ layouts/search.html.ep
<!doctype html>
<html lang="en"><head><%= theme_head(title()) %>
<style>
.search-wrap{max-width:52rem}
form.q{display:flex;gap:var(--space-2);flex-wrap:wrap}form.q .form-input{flex:1 1 14rem;min-width:0;font-size:var(--app-md);padding:var(--space-3) var(--space-4)}
.in{display:flex;flex-wrap:wrap;gap:0 var(--space-4);width:100%;margin:var(--space-2) 0 var(--space-4);color:var(--text-secondary);font-size:var(--app-sm)}.in .check{min-height:40px}
.in .range{display:flex;flex-wrap:wrap;align-items:center;gap:var(--space-1) var(--space-2)}.in .range input{background:var(--black-tertiary);color:var(--text-primary);border:1px solid var(--border);border-radius:var(--radius-sm);padding:var(--space-1) var(--space-2);font:inherit;min-height:40px;max-width:100%;color-scheme:dark}
h2{margin:var(--space-6) 0 var(--space-2);padding-bottom:var(--space-1);border-bottom:1px solid var(--border)}h2 small{color:var(--text-muted);font-weight:var(--weight-normal);font-size:var(--app-sm)}
ul.hits{list-style:none}ul.hits li{padding:var(--space-3) 0;border-bottom:1px solid var(--border);overflow-wrap:anywhere}ul.hits li:last-child{border-bottom:none}
ul.hits .t a{color:var(--text-primary);font-weight:var(--weight-medium)}ul.hits .t a:hover{color:var(--silver-bright);text-decoration:underline}ul.hits .t small{color:var(--text-muted)}
ul.hits .s{color:var(--text-secondary);font-size:var(--app-sm)}ul.hits .s b{color:var(--silver-bright);background:var(--black-tertiary);font-weight:var(--weight-semibold);padding:0 2px;border-radius:var(--radius-sm)}
ul.hits .m{color:var(--text-muted);font-size:var(--app-xs)}
.ask-box{margin:var(--space-4) 0;padding:var(--space-4);border:1px solid var(--border);border-radius:var(--radius-md);background:var(--black-tertiary)}
.ask-box h2{margin:0 0 var(--space-2);border:none;padding:0}.ask-box p{margin:var(--space-2) 0}.ask-box .fine{color:var(--text-muted);font-size:var(--app-xs)}
.ask-box pre.notice{white-space:pre-wrap;font:inherit;font-size:var(--app-sm);color:var(--text-secondary);margin:var(--space-2) 0}
.ask-box ol.sources{margin:var(--space-2) 0 0 var(--space-5);font-size:var(--app-sm)}
form.inline{display:inline;margin:0}.linkbtn{background:none;border:none;color:var(--text-muted);cursor:pointer;text-decoration:underline;font:inherit;font-size:var(--app-xs);padding:0}
p.none{color:var(--text-secondary)}p.err{color:var(--error);font-size:var(--app-sm)}
.app__main .btn{min-height:40px}
</style></head><body class="app">
% my $me = current();
<%= theme_header app => 'Search', email => ($me ? $me->{email} // '' : ''), home => '/' %>
<div class="app__body"><main class="app__main"><div class="search-wrap">
<form class="q" method="get" action="/" role="search"><input class="form-input" type="search" name="q" placeholder="Notes, files, calendar, contacts, mail" value="<%= $q %>" autofocus aria-label="Search"><button type="submit" class="btn btn-primary">Search</button>
<div class="in">
% if ($ai->{enabled}) {
<label class="check"><input type="checkbox" name="ask" value="1"<%== $asked ? ' checked' : '' %>> <b>Ask</b> (an AI answers from what is found)</label>
% }
% for my $k (@$avail) {
<label class="check"><input type="checkbox" name="in" value="<%= $k %>"<%== (grep { $_ eq $k } @$kinds) ? ' checked' : '' %>> <%= $labels->{$k} %></label>
% }
<span class="range"><label>From <input type="date" name="from" value="<%= $range->{from} // '' %>"></label> <label>to <input type="date" name="to" value="<%= $range->{to} // '' %>"></label><% if (grep { $_ eq 'contacts' } @$avail) { %> <small>(not contacts)</small><% } %></span>
% if (grep { $_ eq 'files' } @$avail) {
% my $ff = stash('ffilters') // {};
<span class="range" aria-label="What the files are"><label>Files <select name="kind"><option value="">of any kind</option><% for my $o ([ image => 'photos' ], [ video => 'videos' ], [ audio => 'audio' ], [ pdf => 'PDFs' ], [ doc => 'documents' ], [ archive => 'zip files' ]) { %><option value="<%= $o->[0] %>"<%== ($ff->{kind} // '') eq $o->[0] ? ' selected' : '' %>><%= $o->[1] %></option><% } %></select></label> <label>camera <input type="text" name="camera" value="<%= $ff->{camera} // '' %>" size="10"></label> <label>person <input type="text" name="person" value="<%= $ff->{person} // '' %>" size="10"></label> <label>tag <input type="text" name="tag" value="<%= $ff->{tag} // '' %>" size="10"></label></span>
% }
</div></form>
<%= content %>
</div></main></div>
<%= theme_footer %>
</body></html>

@@ index.html.ep
% layout 'search', title => (length $q ? "$q" : 'Search');
% if ($stale) {
<p class="err">The notice changed while you were reading it. Read it again and agree to the new wording.</p>
% }
% if ($asked) {
%   my $s = $answer->{state} // '';
%   if ($s eq 'not_configured') {
<div class="ask-box ask-off"><p>Ask is not available: no AI service is set up for this suite. The search below works as always.</p></div>
%   } elsif ($s eq 'not_consented') {
<div class="ask-box ask-consent"><h2>Before Ask answers</h2>
<pre class="notice"><%= $notice %></pre>
<form method="post" action="/ai/consent"><input type="hidden" name="granted" value="1"><input type="hidden" name="notice_sha256" value="<%= $notice_sha %>"><input type="hidden" name="q" value="<%= $q %>"><button type="submit" class="btn btn-primary">Agree and ask</button></form>
<p class="fine">Nothing has been sent. The search below is the normal one.</p></div>
%   } elsif ($s eq 'capped') {
<div class="ask-box ask-capped"><p>You have used today's <%= $answer->{cap} %> Ask questions. The search below works as always; Ask is back tomorrow.</p></div>
%   } elsif ($s eq 'busy') {
<div class="ask-box ask-busy"><p>The AI service has reached its limit for today. The search below works as always.</p></div>
%   } elsif ($s eq 'off_topic') {
<div class="ask-box ask-off"><p>Ask answers questions about your own notes, files, calendar, contacts and mail. The search below is for your words as typed.</p></div>
%   } elsif ($s eq 'error' || $s eq 'disabled') {
<div class="ask-box ask-error"><p>Ask could not answer just now<%= $answer->{error} ? ': ' . $answer->{error} : '' %>. The search below works as always.</p></div>
%   } elsif ($s eq 'answered') {
<div class="ask-box ask-answer"><h2>Answer</h2>
<p class="answer"><%= length $answer->{answer} ? $answer->{answer} : 'The AI gave no answer.' %></p>
%     if (@{ $answer->{cited} }) {
<p class="fine">From:</p><ol class="sources">
%       for my $h (@{ $answer->{cited} }) {
  <li value="<%= $h->{n} %>"><% if ($h->{url}) { %><a href="<%= $h->{url} %>"><%= $h->{title} %></a><% } else { %><%= $h->{title} %><% } %> <small>(<%= $labels->{ $h->{source} } %>)</small></li>
%       }
</ol>
%     }
<p class="fine">An AI wrote this from the results below; check the sources. Searched for: <%= join ', ', @{ $answer->{queries} } %> in <%= join ', ', map { lc $labels->{$_} } @{ $answer->{kinds} } %>.</p></div>
%   }
% }
% if (!length $q && !%{ stash('ffilters') // {} }) {
<p class="none">Everything of yours, in one box: <%= join ', ', map { lc $labels->{$_} } @$avail %>. Nothing is indexed or copied; each app is asked when you search.</p>
% } elsif (!@$order) {
<p class="none">Nothing to search here yet.</p>
% } else {
<p class="none"><%= $total == 1 ? '1 result' : "$total results" %><%== length $q ? ' for "' . Mojo::Util::xml_escape($q) . '"' : ' for the files you described' %><%= $range_text %></p>
%   for my $k (@$order) {
%     my $r = $results->{$k};
<h2><%= $labels->{$k} %> <small><%= $r->{error} ? '' : $r->{total} . ($r->{more} ? ', the newest ' . scalar(@{ $r->{hits} }) . ' shown' : '') %></small></h2>
%     if (length($r->{note} // '') && !$r->{error}) {
<p class="none"><%= $r->{note} %>.</p>
%     }
%     if ($r->{error}) {
<p class="err">Could not ask: <%= $r->{error} %></p>
%     } elsif (!@{ $r->{hits} }) {
<p class="none">Nothing.</p>
%     } else {
<ul class="hits">
%       for my $h (@{ $r->{hits} }) {
  <li><div class="t"><% if ($h->{url}) { %><a href="<%= $h->{url} %>"><%= $h->{title} %></a><% } else { %><%= $h->{title} %><% } %>
%         if ($h->{kind} eq 'folder') {
  <small>(folder)</small>
%         }
  </div>
%         if (length($h->{snippet} // '')) {
  <div class="s"><% if ($h->{snippet_html}) { %><%== $h->{snippet} %><% } else { %><%= $h->{snippet} %><% } %></div>
%         }
  <div class="m"><%= join ' · ', grep { length } $h->{when}, $h->{folder}, $h->{calendar}, $h->{book}, (defined $h->{size} ? human_size($h->{size}) : '') %></div></li>
%       }
</ul>
%     }
%   }
% }
% if ($ai->{consented}) {
<div class="fine" style="margin-top:var(--space-6)"><form class="inline" method="post" action="/ai/consent"><input type="hidden" name="granted" value="0"><input type="hidden" name="q" value="<%= $q %>"><button type="submit" class="linkbtn">Withdraw my agreement to Ask</button></form></div>
% }
