package Hearth::Contacts::App;
use Mojo::Base 'Hearth::App', -signatures;
use Hearth;
use Hearth::Contacts::DAV;
use Hearth::Contacts::AI;
use Hearth::Contacts::AI::Consent;
use Hearth::Contacts::Cache;
use Hearth::Contacts::Export;

# The contacts app: the signed-in account's address book on a page shaped like contacts.google.com --
# Favorites first, then everyone alphabetically, a search box, labels down the side with counts,
# Merge & fix, Import, Trash -- and a card per contact to look at, edit, star, label and delete.
# Runs as hearth-contacts behind nginx at contacts.<base_domain> (a site behind the login); every
# card it shows and writes goes over CardDAV to Radicale on the loopback *as the account*
# (X-Remote-User, Hearth::Contacts::DAV): it never reads Radicale's files and keeps nothing of its
# own, so a phone synced to the same account and this page always agree. Who the account is comes
# from nginx: the login's answer in X-Hearth-Email (set by nginx from the auth_request; whatever the
# client sent is overwritten) is the one source.
#
#   GET  /healthz              {"ok":true,"hearthd":"0.48.0","radicale":"ok"}
#   GET  /                     the list: Favorites (the label Starred), then the rest, alphabetical by name
#                              ?q=words searches name, nickname, emails, phones, company, title, notes (substring);
#                              ?label=<name> one label
#   GET  /new   POST /new      a new contact (the form; the PUT, If-None-Match: * -- never over another card)
#   GET  /c/<uid>              the card, every field;  GET /c/<uid>.vcf  the card as a file
#   GET  /c/<uid>/edit         the form;  POST /c/<uid>  saves it (PUT with If-Match: the ETag the form carried --
#                              changed on a phone meanwhile: refused with the saved version shown, nothing overwritten)
#   POST /c/<uid>/star         on=1|0 (the label Starred);  POST /c/<uid>/labels  label=... (several) + new=a, b
#   POST /c/<uid>/delete       to the trash: the card moves to the address book "Trash" (made on demand), stamped
#   GET  /trash                what is in the trash;  POST /trash/restore uid=;  /trash/destroy uid=;  /trash/empty
#   GET  /birthdays            everyone with a BDAY, the next time it comes round first: Today / This week / This month /
#                              Later (the rest of the year, then past New Year); the age they turn when the card has the year
#   GET  /labels  POST /labels action=new|rename|delete: a label is the CATEGORIES of the cards that carry it
#   GET  /merge   POST /merge  Merge & fix (docs/contacts.md "Merge & fix"): the pairs that may be one person in tiers --
#                              Sure (the same email, phone or name), Likely (Hearth::Contacts::Duplicates' rules: accents and
#                              punctuation, swapped names, an initial, a short form of a first name, a local number, an email
#                              name at another domain, a last name with a birthday, a first name at a company), The AI thinks
#                              (Hearth::Contacts::AI, behind the account's consent) -- each with why; keep=<uid>&drop=<uid>
#                              joins the second into the first and moves it to the trash
#   POST /merge/all            tier=sure|likely&confirm=yes: every pair of the tier merged in order -- a few in the request, more
#                              in the background (the kind contacts.merge): GET /merge/runs/<id> follows it (repainted every few
#                              seconds, Cancel: POST /merge/runs/<id>/cancel)
#   POST /merge/not            a=<uid>&b=<uid>: not duplicates -- each card remembers the other (X-HEARTH-NOT-DUP), the
#                              pair is not proposed again, in every tier
#   POST /ai/consent           sha=<the notice's sha256> records the agreement to the contacts' AI notice (action=withdraw takes
#                              it back); Hearth::Contacts::AI::Consent, contacts.ai_consent
#   GET  /import  POST /import a .vcf (vCard 3.0 or 4.0) or Google's CSV export, uploaded; cards there already (by UID) skipped.
#                              The upload is scanned and answered at once: a small file is imported in the request (back to
#                              the list with the counts), a big one is queued (docs/contacts.md "Importing") and the answer is
#                              GET /import/<id>, its status card (N contacts found, so many written, repainted every few
#                              seconds, Cancel); the form lists the account's imports. POST /import/<id>/cancel stops one;
#                              GET /import/<id>/failed the cards that failed, as a .vcf
#   GET  /export               every contact as one .vcf (docs/contacts.md "Exporting"); ?format=vcf|csv|md (a vCard file, a
#                              Google-shaped CSV -- bom=1 for Excel -- or a Markdown table), ?book=<slug>&label=&q=&starred=1 the
#                              list's filters; streamed a few hundred cards at a time (Hearth::Contacts::Export)
#   GET  /export/choose        the Export page: the three buttons, for the whole list or the search/label it was opened from
#   GET  /p/<book>/<file>      a card's photo (for the list's avatars)
#   The JSON family, /api/... (docs/contacts.md "The JSON routes"): what the page does, as JSON -- for the API (Hearth::API::Contacts
#   relays /api/v1/contacts/... here with the caller's token; nginx's auth_request names the account as for a page) and for a
#   script of one's own. An error is {"error": "..."} with 400, 404, 409 (changed meanwhile; the stored card in `current`) or 503.
#   GET    /api/books                        { items: [ { slug, name, contacts } ], total, trash }
#   GET    /api/contacts?q=&label=&starred=1&limit=&offset=   { items: [ summary ], total, offset, limit, next }: the list, searched and
#                                            filtered as the page's is, 100 at a time (500 at most); a summary is uid, name, email, tel,
#                                            emails, tels, org, title, nickname, starred, labels, birthday, has_photo, book, updated, etag
#   POST   /api/contacts {given, family, prefix, additional, suffix | name, nickname, org, title, birthday, note, emails, tels, urls,
#                         addresses, labels, starred}            201 the card (emails, tels, urls: addresses, or { value, type, pref })
#   GET    /api/contacts/<uid>               the card, every field (Accept: text/vcard: the card as a .vcf);  GET /api/contacts/<uid>/vcard  the .vcf
#   PATCH  /api/contacts/<uid> {..., etag}   a key left out is kept; a stale etag: 409 with the stored card
#   DELETE /api/contacts/<uid>               to the trash;  GET /api/trash  what is there;  POST /api/contacts/<uid>/restore  back
#   GET    /api/labels                       { items: [ { name, count } ], total }
#   GET    /api/export?format=vcf|csv|md&book=&label=&q=&starred=1&bom=1   the file, as GET /export answers it (errors as JSON)
#   POST   /api/contacts/<uid>/labels {labels}   the card gains them;  DELETE /api/contacts/<uid>/labels/<name>  loses one
#   POST   /api/contacts/<uid>/star          a favorite;  DELETE .../star  not
#   POST   /api/import                       a .vcf or a Google CSV: a multipart `file` (and `book`), JSON { text, book, name }, or the raw
#                                            body (?name=&book=); a small file: 200 { ok, cards, added, existed, failed, book, import_id, state,
#                                            cards_found, status_path }; a big one is queued: 202 with the row (below)
#   GET    /api/imports[?limit=]             { items: [ row ], total }: the account's imports, newest first
#   GET    /api/imports/<id>                 a row: { import_id, state, file, size, kind, cards_found, with_email, with_phone, book, book_name,
#                                            progress: { done, total }, added, skipped, updated, failed, errors: [ { card, name, why } ], error,
#                                            asked_at, started_at, ended_at, status_path, failed_cards_path, summary }
#   POST   /api/imports/<id>/cancel          a queued or running import stops (409 once it ended): the row
#   GET    /api/imports/<id>/failed          the cards that failed, as a .vcf (404 when none were kept)
#   GET    /api/duplicates?tier=sure|likely|ai|all   { items: [ { keep, keep_name, drop, drop_name, a, b, tier, confidence, why: [...], ai_verdict } ],
#                                            total, tiers: { sure, likely, ai }, ai: { asked, considered, truncated, batches } }; sure+likely when
#                                            tier is left out (several: tier=sure,likely); `ai` asks the model -- 409 { error, consent_required,
#                                            notice, sha } before the account agreed, 503 when this server has no AI
#   POST   /api/merge {keep, drop}           the kept card gains the other's fields, the other goes to the trash: { ok, kept: card, dropped, trashed }
#   POST   /api/merge/all {tier}             sure (the default) or likely: a few pairs merged now, 200 { ok, tier, merged, skipped, reasons: [...],
#                                            pairs: [ { keep, drop, result, why } ] }; more queued, 202 { ok, merge_id, job_id, state, tier, pairs_found,
#                                            progress: { done, total }, merged, skipped, reasons, error, asked_at, started_at, ended_at, status_path, summary }
#   GET    /api/merges[?limit=]              { items: [ run ], total };  GET /api/merges/<id>  the run with `pairs` (every pair's result)
#   POST   /api/merges/<id>/cancel           a queued or running run stops after the pair it is on (409 once it ended): the run
#   POST   /api/not-duplicates {a, b}        both cards remember: { ok, a, b }
#   POST   /api/merge/suggest {a, b}         the AI's merged card for one pair, shown and never applied: { ok, a, b, suggestion: { name, nickname,
#                                            emails, tels, org, birthday, why } } (409 / 503 as /api/duplicates?tier=ai)
#   GET    /api/ai/consent                   { available, agreed, mode, notice, sha };  POST /api/ai/consent {sha}  agrees;  DELETE  withdraws
#   POST   /api/trash/empty {confirm: true}  every card in the trash deleted for good: { ok, deleted, failed }
#   DELETE /api/trash/<uid>?confirm=true     one card of the trash deleted for good: { ok, uid, deleted }
#   GET    /api/contacts/<uid>/photo         the photo's bytes with its own Content-Type (404 without one; a photo that is a link: 404 with `uri`)
#   PUT    /api/contacts/<uid>/photo         a new photo: the image as the body (image/jpeg, png, gif, webp), a multipart part `file`, or
#                                            JSON { data: <base64 or a data: URI> }; 2 MB at most; { uid, photo: { mime, bytes }, etag }
#   DELETE /api/contacts/<uid>/photo         the photo goes: { uid, photo: null, etag }
#                                            (POST and PATCH /api/contacts take `photo` too: base64, a data: URI or { data }; null takes it off)
# POSTs must come from a page under base_domain (Origin or Referer). The form knows FN, N, NICKNAME, EMAIL, TEL,
# ADR, ORG, TITLE, BDAY, URL, NOTE, CATEGORIES and PHOTO; everything else a phone wrote stays as it was. A PHOTO that
# is a link is shown as the picture only for http(s): the browser fetches it (Hearth never does), sending no referrer.

use Hearth::Calendar::ICal qw(system_timezone valid_timezone);

has config_ttl => 60;       # a changed listen or trash_days is seen within a minute
has clock => sub { sub { time } };    # what "today" is read from; the tests pin it
sub fcfg ($self) { return $self->feature('contacts') }
sub trash_days ($self) { return $self->fcfg->{trash_days} // 30 }
# the zone a birthday is "today" in: the calendar feature's timezone, as its own pages read it (else the machine's)
sub tz ($self) { my $tz = $self->feature('calendar')->{timezone}; return valid_timezone($tz) ? $tz : system_timezone() }
sub radicale ($self) { return ($self->feature('calendar')->{listen} // 'http://127.0.0.1:5232') =~ s{/+$}{}r }
sub dav ($self, @set) {
    if (@set) { $self->{dav} = $set[0]; $self->{dav_pinned} = 1; return $self }
    return $self->{dav} if $self->{dav} && ($self->{dav_pinned} || $self->{dav}->base eq $self->radicale);
    return $self->{dav} = Hearth::Contacts::DAV->new(base => $self->radicale);
}

# The contacts' AI (Merge & fix's third tier): a Hearth::Contacts::AI on Hearth::AI::Client (the realm's AI service, docs/ai.md),
# built from the config when first asked and kept for a minute; a test sets one with ->ai($obj). On wherever the client is
# configured (fleet.ai or the ai feature here) unless features.contacts.ai.enabled says false; the account's agreement to the
# notice (Hearth::Contacts::AI::Consent, contacts.ai_consent) is asked for before anything is sent.
sub ai_config ($self) { my $a = $self->fcfg->{ai}; return ref $a eq 'HASH' ? $a : {} }
sub ai_enabled ($self) { my $v = $self->ai_config->{enabled}; return (defined $v && "$v" =~ /^(?:false|no|off|0)$/i) ? 0 : 1 }
sub ai ($self, @set) {
    if (@set) { $self->{ai} = $set[0]; $self->{ai_pinned} = 1; return $self }
    return $self->{ai} if $self->{ai} && ($self->{ai_pinned} || ($self->{ai_at} // 0) > time - 60);
    my $c = $self->ai_config;
    my $client = eval { require Hearth::AI::Client; Hearth::AI::Client->new(cfg => $self->hearth) };
    $self->{ai_at} = time;
    return $self->{ai} = Hearth::Contacts::AI->new(client => $client, log => $self->log,
        (map { defined $c->{$_} && $c->{$_} =~ /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/ ? ($_ => $c->{$_}) : () } qw(model)),
        (map { defined $c->{$_} && $c->{$_} =~ /^\d+$/ ? ($_ => $c->{$_}) : () } qw(batch max_cards max_tokens)));
}
sub consent ($self) { return $self->store_for('contacts_ai', 'Hearth::Contacts::AI::Consent') }
# a person's imports (contacts.imports) and the fleet's requests, where a big import is queued (docs/contacts.md "Importing")
sub imports ($self) { require Hearth::Contacts::Imports; return $self->store_for('contacts_imports', 'Hearth::Contacts::Imports') }
sub merges ($self) { require Hearth::Contacts::Merges; return $self->store_for('contacts_merges', 'Hearth::Contacts::Merges') }
# what the daemon keeps of the books it showed (Hearth::Contacts::Cache): every view asks Radicale what changed and parses only
# that; features.contacts.cache_cards bounds it (30,000 cards over every account) and cache_bytes the text they hold (256M), the least recently used leave first
sub cache ($self, @set) {
    if (@set) { $self->{contacts_cache} = $set[0]; return $self }
    return $self->{contacts_cache} //= do {
        require Hearth::Contacts::Cache;
        my $n = $self->fcfg->{cache_cards};
        my $b = Hearth::Contacts::Cache::bytes_of($self->fcfg->{cache_bytes});     # features.contacts.cache_bytes: the card text held (256M; 16M at least)
        Hearth::Contacts::Cache->new(max_cards => (defined $n && $n =~ /^\d+$/ && $n >= 100 ? $n + 0 : 30000),
                                     max_bytes => (defined $b && $b >= 16 * 1024 * 1024 ? $b : Hearth::Contacts::Cache::MAX_BYTES()));
    };
}
sub requests ($self) { require Hearth::Fleet::Requests; return $self->store_for('requests', 'Hearth::Fleet::Requests') }

sub startup ($self) {
    $self->hearth_startup(__PACKAGE__);
    $self->max_request_size(0);      # an import's upload may be 50 MB: nginx's client_max_body_size on the site is the cap, not Mojolicious' 16 MB
    $self->types->type(vcf => "text/vcard; charset=utf-8");
    # who: nginx asked the login service and set this header from the answer (the client's own copy is overwritten)
    $self->helper(current => sub ($c) {
        return $c->stash->{current} if exists $c->stash->{current};
        my $h = $c->req->headers;
        my $email = lc($h->header('X-Hearth-Email') // '');
        return $c->stash->{current} = $email =~ /^[^\s\/@]+@[^\s\/@]+$/ ? { email => $email, account_id => $h->header('X-Hearth-Account'), roles => $h->header('X-Hearth-Roles') // '' } : undef;
    });
    $self->helper(card_url => sub ($c, $r, $tail = '') { return '/c/' . Mojo::Util::url_escape($r->{uid}) . $tail });
    $self->helper(photo_url => sub ($c, $r) { return '/p/' . Mojo::Util::url_escape($r->{book}{slug}) . '/' . Mojo::Util::url_escape($r->{file}) });
    $self->helper(type_word => sub ($c, $t) { return $t eq 'cell' ? 'Mobile' : $t eq 'other' || !length $t ? '' : ucfirst $t });
    my $r = $self->routes;
    $r->get('/healthz')->to('main#healthz');
    my $me = $r->under('/')->to('main#signed_in');
    $me->get('/')->to('main#index');
    $me->get('/new')->to('main#new_form');
    $me->get('/trash')->to('main#trash_list');
    $me->get('/birthdays')->to('main#birthdays_page');
    $me->get('/labels')->to('main#labels_page');
    $me->get('/merge')->to('main#merge_page');
    $me->get('/import')->to('main#import_form');
    $me->get('/import/:id' => [ id => qr/\d+/ ])->to('main#import_status');
    $me->get('/import/:id/failed' => [ id => qr/\d+/ ])->to('main#import_failed');
    $me->get('/export')->to('main#export');
    $me->get('/export/choose')->to('main#export_page');
    $me->get('/p/#book/#file')->to('main#photo');
    $me->get('/c/#uid/edit')->to('main#edit');
    $me->get('/c/#uid')->to('main#card');
    my $act = $me->under('/')->to('main#same_origin');
    $act->post('/new')->to('main#create');
    $act->post('/c/#uid')->to('main#save');
    $act->post('/c/#uid/star')->to('main#star');
    $act->post('/c/#uid/labels')->to('main#card_labels');
    $act->post('/c/#uid/delete')->to('main#remove');
    $act->post('/trash/restore')->to('main#restore');
    $act->post('/trash/destroy')->to('main#destroy');
    $act->post('/trash/empty')->to('main#empty_trash');
    $act->post('/labels')->to('main#labels_act');
    $act->post('/merge')->to('main#merge');
    $act->post('/merge/all')->to('main#merge_all');
    $act->post('/merge/not')->to('main#not_duplicates');
    $me->get('/merge/runs/:id' => [ id => qr/\d+/ ])->to('main#merge_run');
    $act->post('/merge/runs/:id/cancel' => [ id => qr/\d+/ ])->to('main#merge_run_cancel');
    $act->post('/ai/consent')->to('main#ai_consent');
    $act->post("/import")->to("main#do_import");
    $act->post('/import/:id/cancel' => [ id => qr/\d+/ ])->to('main#import_cancel');
    # the JSON family under /api/ (the API's contacts abilities relay here; a script of one's own may call it with a token)
    $me->get('/api/books')->to('main#api_books');
    $me->get('/api/contacts')->to('main#api_list');
    $me->get('/api/trash')->to('main#api_trash');
    $me->get('/api/labels')->to('main#api_labels');
    $me->get('/api/export')->to('main#api_export');
    $me->get('/api/contacts/#uid/vcard')->to('main#api_vcard');
    $me->get('/api/contacts/#uid/photo')->to('main#api_photo');
    $act->put('/api/contacts/#uid/photo')->to('main#api_photo_set');
    $act->delete('/api/contacts/#uid/photo')->to('main#api_photo_remove');
    $act->post('/api/trash/empty')->to('main#api_empty_trash');
    $act->delete('/api/trash/#uid')->to('main#api_destroy');
    $me->get('/api/contacts/#uid')->to('main#api_card');
    $act->post('/api/contacts')->to('main#api_create');
    $act->patch('/api/contacts/#uid')->to('main#api_update');
    $act->delete('/api/contacts/#uid')->to('main#api_remove');
    $act->post('/api/contacts/#uid/restore')->to('main#api_restore');
    $act->post('/api/contacts/#uid/labels')->to('main#api_label');
    $act->delete('/api/contacts/#uid/labels/#label')->to('main#api_unlabel');
    $act->post('/api/contacts/#uid/star')->to('main#api_star');
    $act->delete('/api/contacts/#uid/star')->to('main#api_unstar');
    $act->post('/api/import')->to('main#api_import');
    $me->get('/api/imports')->to('main#api_imports');
    $me->get('/api/imports/:id' => [ id => qr/\d+/ ])->to('main#api_import_status');
    $me->get('/api/imports/:id/failed' => [ id => qr/\d+/ ])->to('main#api_import_failed');
    $act->post('/api/imports/:id/cancel' => [ id => qr/\d+/ ])->to('main#api_import_cancel');
    $me->get('/api/duplicates')->to('main#api_duplicates');
    $act->post('/api/merge')->to('main#api_merge');
    $act->post('/api/merge/all')->to('main#api_merge_all');
    $me->get('/api/merges')->to('main#api_merges');
    $me->get('/api/merges/:id' => [ id => qr/\d+/ ])->to('main#api_merge_status');
    $act->post('/api/merges/:id/cancel' => [ id => qr/\d+/ ])->to('main#api_merge_cancel');
    $act->post('/api/merge/suggest')->to('main#api_merge_suggest');
    $act->post('/api/not-duplicates')->to('main#api_not_duplicates');
    $me->get('/api/ai/consent')->to('main#api_ai_consent');
    $act->post('/api/ai/consent')->to('main#api_ai_consent');
    $act->delete('/api/ai/consent')->to('main#api_ai_consent');
}

package Hearth::Contacts::App::Controller::Main;
use Mojo::Base 'Hearth::App::Controller', -signatures;
use Mojo::Util ();
use Digest::SHA ();
use MIME::Base64 ();
use Hearth;
use Hearth::Calendar::DAV ();
use Hearth::Calendar::ICal qw(days_from_ymd ymd_from_days days_in_month epoch_local);
use Hearth::Contacts::Book;
use Hearth::Contacts::VCard qw(parse_vcards from_google_csv normal_phone normal_email);
use Hearth::Contacts::Duplicates ();
use Hearth::Contacts::Rows ();
use Hearth::Contacts::Import ();
use Hearth::Util qw(random_token);

my @MONTHS = qw(Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec);
my @EMAIL_TYPES = ([ home => 'Home' ], [ work => 'Work' ], [ other => 'Other' ]);
my @TEL_TYPES = ([ cell => 'Mobile' ], [ home => 'Home' ], [ work => 'Work' ], [ main => 'Main' ], [ fax => 'Fax' ], [ pager => 'Pager' ], [ other => 'Other' ]);

sub healthz ($c) {
    $c->res->headers->cache_control('no-store');
    my $ok = $c->app->dav->ping;
    return $c->render(json => { ok => \1, hearthd => $Hearth::VERSION, radicale => ($ok ? 'ok' : 'error') });
}
sub me ($c) { return $c->current->{email} }
sub is_admin ($c) { return (($c->current // {})->{roles} // '') =~ /(?:^|[\s,])admin(?:$|[\s,])/ ? 1 : 0 }
sub _trim ($s) { $s //= ''; $s =~ s/\s+/ /g; $s =~ s/^\s+|\s+$//g; return $s }
sub _clean ($e) { $e = "$e"; $e =~ s/\s+/ /g; $e =~ s/\s*at \S+ line \d+\.?\s*$//; return $e }
sub _back ($c, $default = '/') { my $b = $c->param('back') // ''; return $b =~ m{^/[^\s]*$} && $b !~ m{^//} ? $b : $default }
sub now_stamp () { my @t = gmtime; return sprintf('%04d-%02d-%02dT%02d:%02d:%02dZ', $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]) }

# ---- what the account has --------------------------------------------------------------------------
sub books ($c) { return $c->stash->{books} //= Hearth::Contacts::Book::books($c->app->dav, $c->me) }
# every live card as a row for the page: the display fields next to the entry, from the daemon's cache (Hearth::Contacts::Cache)
# brought up to date first -- by the page's prelude without blocking (_load_p), else here (a request outside _page)
sub rows ($c) {
    return $c->stash->{rows} if $c->stash->{rows};
    my $cache = $c->app->cache;
    $cache->refresh($c->app->dav, $c->me, $_) for @{ $c->books->{live} };
    return $c->stash->{rows} = $cache->rows($c->me, $c->books->{live});
}
sub trash_rows ($c) {
    my $t = $c->books->{trash} or return [];
    my $cache = $c->app->cache;
    $cache->refresh($c->app->dav, $c->me, $t) unless $c->stash->{trash_fresh}++;
    return [ sort { ($b->{card}->trashed // '') cmp ($a->{card}->trashed // '') || $a->{sort} cmp $b->{sort} } @{ $cache->book_rows($c->me, $t) } ];
}
# the books and their cards brought up to date without blocking the daemon: Radicale is asked what changed on the event loop
# and the changed cards are parsed a slice at a time (Hearth::Contacts::Cache::refresh_p), so the metrics, /healthz and every
# other request are answered meanwhile; trash => 1 brings the trash too. A promise; the rows are in the stash after it.
sub _load_p ($c, %o) {
    require Mojo::Promise;
    my ($app, $me) = ($c->app, $c->me);
    my $dav = $app->dav;
    my $books_p = $c->stash->{books} ? Mojo::Promise->resolve($c->stash->{books})
                : $dav->can('books_p') ? $dav->books_p($me)->then(sub ($all) { return $c->stash->{books} = Hearth::Contacts::Book::split_books($all) })
                : do { my $b = eval { $c->books }; $b ? Mojo::Promise->resolve($b) : Mojo::Promise->reject($@) };
    return $books_p->then(sub ($books) {
        my @want = (@{ $books->{live} }, ($o{trash} && $books->{trash} ? $books->{trash} : ()));
        return Mojo::Promise->resolve(1) unless @want;
        return Mojo::Promise->all(map { $app->cache->refresh_p($dav, $me, $_) } @want);
    })->then(sub (@) {
        $c->stash->{trash_fresh} = 1 if $o{trash};
        $c->stash->{rows} = $app->cache->rows($me, $c->stash->{books}{live});
        return 1;
    });
}
# a card as the page lists it (Hearth::Contacts::Rows): one definition for the page, its cache and the merge worker
sub _row ($e) { return Hearth::Contacts::Rows::row($e) }
sub _photo_link ($photo) { return Hearth::Contacts::Rows::photo_link($photo) }
# one card by uid, as a copy of its own to change (the cache's rows are shared by every request and never changed in place)
sub _find ($c, $uid, $rows = undef) { my ($r) = grep { $_->{uid} eq $uid } @{ $rows // $c->rows }; return $r ? Hearth::Contacts::Rows::own($r) : undef }
# the labels in use, with counts, alphabetical; Starred is the Favorites group and not a label
sub label_counts ($c) {
    my %n; for my $r (@{ $c->rows }) { $n{$_}++ for @{ $r->{labels} } }
    return [ map { { name => $_, count => $n{$_} } } sort { lc $a cmp lc $b } keys %n ];
}
# the pairs of cards that look like one person, by the rules (Hearth::Contacts::Duplicates): sure and likely, the not-duplicates
# memory applied, in a steady order; each { a (the card to keep: the one updated most recently), b, tier, why => [...], confidence }
# (worked out once per change of the books, in the cache; a key shared by more than a handful of cards is left out: crowded)
sub duplicates ($c, @tiers) {
    $c->rows;
    my $all = $c->app->cache->pairs($c->me, $c->books->{live});
    return $all unless @tiers;
    my %t = map { $_ => 1 } @tiers;
    return [ grep { $t{ $_->{tier} } } @$all ];
}
sub crowded ($c) { $c->rows; my $s = $c->app->cache->stats($c->me, $c->books->{live}); return $s->{crowded} // {} }
sub _common ($c) {
    $c->stash(notice => $c->flash('notice'), error => $c->flash('error'), count => scalar @{ $c->rows }, labels => $c->label_counts, dups => scalar @{ $c->duplicates },
              bdays => scalar(grep { $_->{in} <= 30 } @{ $c->birthdays }), label => undef, q => undef);
}
# ---- birthdays -------------------------------------------------------------------------------------------
sub today_days ($c) { return days_from_ymd(@{ epoch_local($c->app->tz, $c->app->clock->()) }[0 .. 2]) }
# the next time a birthday (YYYY-MM-DD or --MM-DD) comes round on or after today (a day number): { days, ymd, age },
# the age only when the card has the year. 29 February falls on the 28th in a year without one, as calendars do it;
# a date that is not one (month 13) is left out rather than guessed at
sub next_birthday ($bday, $today) {
    my ($y0, $m, $d) = ($bday // '') =~ /^(\d{4}|-)-(\d\d)-(\d\d)$/ or return undef;
    return undef unless $m >= 1 && $m <= 12 && $d >= 1;
    my ($ty) = ymd_from_days($today);
    for my $y ($ty, $ty + 1) {
        my $last = days_in_month($y, $m);
        my $dd = $d > $last ? $last : $d;
        my $n = days_from_ymd($y, $m, $dd);
        return { days => $n, ymd => [ $y, $m + 0, $dd + 0 ], age => ($y0 ne '-' && $y - $y0 > 0 ? $y - $y0 : undef) } if $n >= $today;
    }
    return undef;
}
# every contact with a birthday, the next one first: the row plus next (above), in (days from today), when ("12 Dec")
# and group -- Today, This week (the next seven days), This month (the rest of it), Later (on past New Year)
sub birthdays ($c) {
    return $c->stash->{bdays_rows} if $c->stash->{bdays_rows};
    my $today = $c->today_days;
    my ($ty, $tm) = ymd_from_days($today);
    my @out;
    for my $r (@{ $c->rows }) {
        my $n = next_birthday($r->{bday}, $today) or next;
        my $in = $n->{days} - $today;
        my $group = $in == 0 ? 'Today' : $in <= 7 ? 'This week' : $n->{ymd}[0] == $ty && $n->{ymd}[1] == $tm ? 'This month' : 'Later';
        push @out, { %$r, next => $n, in => $in, when => sprintf('%d %s', $n->{ymd}[2], $MONTHS[ $n->{ymd}[1] - 1 ]), group => $group };
    }
    return $c->stash->{bdays_rows} = [ sort { $a->{in} <=> $b->{in} || $a->{sort} cmp $b->{sort} } @out ];
}
sub birthdays_page ($c) {
    return $c->_page(sub {
        my (@groups, %at);
        for my $r (@{ $c->birthdays }) { push @{ ($at{ $r->{group} } //= do { push @groups, { name => $r->{group}, rows => [] }; $groups[-1] })->{rows} }, $r }
        $c->stash(groups => \@groups, total => scalar @{ $c->birthdays });
        return $c->render('birthdays');
    });
}
# every page starts with the address books, brought up to date without blocking (_load_p): a Radicale that will not answer is
# an error page. The page's own code runs once the rows are there; what it returns may be a promise (Merge all's small run).
# A person who left meanwhile (nginx gives up after its proxy timeout) is answered nothing: the books are up to date in the
# cache for the next look, and nothing dies on a transaction that is gone (_gone).
sub _gone ($c) { return !$c->tx }
sub _page ($c, $code, %o) {
    $c->render_later;
    $c->_load_p(%o)->then(sub (@) { return if $c->_gone; $c->_common; return $code->() }, sub ($e) { return if $c->_gone; return $c->_fail($e) })
      ->catch(sub ($e) { return $c->app->log->info('contacts: the client left before its answer: ' . _clean($e)) if $c->_gone; $c->app->log->error('contacts: ' . _clean($e)); $c->reply->exception($e) unless $c->res->code });
    return undef;
}
sub _fail ($c, $e) {
    $c->stash(notice => undef, error => 'The contacts server did not answer: ' . _clean($e), count => 0, labels => [], dups => 0, bdays => 0, label => undef, q => undef);
    return $c->render('fail', status => 503);
}
# the address book new cards go into: the first one, made as "Contacts" when the account has none yet
sub default_book ($c) {
    my $books = $c->books;
    return $books->{live}[0] if @{ $books->{live} };
    my $b = Hearth::Contacts::Book::make_book($c->app->dav, $c->me, 'Contacts', $books);
    push @{ $books->{live} }, $b;
    return $b;
}
sub trash_book ($c) {
    my $books = $c->books;
    return $books->{trash} //= Hearth::Contacts::Book::make_book($c->app->dav, $c->me, Hearth::Contacts::Book::trash_name(), $books);
}

# ---- the list -----------------------------------------------------------------------------------------
sub index ($c) {
    return $c->_page(sub {
        my $q = _trim($c->param('q'));
        my $label = _trim($c->param('label'));
        my @rows = @{ $c->rows };
        @rows = grep { my $r = $_; grep { lc $_ eq lc $label } @{ $r->{labels} } } @rows if length $label;
        if (length $q) {
            my $lq = lc $q;
            my $digits = $q =~ s/\D//gr;
            @rows = grep { my $r = $_;
                index(lc join("\n", $r->{name}, $r->{nickname}, $r->{org}, $r->{title}, (map { $_->{value} } @{ $r->{emails} }, @{ $r->{tels} }), @{ $r->{labels} }, $r->{card}->note), $lq) >= 0
                || (length $digits >= 3 && grep { index($_->{value} =~ s/\D//gr, $digits) >= 0 } @{ $r->{tels} }) } @rows;
        }
        my @fav = grep { $_->{starred} } @rows;
        my @rest = grep { !$_->{starred} } @rows;
        $c->stash(q => (length $q ? $q : undef), label => (length $label ? $label : undef), fav => \@fav, rest => \@rest, shown => scalar @rows,
                  back => '/' . (length $q || length $label ? '?' . join('&', (length $q ? 'q=' . Mojo::Util::url_escape($q) : ()), (length $label ? 'label=' . Mojo::Util::url_escape($label) : ())) : ''));
        return $c->render('index');
    });
}

# ---- the card -----------------------------------------------------------------------------------------
sub card ($c) {
    my $uid = $c->param('uid');
    my $vcf = $uid =~ s/\.vcf$//;
    return $c->_page(sub {
        my $r = $c->_find($uid);
        my $trashed = 0;
        if (!$r) { $r = $c->_find($uid, $c->trash_rows); $trashed = 1 if $r }
        return $c->render(text => "No such contact.\n", status => 404) unless $r;
        if ($vcf) {
            my $name = lc($r->{name}) =~ s/[^a-z0-9]+/-/gr =~ s/^-+|-+$//gr;
            $c->res->headers->content_disposition('attachment; filename="' . (substr($name, 0, 60) || 'contact') . '.vcf"');
            return $c->render(data => do { my $t = $r->{card}->export_string; utf8::encode($t); $t }, format => 'vcf');
        }
        my $photo = $r->{card}->photo;
        $c->stash(r => $r, trashed => $trashed, photo_src => ($photo && $photo->{data} ? 'data:' . $photo->{mime} . ';base64,' . Mojo::Util::b64_encode($photo->{data}, '') : undef), back => $c->_back('/'));
        return $c->render('card');
    });
}
# a card's photo for the list, by its place on the server: one GET
sub photo ($c) {
    my ($slug, $file) = ($c->param('book'), $c->param('file'));
    return $c->render(text => "No such photo.\n", status => 404) if $slug =~ m{^\.|/} || $file =~ m{^\.|/};
    my $href = Hearth::Calendar::DAV::user_path($c->me) . Hearth::Calendar::DAV::esc($slug) . '/' . Hearth::Calendar::DAV::esc($file);
    my $it = eval { $c->app->dav->get($c->me, $href) };
    return $c->render(text => "The contacts server did not answer.\n", status => 503) if $@;
    my $card = $it ? Hearth::Contacts::VCard->parse($it->{ics}) : undef;
    my $p = $card ? $card->photo : undef;
    return $c->render(text => "No such photo.\n", status => 404) unless $p && $p->{data};
    $c->res->headers->content_type($p->{mime} =~ m{^image/[a-z0-9.+-]+$} ? $p->{mime} : 'application/octet-stream');
    $c->res->headers->cache_control('private, max-age=300');
    return $c->render(data => $p->{data});
}

# ---- the form -------------------------------------------------------------------------------------------
# the fields from the form, cleaned; error => why not. Lists come as email[] / email_type[] and so on.
sub fields ($c) {
    my %f = map { $_ => _trim($c->param($_)) } qw(prefix given additional family suffix nickname org title bday note labels_new);
    $f{note} = ($c->param('note') // '') =~ s/\r\n?/\n/gr =~ s/^\s+|\s+$//gr;
    my $list = sub ($name, $types) {
        my @v = @{ $c->every_param($name) };
        my @t = @{ $c->every_param("${name}_type") };
        my %ok = map { $_->[0] => 1 } @$types;
        return [ map { { value => _trim($v[$_]), type => ($ok{ $t[$_] // '' } ? $t[$_] : 'other') } } grep { _trim($v[$_]) =~ /\S/ } 0 .. $#v ];
    };
    $f{emails} = $list->('email', \@EMAIL_TYPES);
    $f{tels} = $list->('tel', \@TEL_TYPES);
    $f{urls} = $list->('url', \@EMAIL_TYPES);
    $_->{pref} = 0 for @{ $f{emails} }, @{ $f{tels} };
    $f{emails}[0]{pref} = 1 if @{ $f{emails} };
    $f{tels}[0]{pref} = 1 if @{ $f{tels} };
    my @adr;
    my %a = map { $_ => $c->every_param("adr_$_") } qw(street city region code country type);
    for my $i (0 .. $#{ $a{street} }) {
        my %one = map { $_ => _trim($a{$_}[$i]) } qw(street city region code country);
        $one{street} = ($a{street}[$i] // "") =~ s/\r\n?/\n/gr =~ s/^\s+|\s+$//gr;
        $one{type} = ($a{type}[$i] // '') =~ /^(home|work)$/ ? $1 : 'other';
        push @adr, \%one if grep { length } @one{qw(street city region code country)};
    }
    $f{adrs} = \@adr;
    $f{labels} = [ grep { length } map { _trim($_) } @{ $c->every_param('label') }, split /,/, $f{labels_new} ];
    $f{fn} = join ' ', grep { length } @f{qw(prefix given additional family suffix)};
    $f{photo_remove} = $c->param('photo_remove') ? 1 : 0;
    my $up = $c->req->upload('photo');
    if ($up && $up->size) {
        my $bytes = $up->slurp;
        my $mime = $bytes =~ /^\xFF\xD8\xFF/ ? 'image/jpeg' : $bytes =~ /^\x89PNG/ ? 'image/png' : $bytes =~ /^GIF8/ ? 'image/gif' : $bytes =~ /^RIFF.{4}WEBP/s ? 'image/webp' : undef;
        $f{error} = !$mime ? 'The photo must be a JPEG, PNG, GIF or WebP image.' : $up->size > 2 * 1024 * 1024 ? 'The photo is too big (2 MB at most).' : undef;
        $f{photo} = { mime => $mime, data => $bytes } if $mime && !$f{error};
    }
    return _check_fields(%f);
}
# the checks the form's fields and a JSON body's share: error => why not (an error already there stands)
sub _check_fields (%f) {
    $f{error} //= !length $f{fn} && !length $f{org} && !@{ $f{emails} } && !@{ $f{tels} } ? 'A name, a company, an email address or a phone number is needed.'
               : (grep { length($_) > 200 } @f{qw(prefix given additional family suffix nickname org title)}, map { $_->{value} } @{ $f{emails} }, @{ $f{tels} }, @{ $f{urls} }) ? 'A field is too long (200 characters at most).'
               : (grep { length($_) > 100 } @{ $f{labels} }) ? 'A label is too long (100 characters at most).'
               : length $f{note} > 20000 ? 'The notes are too long (20000 characters at most).'
               : length $f{bday} && $f{bday} !~ /^(\d{4}-\d\d-\d\d|--\d\d-\d\d)$/ ? 'The birthday is not a date (YYYY-MM-DD, or --MM-DD without the year).'
               : (grep { $_->{value} !~ /^[^\s@]+@[^\s@]+$/ } @{ $f{emails} }) ? 'An email address does not look like one.' : undef;
    return %f;
}
sub _editor ($c, %s) {
    $c->stash(is_new => 1, r => undef, etag => undef, prefix => '', given => '', additional => '', family => '', suffix => '', nickname => '', org => '', title => '', bday => '', note => '',
              emails => [], tels => [], urls => [], adrs => [], card_labels => [], photo_src => undef, error => undef, conflict => undef, back => '/', email_types => \@EMAIL_TYPES, tel_types => \@TEL_TYPES, %s);
}
sub new_form ($c) {
    return $c->_page(sub {
        my $label = _trim($c->param('label'));
        $c->_editor(card_labels => (length $label ? [$label] : []), back => $c->_back("/"));
        return $c->render('edit');
    });
}
# the card from the form fields: a new one, or the stored one with the form's properties replaced
sub _apply ($card, %f) {
    $card->set_fn($f{fn});
    $card->set_n(map { $_ => $f{$_} } qw(family given additional prefix suffix));
    $card->set_nickname($f{nickname});
    $card->set_org($f{org}, $card->org_units);
    $card->set_title($f{title});
    $card->set_bday($f{bday});
    $card->set_note($f{note});
    $card->set_emails($f{emails}); $card->set_tels($f{tels}); $card->set_adrs($f{adrs}); $card->set_urls($f{urls});
    $card->set_categories([ @{ $f{labels} }, ($card->starred ? 'Starred' : ()) ]);
    if ($f{photo}) { $card->set_photo($f{photo}{mime}, $f{photo}{data}) } elsif ($f{photo_remove}) { $card->set_photo(undef) }
    $card->touch;
    return $card;
}
sub _form_stash ($c, %f) {
    return ((map { $_ => $f{$_} } qw(prefix given additional family suffix nickname org title bday note emails tels urls adrs)), card_labels => $f{labels}, back => $c->_back("/"));
}
sub create ($c) {
    return $c->_page(sub {
        my %f = $c->fields;
        if ($f{error}) { $c->_editor($c->_form_stash(%f), error => $f{error}); return $c->render('edit', status => 400) }
        my $uid = random_token(32, 'hex');
        my $card = _apply(Hearth::Contacts::VCard->new(uid => $uid), %f);
        my $book = eval { $c->default_book };
        return $c->_fail($@) unless $book;
        my $r = eval { $c->app->dav->put($c->me, $book->{href} . Hearth::Contacts::Book::card_file($uid), $card->to_string, create => 1) };
        if (!$r || $r->{stale}) { $c->_editor($c->_form_stash(%f), error => 'The contacts server refused the card: ' . ($r ? 'that name is taken; try again' : _clean($@))); return $c->render('edit', status => 503) }
        $c->flash(notice => 'Added ' . ($card->display_name || 'the contact') . '.');
        return $c->redirect_to('/c/' . Mojo::Util::url_escape($uid));
    });
}
# the form filled from a stored card
sub _fill ($c, $r) {
    my $card = $r->{card};
    my $n = $card->n;
    my $photo = $card->photo;
    return (is_new => 0, r => $r, etag => $r->{etag}, (map { $_ => $n->{$_} } qw(prefix given additional family suffix)), nickname => $card->nickname, org => $card->org, title => $card->title, bday => $card->bday, note => $card->note,
            emails => [ $card->emails ], tels => [ $card->tels ], urls => [ $card->urls ], adrs => [ $card->adrs ], card_labels => [ $card->labels ],
            photo_src => ($photo && $photo->{data} ? 'data:' . $photo->{mime} . ';base64,' . Mojo::Util::b64_encode($photo->{data}, '') : _photo_link($photo)));
}
sub edit ($c) {
    return $c->_page(sub {
        my $r = $c->_find($c->param('uid')) or return $c->render(text => "No such contact.\n", status => 404);
        $c->_editor($c->_fill($r), back => $c->_back($c->card_url($r)));
        return $c->render('edit');
    });
}
sub save ($c) {
    return $c->_page(sub {
        my $r = $c->_find($c->param('uid')) or return $c->render(text => "No such contact.\n", status => 404);
        my %f = $c->fields;
        my $etag = $c->param('etag') // '';
        my %fill = $c->_fill($r);
        my %keep = (is_new => 0, r => $r, etag => $etag, photo_src => ($f{photo_remove} ? undef : $fill{photo_src}));
        if ($f{error}) { $c->_editor($c->_form_stash(%f), %keep, error => $f{error}); return $c->render('edit', status => 400) }
        my $card = _apply($r->{card}, %f);
        my $res = length $etag ? eval { $c->app->dav->put($c->me, $r->{href}, $card->to_string, etag => $etag) } : { stale => 1 };
        if (!$res) { $c->_editor($c->_form_stash(%f), %keep, error => 'The contacts server refused the change: ' . _clean($@)); return $c->render('edit', status => 503) }
        if ($res->{stale}) {
            # changed on a phone or in another window since the form was opened: nothing is overwritten; what is saved now is shown
            my $cur = $c->_current($r) // $r;
            $c->_editor($c->_form_stash(%f), %keep, etag => $cur->{etag}, conflict => $cur, error => 'This contact was changed somewhere else after you opened it. Your entries are below, unsaved; the saved version is further down. Save again to keep yours.');
            return $c->render('edit', status => 409);
        }
        $c->flash(notice => 'Saved ' . ($card->display_name || 'the contact') . '.');
        return $c->redirect_to($c->card_url($r));
    });
}
# the card as it is stored now (one GET, not the whole book): its row, or undef when it is gone
sub _current ($c, $r) {
    my $it = eval { $c->app->dav->get($c->me, $r->{href}) } or return undef;
    my $card = Hearth::Contacts::VCard->parse($it->{ics}) or return undef;
    return _row({ (map { $_ => $r->{$_} } qw(href file book)), etag => $it->{etag}, card => $card, uid => ($card->uid // '') });
}
# one change to a stored card -- the star, the labels, a merge -- written with If-Match; stale: a banner, nothing overwritten
sub _rewrite ($c, $r, $etag, $code, $what) {
    $r = Hearth::Contacts::Rows::own($r);
    $code->($r->{card});
    $r->{card}->touch;
    my $res = eval { $c->app->dav->put($c->me, $r->{href}, $r->{card}->to_string, (length $etag ? (etag => $etag) : ())) };
    if (!$res) { $c->flash(error => 'The contacts server refused the change: ' . _clean($@)); return 0 }
    if ($res->{stale}) { $c->flash(error => "$r->{name} was changed somewhere else after this page was opened; look at it again first."); return 0 }
    $c->flash(notice => $what) if defined $what;
    return 1;
}
sub star ($c) {
    return $c->_page(sub {
        my $r = $c->_find($c->param('uid')) or return $c->render(text => "No such contact.\n", status => 404);
        my $on = $c->param('on') ? 1 : 0;
        $c->_rewrite($r, $c->param('etag') // '', sub ($card) { $card->set_starred($on) }, ($on ? "$r->{name} is a favorite." : "$r->{name} is no longer a favorite."));
        return $c->redirect_to($c->_back($c->card_url($r)));
    });
}
sub card_labels ($c) {
    return $c->_page(sub {
        my $r = $c->_find($c->param('uid')) or return $c->render(text => "No such contact.\n", status => 404);
        my @labels = grep { length($_) && length($_) <= 100 } map { _trim($_) } @{ $c->every_param('label') }, split /,/, ($c->param('new') // '');
        $c->_rewrite($r, $c->param('etag') // '', sub ($card) { $card->set_categories([ @labels, ($card->starred ? 'Starred' : ()) ]) }, 'Labels saved.');
        return $c->redirect_to($c->_back($c->card_url($r)));
    });
}
# to the trash: the card goes into the Trash address book (stamped with when), then leaves its own
sub _to_trash ($c, $r) {
    my $trash = $c->trash_book;
    $r = Hearth::Contacts::Rows::own($r);
    $r->{card}->set_trashed(now_stamp());
    my $file = $r->{file};
    my $res = $c->app->dav->put($c->me, $trash->{href} . Hearth::Calendar::DAV::esc($file), $r->{card}->to_string, create => 1);
    if ($res->{stale}) { $file = ($file =~ s/\.vcf$//r) . '-' . random_token(8, 'hex') . '.vcf'; $res = $c->app->dav->put($c->me, $trash->{href} . Hearth::Calendar::DAV::esc($file), $r->{card}->to_string, create => 1) }
    die "the trash would not take the card\n" if $res->{stale};
    my $d = $c->app->dav->delete($c->me, $r->{href}, etag => $r->{etag});
    die "$r->{name} was changed somewhere else meanwhile; it is in the trash and still in its address book -- look at it again\n" if $d->{stale};
    return 1;
}
sub remove ($c) {
    return $c->_page(sub {
        my $r = $c->_find($c->param('uid')) or return $c->render(text => "No such contact.\n", status => 404);
        my $ok = eval { $c->_to_trash($r) };
        $c->flash($ok ? (notice => "$r->{name} is in the trash.") : (error => 'Could not move it to the trash: ' . _clean($@)));
        return $c->redirect_to($ok ? $c->_back('/') : $c->card_url($r));
    });
}
# ---- the trash --------------------------------------------------------------------------------------------
sub trash_list ($c) {
    return $c->_page(sub {
        my $rows = eval { $c->trash_rows };
        return $c->_fail($@) unless $rows;
        $c->stash(rows => $rows, days => $c->app->trash_days);
        return $c->render('trash');
    }, trash => 1);
}
sub _trash_card ($c) {
    my $uid = $c->param('uid') // '';
    my $r = $c->_find($uid, eval { $c->trash_rows } // []);
    $c->render(text => "That contact is not in the trash.\n", status => 404) unless $r;
    return $r;
}
sub restore ($c) {
    return $c->_page(sub {
        my $r = $c->_trash_card or return;
        my $back = eval { $c->_from_trash($r) };
        $c->flash($back ? (notice => "$r->{name} is back." . ($back->{already} ? ' (It was back already; the copy in the trash is gone.)' : '')) : (error => 'Could not restore it: ' . _clean($@)));
        return $c->redirect_to($back ? $c->card_url($r) : '/trash');
    });
}
sub destroy ($c) {
    return $c->_page(sub {
        my $r = $c->_trash_card or return;
        my $res = eval { $c->app->dav->delete($c->me, $r->{href}, etag => $r->{etag}) };
        $c->flash($res && !$res->{stale} ? (notice => "$r->{name} is deleted for good.") : (error => 'Could not delete it: ' . ($res ? 'it changed meanwhile' : _clean($@))));
        return $c->redirect_to('/trash');
    });
}
sub empty_trash ($c) {
    return $c->_page(sub {
        my $rows = eval { $c->trash_rows } // [];
        my $n = 0;
        for my $r (@$rows) { my $res = eval { $c->app->dav->delete($c->me, $r->{href}) }; $n++ if $res && !$res->{stale} }
        $c->flash(notice => $n == 1 ? '1 contact deleted for good.' : "$n contacts deleted for good.");
        return $c->redirect_to('/trash');
    });
}
# ---- labels -----------------------------------------------------------------------------------------------
sub labels_page ($c) { return $c->_page(sub { return $c->render('labels') }) }
sub labels_act ($c) {
    return $c->_page(sub {
        my $action = $c->param('action') // '';
        my ($name, $to) = map { _trim($c->param($_)) } qw(name to);
        $name =~ s/,/ /g; $to =~ s/,/ /g;
        return $c->render(text => "A label name of 1 to 100 characters is needed.\n", status => 400) if !length $name || length $name > 100 || ($action eq 'rename' && (!length $to || length $to > 100));
        return $c->render(text => "The label Starred is the Favorites group.\n", status => 400) if lc $name eq 'starred' || lc $to eq 'starred';
        if ($action eq 'new') { $c->flash(notice => "The label \"$name\" shows in the list once a contact carries it: open a contact and add it under Labels."); return $c->redirect_to('/?label=' . Mojo::Util::url_escape($name)) }
        return $c->render(text => "action must be new, rename or delete.\n", status => 400) unless $action =~ /^(rename|delete)$/;
        my $n = 0;
        for my $r (grep { my $r = $_; grep { lc $_ eq lc $name } @{ $r->{labels} } } @{ $c->rows }) {
            my @l = map { lc $_ eq lc $name ? ($action eq 'rename' ? $to : ()) : $_ } @{ $r->{labels} };
            $n++ if $c->_rewrite($r, $r->{etag}, sub ($card) { $card->set_categories([ @l, ($card->starred ? 'Starred' : ()) ]) }, undef);
        }
        my $what = $n == 1 ? '1 contact' : "$n contacts";
        $c->flash(notice => $action eq 'rename' ? "Renamed the label \"$name\" to \"$to\" ($what)." : "Removed the label \"$name\" ($what kept, without it).");
        return $c->redirect_to($action eq 'rename' ? '/?label=' . Mojo::Util::url_escape($to) : '/labels');
    });
}
# ---- merge & fix --------------------------------------------------------------------------------------------
# The page: the pairs in three sections -- Sure and Likely from the rules (duplicates), The AI thinks from the model once the
# account agreed to the notice (the box, the consent, Ask the AI); Merge / Not duplicates on every pair; Merge all sure pairs
# behind a confirm. The AI parts of the page talk to the JSON routes below (fetch with the session cookie), as the
# calendar's propose box does: nothing is sent to the model before the person presses the button.
use constant MERGE_INLINE_MAX => 25;     # pairs a request may merge itself
use constant MERGE_INLINE_MS  => 5000;   # and the time they may take (estimated, below)
use constant MERGES_IN_FLIGHT => 1;      # one background run per account at a time
use constant PAIRS_SHOWN      => 200;    # pairs a tier lists on the page (Merge all takes them all)
sub merge_page ($c) {
    return $c->_page(sub {
        my $pairs = $c->duplicates;
        my %by; push @{ $by{ $_->{tier} } }, $_ for @$pairs;
        my $id = $c->my_id;
        my ($run) = defined $id ? (eval { grep { $_->{state} =~ /^(?:queued|running)$/ } $c->app->merges->list($id, limit => 5) }) : ();
        my %est = map { $_ => $c->_merge_inline_ok(scalar @{ $by{$_} // [] }) } qw(sure likely);
        $c->stash(pairs => $pairs, sure => $by{sure} // [], likely => $by{likely} // [], marked => scalar(grep { %{ $_->{not_dup} } } @{ $c->rows }), ai => $c->ai_state,
                  shown_max => PAIRS_SHOWN, crowded => $c->crowded, run => ($run ? $c->_merge_json($run) : undef), merge_inline => \%est);
        return $c->render('merge');
    });
}
# the kept card gains the other's fields (If-Match), the other goes to the trash (Hearth::Contacts::Merge: the kept card is
# written first, the other's copy into the trash next, the other deleted last); dies with a sentence, returns the kept card's
# new row. The rows given are not changed.
sub _merge_engine ($c) { require Hearth::Contacts::Merge; return Hearth::Contacts::Merge->new(dav => $c->app->dav, email => $c->me, books => $c->books) }
sub _absorb_and_trash ($c, $keep, $drop) { return $c->_merge_engine->merge_one($keep, $drop) }
sub merge ($c) {
    return $c->_page(sub {
        my ($keep, $drop) = map { $c->_find($c->param($_) // '') } qw(keep drop);
        return $c->render(text => "keep and drop must name two contacts.\n", status => 400) unless $keep && $drop && $keep->{uid} ne $drop->{uid};
        my $ok = eval { $c->_absorb_and_trash($keep, $drop) };
        $c->flash($ok ? (notice => "Merged $drop->{name} into $keep->{name}; $drop->{name} is in the trash.") : (error => _clean($@)));
        return $c->redirect_to('/merge');
    });
}
# ---- Merge all: every pair of one tier, now or in the background ------------------------------------------------------------
# The pairs of the tier as the page lists them (sure, or likely when asked for by name; nothing of the AI's) are merged in
# order by Hearth::Contacts::Merge. A few pairs that can be written in about five seconds are merged in the request -- a pair
# per turn of the event loop, so the daemon answers everyone else meanwhile -- and answered as always: { tier, merged, skipped,
# reasons, pairs }. More go to the background as the import does (docs/contacts.md "Merge & fix"): a row of contacts.merges
# with the plan, a fleet request of kind contacts.merge for the node whose Radicale is live, the answer at once with the run's
# id and where to follow it; the page's status card repaints itself, Cancel stops it after the pair it is on.
# what a merge costs Radicale (measured on 3.6 with 5,250 cards): the kept card's PUT ~0.1 s and the DELETE ~0.1 s grow a
# little with the book; the trash's PUT looks at every card of the trash for a clash of UIDs (~0.18 ms a card)
sub _merge_ms ($live, $trash) { return 60 + 0.06 * $live + 0.18 * $trash }
sub _merge_inline_ok ($c, $n) {
    my $live = scalar @{ $c->rows };
    my $trash = $c->books->{trash} ? scalar @{ $c->app->cache->book_rows($c->me, $c->books->{trash}) } : 0;
    return $n <= MERGE_INLINE_MAX && $n * _merge_ms($live, $trash) <= MERGE_INLINE_MS ? 1 : 0;
}
# -> a promise of { inline => 1, answer => {...} } or { inline => 0, row => {...} }; rejected with [ status, sentence ]
sub _merge_all_p ($c, $tier) {
    require Mojo::Promise; require Mojo::IOLoop; require Hearth::Contacts::Merge;
    my $plan = Hearth::Contacts::Merge::plan(undef, $tier, pairs => $c->duplicates($tier));
    if ($c->_merge_inline_ok(scalar @$plan)) {
        my $m = $c->_merge_engine;
        my $st = $m->start(plan => $plan, rows => $c->rows, tier => $tier);
        my $p = Mojo::Promise->new;
        my $tick; $tick = sub {
            my $ok = eval { $m->step($st); 1 };
            if (!$ok) { undef $tick; return $p->reject([ 503, _clean($@) ]) }
            return Mojo::IOLoop->timer(0 => $tick) unless $st->{finished};
            undef $tick;
            delete $c->stash->{rows};
            return $p->resolve({ inline => 1, answer => Hearth::Contacts::Merge::answer($st, $tier) });
        };
        Mojo::IOLoop->timer(0 => $tick);
        return $p;
    }
    my $id = $c->my_id // return Mojo::Promise->reject([ 403, 'No account for this request.' ]);
    my $store = eval { $c->app->merges } or return Mojo::Promise->reject([ 503, 'The merge could not be queued (the database did not answer).' ]);
    my ($open) = eval { grep { $_->{state} =~ /^(?:queued|running)$/ } $store->list($id, limit => 5) };
    return Mojo::Promise->reject([ 409, "A Merge all of yours is $open->{state} already (merge $open->{merge_id}); wait for it to finish.", merge_id => $open->{merge_id} + 0, status_path => "/api/v1/contacts/merges/$open->{merge_id}" ]) if $open;
    my $mid = eval { $store->add(account_id => $id, email => $c->me, tier => $tier, plan => $plan) } or return Mojo::Promise->reject([ 503, 'The merge could not be queued (the database did not answer): ' . _clean($@) ]);
    my $rid = eval { $c->app->requests->add(kind => 'contacts.merge', args => { merge_id => $mid + 0, account_id => $id + 0 }, asked_by => $c->me) };
    unless ($rid) { my $why = _clean($@); eval { $store->finish($mid, ok => 0, error => "could not queue the merge: $why") }; return Mojo::Promise->reject([ 503, "The merge could not be queued: $why" ]) }
    eval { $store->set_request($mid, $rid) };
    return Mojo::Promise->resolve({ inline => 0, row => $store->get($mid, $id) });
}
sub _tier_param ($v) { return (defined $v && lc($v) =~ /^(sure|likely)$/) ? $1 : undef }
sub merge_all ($c) {
    return $c->_page(sub {
        my $tier = _tier_param($c->param('tier')) // 'sure';
        return $c->render(text => "Confirm the merge first.\n", status => 400) unless ($c->param('confirm') // '') eq 'yes';
        return $c->_merge_all_p($tier)->then(sub ($t) {
            if (!$t->{inline}) {
                my $r = $t->{row};
                $c->flash(notice => sprintf('Merging %d %s pair%s in the background. This page follows it; you can leave it.', $r->{pairs_found}, $tier, $r->{pairs_found} == 1 ? '' : 's'));
                return $c->redirect_to('/merge/runs/' . $r->{merge_id});
            }
            my $r = $t->{answer};
            my $n = sub ($k, $w) { "$r->{$k} $w" . ($r->{$k} == 1 ? '' : 's') };
            $c->flash(notice => "Merged " . $n->(merged => 'pair') . " of the $tier tier" . ($r->{skipped} ? '; skipped ' . $n->(skipped => 'pair') . ': ' . join('; ', @{ $r->{reasons} }) : '') . '.');
            return $c->redirect_to('/merge');
        }, sub ($e) {
            $c->flash(error => ref $e eq 'ARRAY' ? $e->[1] : _clean($e));
            return $c->redirect_to(ref $e eq 'ARRAY' && $e->[3] ? '/merge/runs/' . $e->[3] : '/merge');
        });
    });
}
# a run as JSON (the API's contacts-merge-status; the page's status card reads the same): `pairs` and `reasons` say what
# became of each pair -- the same keys the answer of a run done in the request has
sub _merge_json ($c, $row, $full = 0) {
    my $id = $row->{merge_id} + 0;
    my $open = ($row->{state} // '') =~ /^(?:queued|running)$/;
    my %n = map { $_ => ($row->{$_} // 0) + 0 } qw(pairs_found position merged skipped);
    return { merge_id => $id, job_id => $id, state => $row->{state}, tier => $row->{tier}, pairs_found => $n{pairs_found},
             progress => { done => $n{position}, total => $n{pairs_found} }, merged => $n{merged}, skipped => $n{skipped},
             reasons => $row->{reasons} // [], ($full ? (pairs => $row->{results} // []) : ()), error => $row->{error},
             asked_at => _iso($row->{asked_at}), started_at => _iso($row->{started_at}), ended_at => _iso($row->{ended_at}),
             status_path => "/api/v1/contacts/merges/$id",
             summary => ($open ? sprintf('%d of %d pairs so far (%d merged, %d skipped)', $n{position}, $n{pairs_found}, $n{merged}, $n{skipped})
                               : sprintf('%d merged, %d skipped', $n{merged}, $n{skipped}) . ($row->{state} eq 'cancelled' ? sprintf(' (cancelled after %d of %d pairs)', $n{position}, $n{pairs_found}) : '')) };
}
sub merge_run ($c) {
    return $c->_page(sub {
        my $row = defined $c->my_id ? eval { $c->app->merges->get($c->param('id'), $c->my_id) } : undef;
        return $c->render(text => "No such merge.\n", status => 404) unless $row;
        $c->stash(run => $c->_merge_json($row, 1));
        return $c->render('merge_run');
    });
}
sub merge_run_cancel ($c) {
    my $id = $c->my_id;
    my $ok = defined $id ? eval { $c->app->merges->cancel($c->param('id'), $id) } : 0;
    $c->flash($ok ? (notice => 'Merge all stopped: the pairs merged so far stay merged.') : (error => 'That merge is not running any more.'));
    return $c->redirect_to('/merge/runs/' . $c->param('id'));
}
# not one person: each card remembers the other's UID (X-HEARTH-NOT-DUP), so the pair stays apart whichever of the
# two is edited, exported or synced later -- the page keeps nothing of its own. Both writes carry If-Match; one
# card naming the other is already enough for the page, so a second write refused leaves the pair skipped anyway
sub not_duplicates ($c) {
    return $c->_page(sub {
        my ($one, $two) = map { $c->_find($c->param($_) // '') } qw(a b);
        return $c->render(text => "a and b must name two contacts.\n", status => 400) unless $one && $two && $one->{uid} ne $two->{uid};
        my $ok = $c->_rewrite($one, $one->{etag}, sub ($card) { $card->add_not_dup($two->{uid}) }, undef)
              && $c->_rewrite($two, $two->{etag}, sub ($card) { $card->add_not_dup($one->{uid}) }, undef);
        $c->flash(notice => "$one->{name} and $two->{name} are not the same person; they will not be proposed again.") if $ok;
        return $c->redirect_to('/merge');
    });
}
# ---- the contacts' AI: the state, the checks, the consent ---------------------------------------------------------------
# what the page shows of the AI: off (features.contacts.ai.enabled false: nothing), unconfigured (no AI service for this node),
# unavailable (the database that keeps the agreement did not answer), consent (the notice with Agree), on (Ask the AI)
sub ai_state ($c) {
    return { mode => 'off' } unless $c->app->ai_enabled;
    my $ai = $c->app->ai;
    unless ($ai->configured) {
        # why, for an administrator (the page says it to them; everyone else gets the short sentence)
        my $d = Hearth::Contacts::AI::diagnose(cfg => $c->app->hearth, client => $ai->client);
        return { mode => 'unconfigured', ($c->is_admin ? (why => $d->{why}, fix => $d->{fix}) : ()) };
    }
    my $id = $c->current->{account_id};
    return { mode => 'unavailable' } unless defined $id && $id =~ /^\d+$/;
    my $st = eval { $c->app->consent->state($id) } or return { mode => 'unavailable' };
    return { mode => 'on' } if $st->{agreed};
    return { mode => 'consent', notice => Hearth::Contacts::AI::Consent::notice_body(), sha => Hearth::Contacts::AI::Consent::notice_sha256() };
}
# the checks every AI call passes first, answering JSON in sentences: 503 no AI here, 409 consent needed (the notice and its
# sha ride along, so a client can show it and agree); returns ($ai, $account_id) or answers and returns nothing
sub _ai_ready ($c, $need_consent = 1) {
    my $fail = sub (@a) { $c->_jerr(@a); return () };      # an empty list, so `my ($ai, $id) = $c->_ai_ready or return` returns
    return $fail->(503, 'no AI here: this server has no AI service for the contacts') unless $c->app->ai_enabled;
    my $ai = $c->app->ai;
    return $fail->(503, 'no AI here: this server has no AI service (fleet.ai, or hearth enable ai)') unless $ai->configured;
    my $id = $c->current->{account_id};
    return $fail->(403, 'no account for this request') unless defined $id && $id =~ /^\d+$/;
    if ($need_consent) {
        my $st = eval { $c->app->consent->state($id) } or return $fail->(503, 'the database that keeps your agreement did not answer; try again in a moment');
        return $fail->(409, 'consent needed: agree to the notice first (POST /api/ai/consent with its sha)', consent_required => \1,
                       notice => Hearth::Contacts::AI::Consent::notice_body(), sha => Hearth::Contacts::AI::Consent::notice_sha256()) unless $st->{agreed};
    }
    return ($ai, $id);
}
# the page's Agree / Withdraw (POST /ai/consent, back to /merge)
sub ai_consent ($c) {
    return $c->_page(sub {
        my $id = $c->current->{account_id};
        return $c->render(text => "No account for this request.\n", status => 403) unless defined $id && $id =~ /^\d+$/;
        my $store = eval { $c->app->consent } or do { $c->flash(error => 'The database that keeps your agreement did not answer; try again in a moment.'); return $c->redirect_to('/merge') };
        my $withdraw = ($c->param('action') // '') eq 'withdraw';
        my $ok = eval { $withdraw ? $store->withdraw($id) : $store->record($id, $c->param('sha') // '') };
        if ($@) { $c->flash(error => 'The database that keeps your agreement did not answer; try again in a moment.') }
        elsif (!$ok) { $c->flash(error => 'The notice has changed: read it again before agreeing.') }
        else { $c->flash(notice => $withdraw ? 'The AI is off for you: nothing more is sent.' : 'You agreed to the notice. Ask the AI is ready.') }
        return $c->redirect_to('/merge');
    });
}
# a card as the model gets it: the fields the notice names and nothing else
sub _ai_card ($r) {
    return { uid => $r->{uid}, name => $r->{name}, nickname => $r->{nickname}, emails => [ map { $_->{value} } @{ $r->{emails} } ], tels => [ map { $_->{value} } @{ $r->{tels} } ],
             org => $r->{org}, birthday => ($r->{bday} // '') };
}
# a pair as JSON: the two cards in brief, keep/drop by uid, the tier, the reasons
sub _pair_json ($p) {
    my $brief = sub ($r) { { uid => $r->{uid}, name => $r->{name}, email => $r->{email}, tel => $r->{tel}, org => $r->{org}, updated => ($r->{card}->rev // '') } };
    return { keep => $p->{a}{uid}, keep_name => $p->{a}{name}, drop => $p->{b}{uid}, drop_name => $p->{b}{name}, a => $brief->($p->{a}), b => $brief->($p->{b}),
             tier => $p->{tier}, confidence => $p->{confidence} + 0, why => $p->{why}, (exists $p->{ai_verdict} ? (ai_verdict => $p->{ai_verdict}) : ()) };
}
# ---- import and export ---------------------------------------------------------------------------------------
# Importing (docs/contacts.md "Importing"): the page's form and the API's contacts-import meet in _import_take. The upload
# is looked at quickly (Hearth::Contacts::Import::scan: vCards or Google's CSV, how many cards, with an email, with a
# phone, the first problems); a file of up to INLINE_MAX cards that can be written in about ten seconds is imported here
# and now over CardDAV as the account, the row recorded done; anything bigger goes into contacts.imports with its bytes
# and a fleet request of kind contacts.import brings the worker on the node whose Radicale is live to it within the
# minute (Hearth::Contacts::request_import). The answer comes at once either way: the page's status card follows the
# row, the API answers 202 with it. An account sees its own imports only.
use constant IMPORTS_IN_FLIGHT => 3;     # queued or running imports an account may have at once
use constant INLINE_MS => 8000;          # the time a small import may take inside the request (estimated, below)
sub my_id ($c) { my $id = ($c->current // {})->{account_id}; return (defined $id && $id =~ /^\d+$/) ? $id + 0 : undef }
sub imports ($c) { return $c->app->imports }
# what a CardDAV PUT costs Radicale: ~10 ms, and a look at every card of the collection for a clash of UIDs (~0.18 ms a
# card, measured on Radicale 3.6): 200 cards into an empty book ~2 s, into one of 3,000 cards ~110 s -- queued then
sub _inline_ok ($cards, $existing) { return $cards <= Hearth::Contacts::Import::INLINE_MAX && $cards * (10 + 0.18 * $existing) <= INLINE_MS ? 1 : 0 }
# the bytes, the file's name and the book's slug -> a promise of { row, inline, result, scan }, rejected with [ $status, 'why' ].
# The scan runs on the event loop a slice at a time (Hearth::Contacts::Import::scan_p), so a 50 MB upload -- or a hostile one
# of nothing but broken blocks -- never holds the daemon for more than a few dozen milliseconds at a time. The bytes are read
# as they are (no decoded copy): the request holds the upload once, and the database row's copy while it is written.
sub _import_take_p ($c, $bytes, $name, %o) {
    require Mojo::Promise;
    my $id = $c->my_id // return Mojo::Promise->reject([ 403, 'No account for this request.' ]);
    return Mojo::Promise->reject([ 400, 'Choose a .vcf or .csv file first.' ]) unless defined $bytes && length $bytes;
    return Mojo::Promise->reject([ 400, 'The file is too big (50 MB at most).' ]) if length $bytes > Hearth::Contacts::Import::MAX_BYTES;
    $name = ($name // '') =~ s{.*[\\/]}{}r; $name =~ s/^\s+|\s+$//g; $name = substr($name, 0, 200) if length $name > 200;
    return Hearth::Contacts::Import::scan_p(bytes => $bytes, name => $name)->then(
        sub ($scan) { my ($t, $status, $err) = $c->_import_take($bytes, $name, $scan, %o); return $err ? Mojo::Promise->reject([ $status, $err ]) : $t },
        sub ($e) { my $m = _clean(Hearth::Util::errmsg($e)); return Mojo::Promise->reject([ 400, ucfirst($m) =~ s/\.?$/./r ]) });
}
# the scanned upload taken in: ({ row, inline, result, scan }, undef) or (undef, $status, 'why')
sub _import_take ($c, $bytes, $name, $scan, %o) {
    my $id = $c->my_id // return (undef, 403, 'No account for this request.');
    $name = $scan->{kind} eq 'csv' ? 'contacts.csv' : 'contacts.vcf' unless length $name;
    my $slug = defined $o{book} && length $o{book} ? $o{book} : undef;
    my $books = eval { $c->books } or return (undef, 503, 'The contacts server did not answer: ' . _clean($@));
    my ($book) = defined $slug ? (grep { $_->{slug} eq $slug } @{ $books->{live} }) : ();
    return (undef, 404, 'No such address book.') if defined $slug && !$book;
    my $store = eval { $c->imports };      # undef: no database -- a small file is still imported, a big one cannot be queued
    my %row = (account_id => $id, email => $c->me, file_name => $name, size => length $bytes, kind => $scan->{kind}, cards_found => $scan->{cards},
               with_email => $scan->{with_email}, with_phone => $scan->{with_phone}, book => $slug);
    if ($scan->{cards} <= Hearth::Contacts::Import::INLINE_MAX) {
        my $rows = eval { $c->rows } or return (undef, 503, 'The contacts server did not answer: ' . _clean($@));
        if (_inline_ok($scan->{cards}, scalar @$rows)) {
            # small: written now, as the account; the row says done
            my $into = $book // eval { $c->default_book } or return (undef, 503, 'The contacts server did not answer: ' . _clean($@));
            my $r = $c->_import_now($bytes, $name, $into, $scan);
            return (undef, 503, $r->{error}) if $r->{error};
            my $row = $store && eval {
                my $iid = $store->add(%row, bytes => undef);
                $store->take($iid, node => 'web', lease => 60);
                $store->save($iid, (map { $_ => $r->{$_} } qw(added failed)), skipped => $r->{existed}, position => $r->{cards}, errors => $r->{errors}, failed_cards => $r->{failed_cards}, book => $r->{book}{slug}, book_name => $r->{book}{name});
                $store->finish($iid, ok => 1);
                $store->get($iid, $id);
            };
            $c->app->log->warn('contacts import: the row could not be recorded: ' . ($@ ? Hearth::Util::errmsg($@) : 'no database')) unless $row;
            return ({ row => $row, inline => 1, result => $r, scan => $scan }, undef);
        }
    }
    # big: the bytes go to the database, the worker on the node whose Radicale is live takes them within the minute
    return (undef, 503, 'The import could not be queued (the database did not answer).') unless $store;
    my $waiting = eval { $store->in_flight($id) } // 0;
    return (undef, 429, sprintf('You have %d import%s waiting or running already; wait for %s to finish.', $waiting, $waiting == 1 ? '' : 's', $waiting == 1 ? 'it' : 'them')) if $waiting >= IMPORTS_IN_FLIGHT;
    my $iid = eval { $store->add(%row, bytes => $bytes) } or return (undef, 503, 'The import could not be queued (the database did not answer): ' . _clean($@));
    my $rid = eval { $c->app->requests->add(kind => 'contacts.import', args => { import_id => $iid + 0, account_id => $id + 0 }, asked_by => $c->me) };
    unless ($rid) {
        my $why = Hearth::Util::errmsg($@);
        eval { $store->finish($iid, ok => 0, error => "could not queue the import: $why") };
        return (undef, 503, 'The import could not be queued: ' . _clean($why));
    }
    eval { $store->set_request($iid, $rid) };
    return ({ row => $store->get($iid, $id), inline => 0, scan => $scan }, undef);
}
# a small file's cards into the book now, over CardDAV as the account: { cards, added, existed, failed, book, errors, failed_cards } or { error }
sub _import_now ($c, $bytes, $name, $book, $scan) {
    my $text = Hearth::Contacts::Import::decode_text($bytes);
    my %have = map { $_->{uid} => 1 } grep { length $_->{uid} } @{ $c->rows }, @{ (eval { $c->trash_rows }) // [] };
    my $w = Hearth::Contacts::Import->new(dav => $c->app->dav, email => $c->me);
    $w->{book} = $book; $w->{have} = \%have;
    my $st = eval { $w->run(next => Hearth::Contacts::Import::cards(text => \$text, kind => $scan->{kind})) } or return { error => 'The contacts server refused the import: ' . _clean($@) };
    return { cards => $st->{position}, added => $st->{added}, existed => $st->{skipped}, failed => $st->{failed}, book => { slug => $book->{slug}, name => $book->{name} }, errors => $st->{errors}, failed_cards => $st->{failed_cards} };
}
sub _iso ($t) { return undef unless defined $t && $t =~ /^\d+$/; my @g = gmtime $t; return sprintf('%04d-%02d-%02dT%02d:%02d:%02dZ', $g[5] + 1900, $g[4] + 1, $g[3], $g[2], $g[1], $g[0]) }
# a row as the API and the page's script see it (docs/api.md, contacts-import-status)
sub _import_json ($c, $row) {
    my $id = defined $row->{import_id} ? $row->{import_id} + 0 : undef;
    my $open = ($row->{state} // '') =~ /^(?:queued|running)$/;
    my %n = map { $_ => ($row->{$_} // 0) + 0 } qw(cards_found with_email with_phone position added skipped updated failed);
    return { import_id => $id, state => $row->{state}, file => $row->{file_name}, size => ($row->{size} // 0) + 0, kind => $row->{kind} // 'vcard',
             cards_found => $n{cards_found}, with_email => $n{with_email}, with_phone => $n{with_phone},
             book => ((defined $row->{book} || defined $row->{book_name}) ? { slug => $row->{book}, name => $row->{book_name} } : undef),
             progress => { done => $n{position}, total => $n{cards_found} },
             added => $n{added}, skipped => $n{skipped}, updated => $n{updated}, failed => $n{failed},
             errors => [ map { { card => ($_->{card} // 0) + 0, name => $_->{name}, why => $_->{why} } } @{ $row->{errors} // [] } ],
             error => $row->{error}, asked_at => _iso($row->{asked_at}), started_at => _iso($row->{started_at}), ended_at => _iso($row->{ended_at}),
             status_path => (defined $id ? "/api/v1/contacts/imports/$id" : undef),
             failed_cards_path => ($row->{has_failed_cards} && defined $id ? "/api/v1/contacts/imports/$id/failed" : undef),
             summary => ($open ? sprintf('%d of %d cards so far', $n{position}, $n{cards_found}) : Hearth::Contacts::Import::summary($row)) };
}
sub import_form ($c) {
    return $c->_page(sub {
        my $id = $c->my_id;
        my $rows = defined $id ? eval { [ $c->imports->list($id, limit => 20) ] } : undef;
        $c->stash(books => $c->books, imports => [ map { $c->_import_json($_) } @{ $rows // [] } ], unavailable => ($rows ? 0 : 1), one => undef);
        return $c->render('import');
    });
}
sub import_status ($c) {
    return $c->_page(sub {
        my $row = defined $c->my_id ? eval { $c->imports->get($c->param('id'), $c->my_id) } : undef;
        return $c->render(text => "No such import.\n", status => 404) unless $row;
        $c->stash(books => $c->books, imports => [], unavailable => 0, one => $c->_import_json($row));
        return $c->render('import');
    });
}
sub do_import ($c) {
    my $up = $c->req->upload('file');
    my ($bytes, $name) = $up && $up->size ? ($up->slurp, $up->filename) : (undef, undef);
    $c->render_later;
    $c->_import_take_p($bytes, $name, book => $c->param('book'))->then(sub ($t) {
        return if $c->_gone;
        if ($t->{inline}) {
            my $r = $t->{result};
            $c->flash(notice => sprintf('Imported %d contact%s into %s%s%s.', $r->{added}, $r->{added} == 1 ? '' : 's', $r->{book}{name}, $r->{existed} ? " ($r->{existed} already there)" : '', $r->{failed} ? ", $r->{failed} refused by the server" : ''));
            return $c->redirect_to($r->{failed} && $t->{row} ? '/import/' . $t->{row}{import_id} : '/');
        }
        my $row = $t->{row};
        $c->flash(notice => sprintf('%d contact%s found in %s (%s): importing in the background. This page follows it; you can leave it.', $row->{cards_found}, $row->{cards_found} == 1 ? '' : 's', $row->{file_name}, Hearth::App::human_size($row->{size})));
        return $c->redirect_to('/import/' . $row->{import_id});
    }, sub ($e) {
        return if $c->_gone;
        my (undef, $err) = ref $e eq 'ARRAY' ? @$e : (500, 'Something went wrong: ' . _clean($e));
        $c->flash(error => $err);
        return $c->redirect_to('/import');
    })->catch(sub ($e) { return if $c->_gone; $c->app->log->error('contacts import: ' . _clean($e)); $c->reply->exception($e) unless $c->res->code });
    return undef;
}
sub import_cancel ($c) {
    my $id = $c->my_id;
    my $ok = defined $id ? eval { $c->imports->cancel($c->param('id'), $id) } : 0;
    $c->flash($ok ? (notice => 'Import cancelled: the cards written so far stay.') : (error => 'That import is not running any more.'));
    return $c->redirect_to('/import/' . $c->param('id'));
}
sub _failed_vcf ($c) {
    my $id = $c->my_id // return undef;
    my $t = eval { $c->imports->failed_cards($c->param('id'), $id) };
    return undef unless defined $t && length $t;
    $c->res->headers->content_disposition(sprintf('attachment; filename="import-%d-failed.vcf"', $c->param('id')));
    $c->res->headers->cache_control('no-store');
    return $c->render(data => $t, format => 'vcf');
}
sub import_failed ($c) { return $c->_failed_vcf // $c->render(text => "No failed cards kept for this import.\n", status => 404) }
# ---- export (docs/contacts.md "Exporting"): the file the page's buttons and the API's contacts-export download ----------------
sub _export_args ($c) {
    my $f = lc($c->param('format') // '');
    $f = 'vcf' if $f eq '' || $f eq 'vcard';
    $f = 'md' if $f eq 'markdown';
    return (error => [ 400, 'format is vcf, csv or md' ]) unless Hearth::Contacts::Export::valid_format($f);
    my %o = (format => $f, map { $_ => _trim($c->param($_)) } qw(q label book));
    $o{starred} = ($c->param('starred') // '') =~ /^(?:1|true|yes|on)$/i ? 1 : 0;
    $o{bom} = ($c->param('bom') // '') =~ /^(?:1|true|yes|on)$/i ? 1 : 0;
    return (error => [ 404, 'No such address book.' ]) if length $o{book} && !grep { $_->{slug} eq $o{book} } @{ $c->books->{live} };
    return %o;
}
# the file streamed: the headers, then a few hundred cards at a time (write_chunk), so a big book never sits in memory twice
sub _send_export ($c, %o) {
    my $rows = Hearth::Contacts::Export::filter($c->rows, %o);
    my $title = join ' ', grep { length } ($o{book} ? (map { $_->{name} } grep { $_->{slug} eq $o{book} } @{ $c->books->{live} }) : ()), $o{label}, ($o{starred} ? 'favorites' : ()), $o{q};
    my $x = Hearth::Contacts::Export->new(%o, rows => $rows, title => $title);
    my $h = $c->res->headers;
    $h->content_type($x->content_type);
    $h->content_disposition($x->disposition);
    $h->cache_control('no-store');
    $h->header('X-Hearth-Contacts' => $x->count);
    my $next = $x->chunks(per => 250);
    my $drain; $drain = sub ($c, @) {
        my $b = $next->();
        if (defined $b) { $c->write_chunk($b, $drain) } else { undef $drain; $c->write_chunk('') }
    };
    $c->on(finish => sub { undef $drain });
    return $c->$drain;
}
sub export ($c) {
    return $c->_page(sub {
        my %o = $c->_export_args;
        return $c->render(text => "$o{error}[1]\n", status => $o{error}[0]) if $o{error};
        return $c->_send_export(%o);
    });
}
sub api_export ($c) {
    return $c->_api_page(sub {
        my %o = $c->_export_args;
        return $c->_jerr(@{ $o{error} }) if $o{error};
        return $c->_send_export(%o);
    });
}
sub export_page ($c) {
    return $c->_page(sub {
        my %o = map { $_ => _trim($c->param($_)) } qw(q label book);
        my $rows = Hearth::Contacts::Export::filter($c->rows, %o);
        my $qs = join '&', map { "$_=" . Mojo::Util::url_escape(Mojo::Util::encode('UTF-8', $o{$_})) } grep { length $o{$_} } qw(book label q);
        $c->stash(books => $c->books, ex => \%o, ex_count => scalar @$rows, ex_qs => $qs, q => (length $o{q} ? $o{q} : undef), label => (length $o{label} ? $o{label} : undef));
        return $c->render('export');
    });
}

# ---- the JSON family, /api/... (the header above; docs/contacts.md "The JSON routes") ----------------------------------------
# What the page does, answered as JSON for the API's relay (Hearth::API::Contacts) and for a script with a token: the same CardDAV
# reads and writes as the account, the same checks (_check_fields), the same cards written (_apply) -- so a phone, the page and a
# call never disagree. Every answer is JSON (a card as text/vcard where asked), every error { error }.
sub _b ($v) { return $v ? \1 : \0 }
sub _jerr ($c, $status, $msg, %more) { $c->res->headers->cache_control('no-store'); $c->render(json => { error => $msg, %more }, status => $status); return undef }
sub _jbody ($c) {
    my $raw = $c->req->body // '';
    return {} unless $raw =~ /\S/;
    my $j = eval { $c->req->json };
    return $j if ref $j eq 'HASH';
    return $c->_jerr(400, 'the body must be a JSON object');
}
# the cards first, as the page has it: a Radicale that will not answer is a 503 in words
sub _api_page ($c, $code, %o) {
    $c->render_later;
    $c->_load_p(%o)->then(sub (@) { return if $c->_gone; $c->res->headers->cache_control('no-store'); return $code->() }, sub ($e) { return if $c->_gone; return $c->_jerr(503, 'The contacts server did not answer: ' . _clean($e)) })
      ->catch(sub ($e) { return $c->app->log->info('contacts: the client left before its answer: ' . _clean($e)) if $c->_gone; $c->app->log->error('contacts: ' . _clean($e)); $c->_jerr(500, 'Something went wrong: ' . _clean($e)) unless $c->res->code });
    return undef;
}
sub _typed_json ($e) { return { value => $e->{value}, type => $e->{type}, pref => _b($e->{pref}), (length($e->{label} // '') ? (label => $e->{label}) : ()) } }
# a row of the list as the API's summary: the fields the list shows, the first email and phone on their own for a table
sub _card_summary ($r) {
    my $card = $r->{card};
    return { uid => $r->{uid}, name => $r->{name}, email => $r->{email}, tel => $r->{tel}, emails => [ map { _typed_json($_) } @{ $r->{emails} } ], tels => [ map { _typed_json($_) } @{ $r->{tels} } ],
             org => $r->{org}, title => $r->{title}, nickname => $r->{nickname}, starred => _b($r->{starred}), labels => $r->{labels}, birthday => ($r->{bday} // ''),
             has_photo => _b($r->{photo} || $r->{photo_uri}), book => $r->{book}{slug}, updated => $card->rev, etag => $r->{etag} };
}
# the whole card
sub _card_json ($r, $trashed = 0) {
    my $card = $r->{card};
    my $photo = $card->photo;
    return { %{ _card_summary($r) }, n => $card->n, org_units => [ $card->org_units ], urls => [ map { { value => $_->{value}, type => $_->{type} } } $card->urls ],
             addresses => [ map { my $a = $_; +{ map { $_ => $a->{$_} } qw(type pobox ext street city region code country text) } } $card->adrs ], note => $card->note,
             photo => ($photo ? ($photo->{data} ? { mime => $photo->{mime}, bytes => length $photo->{data} } : { uri => $photo->{uri} }) : undef),
             trashed => ($trashed ? ($card->trashed // '') : undef), version => $card->version };
}
# a list field of the body -- emails, tels, urls: strings ("ann@example.com") or { value, type, pref } -- as the form gives it
sub _json_list ($list, $types) {
    return undef unless ref $list eq 'ARRAY';
    my %ok = map { $_->[0] => 1 } @$types;
    my @out;
    for my $e (@$list) {
        my ($v, $t, $p) = ref $e eq 'HASH' ? ($e->{value}, $e->{type}, $e->{pref}) : (ref $e ? (undef) : ($e, undef, undef));
        $v = _trim($v);
        next unless length $v;
        push @out, { value => $v, type => ($ok{ lc($t // '') } ? lc $t : 'other'), pref => ($p ? 1 : 0) };
    }
    $out[0]{pref} = 1 if @out && !grep { $_->{pref} } @out;
    return \@out;
}
# the form's fields from a JSON body, over the stored card's (a key left out keeps its value; nothing stored for a new card):
# given, family, prefix, additional, suffix (or `name` as one piece), nickname, org, title, birthday, note, emails, tels, urls,
# addresses [{ street, city, region, code, country, type }], labels. Checked as the form is; error => why not.
sub _json_fields ($b, $card = undef) {
    my %f;
    my $n = $card ? $card->n : {};
    for my $k (qw(prefix given additional family suffix)) { return (error => "$k is text") if ref $b->{$k}; $f{$k} = exists $b->{$k} ? _trim($b->{$k}) : ($n->{$k} // '') }
    for my $k ([ nickname => sub { $card->nickname } ], [ org => sub { $card->org } ], [ title => sub { $card->title } ], [ birthday => sub { $card->bday }, 'bday' ]) {
        my ($key, $have, $into) = @$k; $into //= $key;
        return (error => "$key is text") if ref $b->{$key};
        $f{$into} = exists $b->{$key} ? _trim($b->{$key}) : ($card ? $have->() : '');
    }
    return (error => 'note is text') if ref $b->{note};
    $f{note} = exists $b->{note} ? (($b->{note} // '') =~ s/\r\n?/\n/gr =~ s/^\s+|\s+$//gr) : ($card ? $card->note : '');
    for my $k ([ emails => \@EMAIL_TYPES, sub { [ $card->emails ] } ], [ tels => \@TEL_TYPES, sub { [ $card->tels ] } ], [ urls => \@EMAIL_TYPES, sub { [ $card->urls ] } ]) {
        my ($key, $types, $have) = @$k;
        if (exists $b->{$key}) { $f{$key} = _json_list($b->{$key}, $types) // return (error => "$key is a list of addresses, or of { value, type }") }
        else { $f{$key} = $card ? [ map { { value => $_->{value}, type => $_->{type}, pref => $_->{pref} } } @{ $have->() } ] : [] }
    }
    if (exists $b->{addresses}) {
        return (error => 'addresses is a list of { street, city, region, code, country, type }') unless ref $b->{addresses} eq 'ARRAY' && !grep { ref $_ ne 'HASH' } @{ $b->{addresses} };
        my @adr;
        for my $a (@{ $b->{addresses} }) {
            my %one = map { $_ => _trim($a->{$_}) } qw(pobox ext city region code country);
            $one{street} = ($a->{street} // '') =~ s/\r\n?/\n/gr =~ s/^\s+|\s+$//gr;
            $one{type} = lc($a->{type} // '') =~ /^(home|work)$/ ? $1 : 'other';
            push @adr, \%one if grep { length } @one{qw(pobox ext street city region code country)};
        }
        $f{adrs} = \@adr;
    }
    else { $f{adrs} = $card ? [ $card->adrs ] : [] }
    if (exists $b->{labels}) { return (error => 'labels is a list of names') unless ref $b->{labels} eq 'ARRAY'; $f{labels} = [ grep { length } map { _trim($_) =~ s/,/ /gr } grep { !ref } @{ $b->{labels} } ] }
    else { $f{labels} = $card ? [ $card->labels ] : [] }
    my $parts = join ' ', grep { length } @f{qw(prefix given additional family suffix)};
    return (error => 'name is text') if ref $b->{name};
    $f{fn} = length $parts ? $parts : exists $b->{name} ? _trim($b->{name}) : ($card ? $card->fn : '');
    $f{photo_remove} = 0;
    if (exists $b->{photo}) {
        if (!defined $b->{photo}) { $f{photo_remove} = 1 }
        else { my ($p, $err) = photo_from_json($b->{photo}); return (error => $err) if $err; $f{photo} = $p }
    }
    return _check_fields(%f);
}
# ---- the photo (docs/contacts.md "The photo") -------------------------------------------------------------------------
use constant PHOTO_MAX => 2 * 1024 * 1024;
# what an image's first bytes say it is: JPEG, PNG, GIF or WebP (the four a phone and a browser both show), else undef
sub photo_mime ($bytes) { return $bytes =~ /^\xFF\xD8\xFF/ ? 'image/jpeg' : $bytes =~ /^\x89PNG/ ? 'image/png' : $bytes =~ /^GIF8/ ? 'image/gif' : $bytes =~ /^RIFF.{4}WEBP/s ? 'image/webp' : undef }
# the bytes checked: ({ mime, data }) or (undef, why not) -- the same words as the form's
sub photo_check ($bytes) {
    return (undef, 'The photo is empty.') unless defined $bytes && length $bytes;
    return (undef, 'The photo is too big (2 MB at most).') if length $bytes > PHOTO_MAX;
    my $mime = photo_mime($bytes) or return (undef, 'The photo must be a JPEG, PNG, GIF or WebP image.');
    return ({ mime => $mime, data => $bytes });
}
# `photo` of a JSON body: base64, a data: URI, or { data } with either
sub photo_from_json ($v) {
    $v = $v->{data} if ref $v eq 'HASH';
    return (undef, 'photo is base64, a data: URI, or { "data": ... } (null takes the photo off)') if !defined $v || ref $v;
    $v =~ s/^data:[^,]*;base64,//i;
    $v =~ s/\s+//g;
    return (undef, 'photo is not base64') unless length $v && $v =~ m{^[A-Za-z0-9+/_-]+=*$} && length($v) <= int(PHOTO_MAX * 4 / 3) + 8;
    $v =~ tr{-_}{+/};
    return photo_check(MIME::Base64::decode_base64($v));
}
# The trash and back (the page's Restore, the API's contacts-restore): a card of the trash goes into the first address book
# again, then leaves the trash. Done so that a second press never makes a second copy: a card of the same UID already in a
# live book (an earlier restore whose delete from the trash failed and was reported as a failure) is the restored card --
# only the copy in the trash is deleted, and the answer says so (already => 1); and once the card is in its book, a delete
# from the trash that finds the copy changed or gone (412, 404) is no failure: the contact is back, which is what was asked.
sub _from_trash ($c, $r) {
    my $book = $c->default_book;
    $r = Hearth::Contacts::Rows::own($r);
    my $dav = $c->app->dav;
    if (length $r->{uid} and my ($live) = grep { $_->{uid} eq $r->{uid} } @{ $c->rows }) {
        my $d = eval { $dav->delete($c->me, $r->{href}, etag => $r->{etag}) };
        $c->app->log->info('contacts: the trash copy of a restored card stays (' . _clean($@) . ')') unless $d;
        return { %{ Hearth::Contacts::Rows::own($live) }, already => 1 };
    }
    $r->{card}->set_trashed(undef);
    my $file = $r->{file};
    my $res = $dav->put($c->me, $book->{href} . Hearth::Calendar::DAV::esc($file), $r->{card}->to_string, create => 1);
    if ($res->{stale}) { $file = ($file =~ s/\.vcf$//r) . '-' . random_token(8, 'hex') . '.vcf'; $res = $dav->put($c->me, $book->{href} . Hearth::Calendar::DAV::esc($file), $r->{card}->to_string, create => 1) }
    die "the address book would not take the card back\n" if $res->{stale};
    my $d = eval { $dav->delete($c->me, $r->{href}, etag => $r->{etag}) };
    if (!$d || $d->{stale}) {
        # the card is back: a stale or missing copy in the trash is cleaned up without If-Match, and a copy that will not go is logged, not reported
        my $again = eval { $dav->delete($c->me, $r->{href}) };
        $c->app->log->info("contacts: $r->{name} is restored, its copy in the trash could not be deleted (" . _clean($@) . ')') unless $again;
    }
    return { %$r, book => $book, file => $file, href => $book->{href} . Hearth::Calendar::DAV::esc($file), etag => $res->{etag} };
}
# one change to a stored card written with If-Match; answers the 503 or 409 itself and returns nothing then, else the row with its new etag
sub _json_rewrite ($c, $r, $code) {
    $r = Hearth::Contacts::Rows::own($r);
    $code->($r->{card});
    $r->{card}->touch;
    my $res = eval { $c->app->dav->put($c->me, $r->{href}, $r->{card}->to_string, etag => $r->{etag}) };
    return $c->_jerr(503, 'The contacts server refused the change: ' . _clean($@)) unless $res;
    return $c->_jerr(409, "$r->{name} was changed somewhere else meanwhile; read it again first.") if $res->{stale};
    return _row({ %$r, etag => $res->{etag} });
}
sub _api_find ($c) {
    my $r = $c->_find($c->param('uid'));
    return $r // $c->_jerr(404, 'No such contact.');
}
sub _vcard_answer ($c, $r) {
    my $name = lc($r->{name}) =~ s/[^a-z0-9]+/-/gr =~ s/^-+|-+$//gr;
    $c->res->headers->content_disposition('attachment; filename="' . (substr($name, 0, 60) || 'contact') . '.vcf"');
    return $c->render(data => do { my $t = $r->{card}->export_string; utf8::encode($t); $t }, format => 'vcf');
}

sub api_books ($c) {
    return $c->_api_page(sub {
        my $books = $c->books;
        my %n; $n{ $_->{book}{slug} }++ for @{ $c->rows };
        my @items = map { { slug => $_->{slug}, name => $_->{name}, contacts => ($n{ $_->{slug} } // 0) + 0 } } @{ $books->{live} };
        my $trash = $books->{trash} ? { slug => $books->{trash}{slug}, name => $books->{trash}{name}, contacts => scalar @{ (eval { $c->trash_rows }) // [] } } : undef;
        return $c->render(json => { items => \@items, total => scalar @items, trash => $trash });
    });
}
sub api_list ($c) {
    return $c->_api_page(sub {
        my $q = _trim($c->param('q'));
        my $label = _trim($c->param('label'));
        my @rows = @{ $c->rows };
        @rows = grep { my $r = $_; grep { lc $_ eq lc $label } @{ $r->{labels} } } @rows if length $label;
        @rows = grep { $_->{starred} } @rows if $c->param('starred');
        if (length $q) {
            my $lq = lc $q;
            my $digits = $q =~ s/\D//gr;
            @rows = grep { my $r = $_;
                CORE::index(lc join("\n", $r->{name}, $r->{nickname}, $r->{org}, $r->{title}, (map { $_->{value} } @{ $r->{emails} }, @{ $r->{tels} }), @{ $r->{labels} }, $r->{card}->note), $lq) >= 0
                || (length $digits >= 3 && grep { CORE::index($_->{value} =~ s/\D//gr, $digits) >= 0 } @{ $r->{tels} }) } @rows;
        }
        my $limit = ($c->param('limit') // '') =~ /^\d+$/ ? $c->param('limit') + 0 : 100; $limit = 500 if $limit > 500; $limit = 1 if $limit < 1;
        my $offset = ($c->param('offset') // '') =~ /^\d+$/ ? $c->param('offset') + 0 : 0;
        my @page = @rows[ ($offset < @rows ? $offset : scalar @rows) .. ($offset + $limit - 1 < $#rows ? $offset + $limit - 1 : $#rows) ];
        return $c->render(json => { items => [ map { _card_summary($_) } @page ], total => scalar @rows, offset => $offset, limit => $limit, next => ($offset + $limit < @rows ? $offset + $limit : undef) });
    });
}
sub api_card ($c) {
    return $c->_api_page(sub {
        my $r = $c->_find($c->param('uid'));
        my $trashed = 0;
        if (!$r) { $r = $c->_find($c->param('uid'), eval { $c->trash_rows } // []); $trashed = 1 if $r }
        return $c->_jerr(404, 'No such contact.') unless $r;
        return $c->_vcard_answer($r) if ($c->req->headers->accept // '') =~ m{text/vcard|text/x-vcard};
        return $c->render(json => _card_json($r, $trashed));
    });
}
sub api_vcard ($c) {
    return $c->_api_page(sub {
        my $r = $c->_find($c->param('uid')) // $c->_find($c->param('uid'), eval { $c->trash_rows } // []);
        return $c->_jerr(404, 'No such contact.') unless $r;
        return $c->_vcard_answer($r);
    });
}
sub api_create ($c) {
    return $c->_api_page(sub {
        my $b = $c->_jbody // return;
        my %f = _json_fields($b);
        return $c->_jerr(400, $f{error}) if $f{error};
        my $uid = random_token(32, 'hex');
        my $card = _apply(Hearth::Contacts::VCard->new(uid => $uid), %f);
        $card->set_starred($b->{starred} ? 1 : 0) if exists $b->{starred};
        my $book = eval { $c->default_book } or return $c->_jerr(503, 'The contacts server did not answer: ' . _clean($@));
        my $file = Hearth::Contacts::Book::card_file($uid);
        my $r = eval { $c->app->dav->put($c->me, $book->{href} . $file, $card->to_string, create => 1) };
        return $c->_jerr(503, 'The contacts server refused the card: ' . ($r ? 'that name is taken; try again' : _clean($@))) if !$r || $r->{stale};
        return $c->render(json => _card_json(_row({ href => $book->{href} . $file, file => $file, etag => $r->{etag}, book => $book, card => $card, uid => $uid })), status => 201);
    });
}
sub api_update ($c) {
    return $c->_api_page(sub {
        my $r = $c->_api_find // return;
        my $b = $c->_jbody // return;
        my %f = _json_fields($b, $r->{card});
        return $c->_jerr(400, $f{error}) if $f{error};
        my $etag = defined $b->{etag} && length $b->{etag} ? "$b->{etag}" : $r->{etag};
        my $card = _apply($r->{card}, %f);
        $card->set_starred($b->{starred} ? 1 : 0) if exists $b->{starred};
        my $res = eval { $c->app->dav->put($c->me, $r->{href}, $card->to_string, etag => $etag) };
        return $c->_jerr(503, 'The contacts server refused the change: ' . _clean($@)) unless $res;
        if ($res->{stale}) {
            my $cur = $c->_current($r);
            return $c->_jerr(409, 'This contact was changed somewhere else after you read it; read it again before changing it.', current => ($cur ? _card_json($cur) : undef));
        }
        return $c->render(json => _card_json(_row({ %$r, etag => $res->{etag} })));
    });
}
sub api_remove ($c) {
    return $c->_api_page(sub {
        my $r = $c->_api_find // return;
        my $ok = eval { $c->_to_trash($r) };
        return $c->_jerr(503, 'Could not move it to the trash: ' . _clean($@)) unless $ok;
        return $c->render(json => { ok => \1, uid => $r->{uid}, trashed => \1, days => $c->app->trash_days });
    });
}
sub api_trash ($c) {
    return $c->_api_page(sub {
        my $rows = eval { $c->trash_rows };
        return $c->_jerr(503, 'The contacts server did not answer: ' . _clean($@)) unless $rows;
        return $c->render(json => { items => [ map { { %{ _card_summary($_) }, trashed => ($_->{card}->trashed // '') } } @$rows ], total => scalar @$rows, days => $c->app->trash_days });
    }, trash => 1);
}
sub api_restore ($c) {
    return $c->_api_page(sub {
        my $r = $c->_find($c->param('uid'), eval { $c->trash_rows } // []);
        return $c->_jerr(404, 'That contact is not in the trash.') unless $r;
        my $back = eval { $c->_from_trash($r) };
        return $c->_jerr(503, 'Could not restore it: ' . _clean($@)) unless $back;
        return $c->render(json => _card_json(_row($back)));
    });
}
sub api_labels ($c) {
    return $c->_api_page(sub {
        my $l = $c->label_counts;
        return $c->render(json => { items => $l, total => scalar @$l });
    });
}
sub api_label ($c) {
    return $c->_api_page(sub {
        my $r = $c->_api_find // return;
        my $b = $c->_jbody // return;
        my @new = grep { length && length($_) <= 100 && lc $_ ne 'starred' } map { _trim($_) =~ s/,/ /gr } grep { !ref } (ref $b->{labels} eq 'ARRAY' ? @{ $b->{labels} } : defined $b->{labels} ? ($b->{labels}) : ()), (defined $b->{label} && !ref $b->{label} ? ($b->{label}) : ());
        return $c->_jerr(400, 'labels is required: a list of names (1 to 100 characters each; Starred is the Favorites group)') unless @new;
        my %have = map { lc $_ => 1 } @{ $r->{labels} };
        my $row = $c->_json_rewrite($r, sub ($card) { $card->set_categories([ @{ $r->{labels} }, (grep { !$have{ lc $_ }++ } @new), ($card->starred ? 'Starred' : ()) ]) }) // return;
        return $c->render(json => { uid => $r->{uid}, labels => $row->{labels}, etag => $row->{etag} });
    });
}
sub api_unlabel ($c) {
    return $c->_api_page(sub {
        my $r = $c->_api_find // return;
        my $name = _trim($c->param('label'));
        return $c->_jerr(404, "$r->{name} does not carry the label \"$name\".") unless grep { lc $_ eq lc $name } @{ $r->{labels} };
        my $row = $c->_json_rewrite($r, sub ($card) { $card->set_categories([ (grep { lc $_ ne lc $name } @{ $r->{labels} }), ($card->starred ? 'Starred' : ()) ]) }) // return;
        return $c->render(json => { uid => $r->{uid}, labels => $row->{labels}, etag => $row->{etag} });
    });
}
sub api_star ($c) { return $c->_api_page(sub { my $r = $c->_api_find // return; my $row = $c->_json_rewrite($r, sub ($card) { $card->set_starred(1) }) // return; return $c->render(json => { uid => $r->{uid}, starred => \1, etag => $row->{etag} }) }) }
sub api_unstar ($c) { return $c->_api_page(sub { my $r = $c->_api_find // return; my $row = $c->_json_rewrite($r, sub ($card) { $card->set_starred(0) }) // return; return $c->render(json => { uid => $r->{uid}, starred => \0, etag => $row->{etag} }) }) }
# an import: a .vcf or Google CSV as a multipart `file` (and `book`), as JSON { text, book, name }, or as the raw body
# (?name=&book=). A file the request can take is imported now: 200 with the counts, as always, and the row's id and state;
# a bigger one is queued: 202 with the row (docs/api.md, contacts-import).
sub api_import ($c) {
    $c->res->headers->cache_control('no-store');
    my ($raw, $name, $slug);
    if (my $up = $c->req->upload('file')) {
        return $c->_jerr(400, 'The file is too big (50 MB at most).') if $up->size > Hearth::Contacts::Import::MAX_BYTES;
        $raw = $up->slurp; $name = $up->filename // ''; $slug = $c->param('book');
    }
    elsif (($c->req->headers->content_type // '') =~ m{^application/json}) {
        my $b = $c->_jbody // return;
        return $c->_jerr(400, 'text is required: the contents of a .vcf (or a Google CSV export)') unless defined $b->{text} && !ref $b->{text} && length $b->{text};
        $raw = $b->{text}; $name = $b->{name} // ''; $slug = $b->{book};
        utf8::encode($raw) if utf8::is_utf8($raw);
    }
    else { $raw = $c->req->body // ''; $name = $c->param('name') // ''; $slug = $c->param('book') }
    return $c->_jerr(400, 'The body is too big (50 MB at most).') if length $raw > Hearth::Contacts::Import::MAX_BYTES;
    return $c->_jerr(400, 'Nothing to import: send a .vcf (vCard 3.0 or 4.0) or a Google Contacts CSV export.') unless $raw =~ /\S/;
    $c->render_later;
    $c->_import_take_p($raw, $name, book => $slug)->then(sub ($t) {
        return if $c->_gone;
        my $row = $t->{row};
        if ($t->{inline}) {
            my $r = $t->{result};
            return $c->render(json => { ok => \1, cards => $r->{cards} + 0, added => $r->{added} + 0, existed => $r->{existed} + 0, failed => $r->{failed} + 0, book => $r->{book},
                                        import_id => ($row ? $row->{import_id} + 0 : undef), state => 'done', cards_found => $t->{scan}{cards} + 0,
                                        status_path => ($row ? "/api/v1/contacts/imports/$row->{import_id}" : undef) });
        }
        my $j = $c->_import_json($row);
        return $c->render(json => { ok => \1, cards => $j->{cards_found}, %$j }, status => 202);
    }, sub ($e) {
        return if $c->_gone;
        my ($status, $err) = ref $e eq 'ARRAY' ? @$e : (500, 'Something went wrong: ' . _clean($e));
        $err = 'Nothing to import: the text holds no vCard and is not a Google Contacts CSV export.' if $status == 400 && $err =~ /^Nothing to import: the file holds no vCard/;
        return $c->_jerr($status, $err);
    })->catch(sub ($e) { return if $c->_gone; $c->app->log->error('contacts import: ' . _clean($e)); $c->_jerr(500, 'Something went wrong: ' . _clean($e)) unless $c->res->code });
    return undef;
}
sub api_imports ($c) {
    $c->res->headers->cache_control('no-store');
    my $id = $c->my_id // return $c->_jerr(403, 'No account for this request.');
    my $limit = ($c->param('limit') // '') =~ /^\d+$/ ? $c->param('limit') : 20;
    my $rows = eval { [ $c->imports->list($id, limit => $limit) ] } or return $c->_jerr(503, 'The imports are not available right now (the database did not answer).');
    return $c->render(json => { items => [ map { $c->_import_json($_) } @$rows ], total => scalar @$rows });
}
sub api_import_status ($c) {
    $c->res->headers->cache_control('no-store');
    my $id = $c->my_id // return $c->_jerr(403, 'No account for this request.');
    my $row = eval { $c->imports->get($c->param('id'), $id) };
    return $c->_jerr(503, 'The imports are not available right now (the database did not answer).') if $@;
    return $c->_jerr(404, 'No such import.') unless $row;
    return $c->render(json => $c->_import_json($row));
}
sub api_import_cancel ($c) {
    $c->res->headers->cache_control('no-store');
    my $id = $c->my_id // return $c->_jerr(403, 'No account for this request.');
    my $row = eval { $c->imports->get($c->param('id'), $id) };
    return $c->_jerr(503, 'The imports are not available right now (the database did not answer).') if $@;
    return $c->_jerr(404, 'No such import.') unless $row;
    return $c->_jerr(409, "The import is $row->{state} already: nothing to cancel.", state => $row->{state}) unless $row->{state} =~ /^(?:queued|running)$/;
    eval { $c->imports->cancel($row->{import_id}, $id) } or return $c->_jerr(409, 'The import ended meanwhile: nothing to cancel.');
    return $c->render(json => $c->_import_json($c->imports->get($row->{import_id}, $id)));
}
sub api_import_failed ($c) { return $c->_failed_vcf // $c->_jerr(404, 'No failed cards kept for this import.') }

# ---- Merge & fix as JSON: the tiers, a merge, every pair of a tier, not duplicates, the AI's suggestion, the consent -------------
# tier=sure|likely|ai|all, several with commas or repeated; sure and likely when left out. The ai tier asks the model (after
# the checks: 503 no AI here, 409 consent needed) for pairs the rules missed and for a verdict on the ones they found; what
# comes back is checked against the cards: both uids must be live cards, the pair not marked Not duplicates and not one the
# rules have, the confidence a number -- then it is the `ai` tier, marked as the AI's opinion.
sub _tiers_param ($c) {
    my %t; $t{ lc $_ }++ for grep { length } map { split /[,\s]+/ } @{ $c->every_param('tier') };
    return { sure => 1, likely => 1 } unless %t;
    return undef if grep { !/^(?:sure|likely|ai|all)$/ } keys %t;
    return { sure => 1, likely => 1, ai => 1 } if $t{all};
    return \%t;
}
sub api_duplicates ($c) {
    return $c->_api_page(sub {
        my $want = $c->_tiers_param // return $c->_jerr(400, 'tier is sure, likely, ai or all (several with commas); sure and likely when left out');
        my @rules = map { +{ %$_ } } @{ $c->duplicates };      # copies: the AI's verdicts go on these, not on the cache's pairs
        my $answer = sub ($ai_pairs = undef, $meta = undef) {
            my @items = ((grep { $want->{ $_->{tier} } } @rules), @{ $ai_pairs // [] });
            my %n; $n{ $_->{tier} }++ for @items;
            $c->render(json => { items => [ map { _pair_json($_) } @items ], total => scalar @items, tiers => { sure => ($n{sure} // 0) + 0, likely => ($n{likely} // 0) + 0, ai => ($n{ai} // 0) + 0 },
                                 ai => { asked => ($want->{ai} ? \1 : \0), %{ $meta // {} } } });
        };
        return $answer->() unless $want->{ai};
        my ($ai, $id) = $c->_ai_ready or return;
        my $rows = $c->rows;
        my %row = map { $_->{uid} => $_ } @$rows;
        my %known = map { join("\0", sort $_->{a}{uid}, $_->{b}{uid}) => $_ } @rules;
        $c->inactivity_timeout(240);
        $c->render_later;
        $ai->find_pairs_p(cards => [ map { _ai_card($_) } @$rows ], known => [ map { { a => $_->{a}{uid}, b => $_->{b}{uid}, why => join('; ', @{ $_->{why} }) } } @rules ], account_key => $id)->then(sub ($r) {
            return $c->_jerr(502, $r->{error}) unless $r->{ok};
            my @ai_pairs;
            for my $m (@{ $r->{pairs} }) {
                my ($x, $y) = @row{ $m->{a}, $m->{b} };
                next unless $x && $y && $x->{uid} ne $y->{uid};
                next if $x->{not_dup}{ $y->{uid} } || $y->{not_dup}{ $x->{uid} };       # the memory applies to the AI's pairs too
                next if $known{ join("\0", sort $x->{uid}, $y->{uid}) };
                my ($keep, $drop) = sort { ($a->{card}->rev // '') cmp ($b->{card}->rev // '') || $a->{uid} cmp $b->{uid} } $x, $y;
                push @ai_pairs, { a => $keep, b => $drop, tier => 'ai', confidence => $m->{confidence}, why => [ length $m->{why} ? $m->{why} : 'the AI thinks these are one person' ] };
            }
            for my $v (@{ $r->{verdicts} }) { my $p = $known{ join("\0", sort $v->{a}, $v->{b}) } or next; $p->{ai_verdict} = { verdict => $v->{verdict}, why => $v->{why} } }
            $c->app->log->info(sprintf 'contacts ai: pairs asked for %s: %d cards in %d batch%s, %d pairs from the model (%d kept), %d verdicts%s',
                Mojo::Util::sha1_sum($c->me), $r->{considered}, $r->{batches}, $r->{batches} == 1 ? '' : 'es', scalar @{ $r->{pairs} }, scalar @ai_pairs, scalar @{ $r->{verdicts} }, $r->{truncated} ? ' (the book was cut to the cap)' : '');
            $c->res->headers->cache_control('no-store');
            $answer->(\@ai_pairs, { considered => $r->{considered}, truncated => ($r->{truncated} ? \1 : \0), batches => $r->{batches} });
        })->catch(sub ($e) { $c->_jerr(502, 'the AI service could not be reached') });
    });
}
# two live cards from the body, by the names given: ($one, $two), or an answer and the empty list
sub _two_cards ($c, $b, $k1, $k2) {
    my @c = map { defined $b->{$_} && !ref $b->{$_} ? $c->_find("$b->{$_}") : undef } $k1, $k2;
    if (!$c[0] || !$c[1]) { $c->_jerr(400, "$k1 and $k2 must name two of your contacts by uid"); return () }
    if ($c[0]{uid} eq $c[1]{uid}) { $c->_jerr(400, "$k1 and $k2 name the same contact"); return () }
    return @c;
}
sub api_merge ($c) {
    return $c->_api_page(sub {
        my $b = $c->_jbody // return;
        my ($keep, $drop) = $c->_two_cards($b, 'keep', 'drop') or return;
        my $kept = eval { $c->_absorb_and_trash($keep, $drop) };
        return $c->_jerr(($@ =~ /changed somewhere else/ ? 409 : 503), _clean($@)) unless $kept;
        return $c->render(json => { ok => \1, kept => _card_json($kept), dropped => $drop->{uid}, trashed => \1, days => $c->app->trash_days });
    });
}
sub api_merge_all ($c) {
    return $c->_api_page(sub {
        my $b = $c->_jbody // return;
        my $tier = _tier_param($b->{tier} // 'sure') // return $c->_jerr(400, 'tier is sure (the default) or likely; the AI\'s pairs are never merged in bulk');
        return $c->_merge_all_p($tier)->then(sub ($t) {
            return $c->render(json => { ok => \1, %{ $t->{answer} } }) if $t->{inline};
            return $c->render(json => { ok => \1, %{ $c->_merge_json($t->{row}) } }, status => 202);
        }, sub ($e) { return ref $e eq 'ARRAY' ? $c->_jerr(@$e) : $c->_jerr(503, _clean($e)) });
    });
}
# a person's background Merge all runs: the list, one (with every pair's result), the cancel
sub api_merges ($c) {
    $c->res->headers->cache_control('no-store');
    my $id = $c->my_id // return $c->_jerr(403, 'No account for this request.');
    my $limit = ($c->param('limit') // '') =~ /^\d+$/ ? $c->param('limit') + 0 : 20;
    my @rows = eval { $c->app->merges->list($id, limit => $limit) };
    return $c->_jerr(503, 'The merge runs are not available right now (the database did not answer).') if $@;
    return $c->render(json => { items => [ map { $c->_merge_json($_) } @rows ], total => scalar @rows });
}
sub api_merge_status ($c) {
    $c->res->headers->cache_control('no-store');
    my $id = $c->my_id // return $c->_jerr(403, 'No account for this request.');
    my $row = eval { $c->app->merges->get($c->param('id'), $id) };
    return $c->_jerr(503, 'The merge runs are not available right now (the database did not answer).') if $@;
    return $c->_jerr(404, 'No such merge.') unless $row;
    return $c->render(json => $c->_merge_json($row, 1));
}
sub api_merge_cancel ($c) {
    $c->res->headers->cache_control('no-store');
    my $id = $c->my_id // return $c->_jerr(403, 'No account for this request.');
    my $row = eval { $c->app->merges->get($c->param('id'), $id) };
    return $c->_jerr(503, 'The merge runs are not available right now (the database did not answer).') if $@;
    return $c->_jerr(404, 'No such merge.') unless $row;
    return $c->_jerr(409, "The merge is $row->{state} already: nothing to cancel.", state => $row->{state}) unless $row->{state} =~ /^(?:queued|running)$/;
    eval { $c->app->merges->cancel($row->{merge_id}, $id) } or return $c->_jerr(409, 'The merge ended meanwhile: nothing to cancel.');
    return $c->render(json => $c->_merge_json($c->app->merges->get($row->{merge_id}, $id), 1));
}
sub api_not_duplicates ($c) {
    return $c->_api_page(sub {
        my $b = $c->_jbody // return;
        my ($one, $two) = $c->_two_cards($b, 'a', 'b') or return;
        $c->_json_rewrite($one, sub ($card) { $card->add_not_dup($two->{uid}) }) // return;
        $c->_json_rewrite($two, sub ($card) { $card->add_not_dup($one->{uid}) }) // return;
        return $c->render(json => { ok => \1, a => $one->{uid}, b => $two->{uid} });
    });
}
sub api_merge_suggest ($c) {
    return $c->_api_page(sub {
        my $b = $c->_jbody // return;
        my ($one, $two) = $c->_two_cards($b, 'a', 'b') or return;
        return $c->_jerr(409, "$one->{name} and $two->{name} are marked Not duplicates; nothing is asked about them") if $one->{not_dup}{ $two->{uid} } || $two->{not_dup}{ $one->{uid} };
        my ($ai, $id) = $c->_ai_ready or return;
        $c->inactivity_timeout(240);
        $c->render_later;
        $ai->suggest_p(a => _ai_card($one), b => _ai_card($two), account_key => $id)->then(sub ($r) {
            return $c->_jerr(502, $r->{error}) unless $r->{ok};
            $c->app->log->info('contacts ai: a merged card suggested for ' . Mojo::Util::sha1_sum($c->me));
            $c->res->headers->cache_control('no-store');
            $c->render(json => { ok => \1, a => $one->{uid}, b => $two->{uid}, suggestion => $r->{suggestion} });
        })->catch(sub ($e) { $c->_jerr(502, 'the AI service could not be reached') });
    });
}
# GET the state and the notice; POST {sha} agrees to today's words; DELETE withdraws. Answered without the cards (no Radicale needed)
# ---- for good: the trash emptied, one card of it destroyed (docs/contacts.md "The JSON routes"); each asks for confirm=true ----
sub _confirmed ($c) {
    my $v = $c->param('confirm');
    if (!defined $v) { my $b = eval { $c->req->json }; $v = ref $b eq 'HASH' ? $b->{confirm} : undef }
    return (defined $v && ($v eq '1' || lc("$v") eq 'true' || (ref $v && $v))) ? 1 : 0;
}
sub api_empty_trash ($c) {
    return $c->_api_page(sub {
        return $c->_jerr(400, 'Emptying the trash deletes every card in it for good: send confirm=true.') unless $c->_confirmed;
        my $rows = eval { $c->trash_rows };
        return $c->_jerr(503, 'The contacts server did not answer: ' . _clean($@)) unless $rows;
        my ($n, $bad) = (0, 0);
        for my $r (@$rows) { my $res = eval { $c->app->dav->delete($c->me, $r->{href}) }; ($res && !$res->{stale}) ? $n++ : $bad++ }
        return $c->render(json => { ok => _b(!$bad), deleted => $n, failed => $bad });
    });
}
sub api_destroy ($c) {
    return $c->_api_page(sub {
        return $c->_jerr(400, 'This deletes the card for good: send confirm=true.') unless $c->_confirmed;
        my $r = $c->_find($c->param('uid'), eval { $c->trash_rows } // []);
        return $c->_jerr(404, 'That contact is not in the trash (contacts-delete moves a card there first).') unless $r;
        my $res = eval { $c->app->dav->delete($c->me, $r->{href}, etag => $r->{etag}) };
        return $c->_jerr(503, 'Could not delete it: ' . _clean($@)) unless $res;
        return $c->_jerr(409, "$r->{name} changed meanwhile; read the trash again.") if $res->{stale};
        return $c->render(json => { ok => \1, uid => $r->{uid}, deleted => \1 });
    });
}
sub api_photo ($c) {
    return $c->_api_page(sub {
        my $r = $c->_find($c->param('uid')) // $c->_find($c->param('uid'), eval { $c->trash_rows } // []);
        return $c->_jerr(404, 'No such contact.') unless $r;
        my $p = $r->{card}->photo;
        return $c->_jerr(404, 'This contact has a photo at a link, not one stored on the card.', uri => $p->{uri}) if $p && !$p->{data} && defined $p->{uri};
        return $c->_jerr(404, 'This contact has no photo.') unless $p && $p->{data};
        $c->res->headers->content_type($p->{mime} =~ m{^image/[a-z0-9.+-]+$} ? $p->{mime} : 'application/octet-stream');
        $c->res->headers->cache_control('private, no-store');
        $c->res->headers->etag($r->{etag}) if defined $r->{etag};
        return $c->render(data => $p->{data});
    });
}
sub api_photo_set ($c) {
    return $c->_api_page(sub {
        my $r = $c->_api_find // return;
        my ($p, $err);
        my $type = lc($c->req->headers->content_type // '');
        if (my $up = $c->req->upload('file') // $c->req->upload('photo')) { ($p, $err) = photo_check($up->slurp) }
        elsif ($type =~ m{^application/json}) { my $b = $c->_jbody // return; ($p, $err) = exists $b->{photo} || exists $b->{data} ? photo_from_json($b->{photo} // $b) : (undef, 'the JSON body is { "data": <base64 or a data: URI> }') }
        elsif ($c->req->body_size > PHOTO_MAX) { $err = 'The photo is too big (2 MB at most).' }
        else { ($p, $err) = photo_check($c->req->body) }
        return $c->_jerr(400, $err) if $err;
        my $row = $c->_json_rewrite($r, sub ($card) { $card->set_photo($p->{mime}, $p->{data}) }) // return;
        return $c->render(json => { uid => $r->{uid}, photo => { mime => $p->{mime}, bytes => length $p->{data} }, etag => $row->{etag} });
    });
}
sub api_photo_remove ($c) {
    return $c->_api_page(sub {
        my $r = $c->_api_find // return;
        my $row = $c->_json_rewrite($r, sub ($card) { $card->set_photo(undef) }) // return;
        return $c->render(json => { uid => $r->{uid}, photo => undef, etag => $row->{etag} });
    });
}
sub api_ai_consent ($c) {
    $c->res->headers->cache_control('no-store');
    my $m = $c->req->method;
    my $st = $c->ai_state;
    my $notice = { notice => Hearth::Contacts::AI::Consent::notice_body(), sha => Hearth::Contacts::AI::Consent::notice_sha256() };
    if ($m eq 'GET') {
        return $c->render(json => { available => (($st->{mode} eq 'on' || $st->{mode} eq 'consent') ? \1 : \0), agreed => ($st->{mode} eq 'on' ? \1 : \0), mode => $st->{mode}, %$notice,
                                    ($st->{why} ? (why => $st->{why}, fix => $st->{fix}) : ()) });
    }
    return $c->_jerr(503, 'no AI here: this server has no AI service for the contacts') if $st->{mode} eq 'off' || $st->{mode} eq 'unconfigured';
    my $id = $c->current->{account_id};
    return $c->_jerr(403, 'no account for this request') unless defined $id && $id =~ /^\d+$/;
    my $store = eval { $c->app->consent } or return $c->_jerr(503, 'the database that keeps your agreement did not answer; try again in a moment');
    if ($m eq 'DELETE') {
        eval { $store->withdraw($id); 1 } or return $c->_jerr(503, 'the database that keeps your agreement did not answer; try again in a moment');
        return $c->render(json => { ok => \1, agreed => \0, mode => 'consent', %$notice });
    }
    my $b = $c->_jbody // return;
    my $ok = eval { $store->record($id, defined $b->{sha} && !ref $b->{sha} ? "$b->{sha}" : ($c->param('sha') // '')) };
    return $c->_jerr(503, 'the database that keeps your agreement did not answer; try again in a moment') if $@;
    return $c->_jerr(400, 'the notice has changed: read it again (GET /api/ai/consent) and send its sha', %$notice) unless $ok;
    return $c->render(json => { ok => \1, agreed => \1, mode => 'on', %$notice });
}

1;

package Hearth::Contacts::App;   # the templates below belong to the app class, not the controller

__DATA__

@@ layouts/contacts.html.ep
<!doctype html>
<html lang="en"><head><%= theme_head(title()) %>
<style>
.banner{margin-bottom:var(--space-4);overflow-wrap:anywhere}
.app__main .btn{min-height:40px}
.sidenav .create{margin:0 var(--space-2) var(--space-3);justify-content:flex-start;gap:var(--space-2);font-weight:var(--weight-medium)}
.sidenav__group.lbl{display:flex;align-items:center;gap:var(--space-2)}.sidenav__group.lbl span{flex:1 1 auto}.sidenav__group.lbl summary{min-height:28px;min-width:28px;padding:0 var(--space-2);font-size:var(--app-md);line-height:1}
.badge--hot{background:var(--error);color:#fff}
.toolbar form.search{display:flex;gap:var(--space-2);flex:1 1 14rem}.toolbar form.search .form-input{flex:1 1 auto;min-width:0}
h2.hd{display:flex;align-items:baseline;gap:var(--space-2);margin-bottom:var(--space-3)}h2.hd small{color:var(--text-muted);font-weight:var(--weight-normal);font-size:var(--app-sm)}
.meta{color:var(--text-muted);font-size:var(--app-sm)}.meta a{color:var(--text-secondary)}
.av{display:inline-grid;place-items:center;width:36px;height:36px;border-radius:50%;background:var(--c,var(--black-tertiary));color:#fff;font-weight:var(--weight-semibold);font-size:var(--app-sm);flex:none;overflow:hidden}
img.av{display:inline-block;object-fit:cover;background:var(--black-tertiary)}.av--big{width:96px;height:96px;font-size:2.2rem}
table.contacts td.nm a{display:flex;align-items:center;gap:var(--space-3);color:var(--text-primary);font-weight:var(--weight-medium);min-height:40px}table.contacts td.nm a:hover{color:var(--silver-bright)}
table.contacts td{overflow-wrap:anywhere}table.contacts td.act{width:1%;white-space:nowrap;padding-left:0;padding-right:var(--space-2)}table.contacts td.act form{display:inline}
table.contacts .star{font-size:var(--app-md);min-width:40px;padding:0;color:var(--text-muted)}table.contacts .star.on{color:var(--warning)}
tr.grp td{background:var(--black-secondary);color:var(--text-muted);font-size:var(--app-xs);text-transform:uppercase;letter-spacing:var(--tracking-wider);padding:var(--space-2) var(--space-4)}
table.contacts td.ph,table.contacts td.em{color:var(--text-secondary)}table.contacts td.ph{white-space:nowrap}
.card__head{display:flex;gap:var(--space-4);align-items:center;flex-wrap:wrap;margin-bottom:var(--space-4)}.card__head h2{font-size:var(--app-xl);overflow-wrap:anywhere}.card__head .sub{color:var(--text-secondary)}
.card__head .who{flex:1 1 16rem;min-width:0}
.bar{display:flex;flex-wrap:wrap;gap:var(--space-2);align-items:center;margin:var(--space-4) 0}.bar form{display:contents}.bar .sp{flex:1 1 auto}
.chips{display:flex;flex-wrap:wrap;gap:var(--space-1);margin-top:var(--space-2)}.chips a.pill{color:var(--text-secondary)}.chips a.pill:hover{color:var(--silver-bright)}
.kv{margin:var(--space-4) 0;max-width:44rem}.kv dd{overflow-wrap:anywhere}.kv dd .t{color:var(--text-muted);font-size:var(--app-xs);margin-left:var(--space-2);text-transform:uppercase;letter-spacing:var(--tracking-wider)}.kv dd+dd{margin-top:var(--space-1)}
.kv dd.note{white-space:pre-wrap}
.pop__panel .check{min-height:32px;display:flex;align-items:center;gap:var(--space-2)}.pop__panel .form-input{width:100%}
form.ct{max-width:44rem}form.ct .row{display:flex;flex-wrap:wrap;gap:0 var(--space-4)}form.ct .row>.form-row{flex:1 1 12rem}form.ct .row>.form-row.sm{flex:0 1 7rem}
form.ct .rows>div{display:flex;gap:var(--space-2);align-items:center;margin-bottom:var(--space-2);flex-wrap:wrap}form.ct .rows .form-input{flex:1 1 12rem;min-width:0;width:auto}form.ct .rows .form-select{flex:0 1 8rem;width:auto}form.ct .rows .rm{flex:none}
form.ct .rows>div.adr{flex-direction:column;align-items:stretch;border-left:2px solid var(--border);padding-left:var(--space-3)}form.ct .rows>div.adr .line{display:flex;gap:var(--space-2);flex-wrap:wrap}form.ct .rows>div.adr .form-textarea{min-height:3.2em}
form.ct .form-textarea{min-height:6rem}form.ct .form-label{display:block;margin-bottom:var(--space-1)}form.ct .form-row{margin-bottom:var(--space-3)}form.ct .lbls{display:flex;flex-wrap:wrap;gap:var(--space-1) var(--space-4)}form.ct .lbls .check{min-height:32px}
form.ct details.more{margin-bottom:var(--space-3)}form.ct details.more summary{color:var(--text-secondary);cursor:pointer;min-height:32px;display:flex;align-items:center}
form.ct .photo{display:flex;align-items:center;gap:var(--space-4);flex-wrap:wrap}
.conflict{border-left:3px solid var(--error);max-width:44rem;margin:var(--space-4) 0}.conflict h3{margin-bottom:var(--space-1)}.conflict p{color:var(--text-secondary)}
.pairs{list-style:none;max-width:60rem}.pairs>li{border:1px solid var(--border);border-radius:var(--radius-md);padding:var(--space-3) var(--space-4);margin-bottom:var(--space-3)}
.pairs .two{display:flex;gap:var(--space-4);flex-wrap:wrap}.pairs .two>div{flex:1 1 16rem;display:flex;gap:var(--space-3);align-items:flex-start;min-width:0}.pairs .two .d{color:var(--text-secondary);font-size:var(--app-sm);overflow-wrap:anywhere}.pairs .why{color:var(--text-muted);font-size:var(--app-sm);margin:var(--space-2) 0}
.pairs .bar{margin:var(--space-2) 0 0}.pairs .why.verdict{color:var(--text-secondary)}
section.tier{margin-bottom:var(--space-5);max-width:60rem}section.tier h3{display:flex;align-items:baseline;gap:var(--space-2);margin-bottom:var(--space-2)}section.tier h3 small{color:var(--text-muted);font-weight:var(--weight-normal);font-size:var(--app-sm)}
section.tier form.all{margin-bottom:var(--space-3)}section.tier .empty-tier{color:var(--text-muted)}
pre.ai-notice{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;font-size:var(--app-sm);color:var(--text-secondary);border-left:3px solid var(--border);padding:var(--space-2) var(--space-3);margin:var(--space-3) 0;max-width:44rem}
.pairs .sugg{border-top:1px solid var(--border);margin-top:var(--space-3);padding-top:var(--space-2);font-size:var(--app-sm)}.pairs .sugg h4{margin-bottom:var(--space-1)}.pairs .sugg dl.kv{margin:var(--space-2) 0}.pairs .sugg dt{color:var(--text-muted)}
table.bdays td.dt{white-space:nowrap}table.bdays td.age,table.bdays td.in{color:var(--text-secondary);white-space:nowrap}table.bdays td.age{font-variant-numeric:tabular-nums}
p.hint{color:var(--text-secondary);max-width:44rem}code{font-size:var(--app-sm);overflow-wrap:anywhere}
.empty a{color:var(--silver-medium);text-decoration:underline}
.export-choices{display:grid;gap:var(--space-3);max-width:44rem;margin:var(--space-3) 0}.export-choice p.hint{margin-top:var(--space-1)}
.import-card{max-width:44rem;margin-bottom:var(--space-3)}.import-card .progress{margin:var(--space-2) 0}ul.import-errors{margin:var(--space-2) 0 0 var(--space-4);overflow-wrap:anywhere}
@media (max-width:860px){.card__head .av--big{width:72px;height:72px;font-size:1.8rem}}
</style></head><body class="app">
% my $me = current();
<%= theme_header app => 'Contacts', email => ($me ? $me->{email} // '' : ''), home => '/' %>
<input type="checkbox" id="nav" class="sidenav-toggle sr-only" aria-label="Show the menu">
<div class="app__body">
% unless (stash('no_nav')) {
%= include '_nav'
% }
<%= content %>
</div>
<%= theme_footer %>
</body></html>

@@ _nav.html.ep
% my $where = stash('where') // '';
<nav class="sidenav sidenav--tree" aria-label="Contacts">
  <a class="btn btn-primary create" href="/new">+ Create contact</a>
  <a class="sidenav__item<%= $where eq 'all' ? ' is-active' : '' %>" href="/">Contacts <span class="badge"><%= $count %></span></a>
  <a class="sidenav__item<%= $where eq 'birthdays' ? ' is-active' : '' %>" href="/birthdays">Birthdays<% if ($bdays) { %> <span class="badge" title="<%= $bdays == 1 ? '1 birthday' : "$bdays birthdays" %> in the next 30 days"><%= $bdays %></span><% } %></a>
  <div class="sidenav__group">Fix &amp; manage</div>
  <a class="sidenav__item<%= $where eq 'merge' ? ' is-active' : '' %>" href="/merge">Merge &amp; fix<% if ($dups) { %> <span class="badge badge--hot" title="<%= $dups == 1 ? '1 pair' : "$dups pairs" %> that may be one person"><%= $dups %></span><% } %></a>
  <a class="sidenav__item<%= $where eq 'import' ? ' is-active' : '' %>" href="/import">Import</a>
  <a class="sidenav__item<%= $where eq 'export' ? ' is-active' : '' %>" href="/export/choose">Export</a>
  <a class="sidenav__item<%= $where eq 'trash' ? ' is-active' : '' %>" href="/trash">Trash</a>
  <div class="sidenav__group lbl"><span><a href="/labels">Labels</a></span><details class="pop"><summary class="btn btn-ghost btn-sm" aria-label="New label" title="New label">+</summary>
    <form class="pop__panel" method="post" action="/labels"><input type="hidden" name="action" value="new"><input class="form-input" type="text" name="name" placeholder="Label name" aria-label="Label name" maxlength="100" required><button type="submit" class="btn btn-sm">Make the label</button><button type="button" class="btn btn-ghost btn-sm pop__close">Close</button></form></details></div>
% for my $l (@$labels) {
  <a class="sidenav__item<%= defined $label && lc $label eq lc $l->{name} ? ' is-active' : '' %>" href="/?label=<%= Mojo::Util::url_escape($l->{name}) %>"><%= $l->{name} %> <span class="badge"><%= $l->{count} %></span></a>
% }
</nav>

@@ _avatar.html.ep
% if ($r->{photo}) {
<img class="av<%= stash('big') ? ' av--big' : '' %>" src="<%= stash('src') // photo_url($r) %>" alt=""<%== stash('big') ? '' : ' loading="lazy"' %>>
% } elsif ($r->{photo_uri}) {
%# a photo that is a link (http(s) only, decided in _row): the browser fetches it, as a mail client would, telling the other side nothing about this page
<img class="av<%= stash('big') ? ' av--big' : '' %>" src="<%= $r->{photo_uri} %>" referrerpolicy="no-referrer" loading="lazy" alt="">
% } else {
<span class="av<%= stash('big') ? ' av--big' : '' %>" style="--c:<%= $r->{color} %>" aria-hidden="true"><%= $r->{initial} %></span>
% }

@@ _toolbar.html.ep
<div class="toolbar"><label for="nav" class="btn btn-ghost sidenav-btn">Menu</label><form class="search" method="get" action="/" role="search">
% if (defined $label) {
<input type="hidden" name="label" value="<%= $label %>">
% }
<input class="form-input" type="search" name="q" placeholder="Search<%= defined $label ? " in $label" : ' contacts' %>" aria-label="Search" value="<%= $q // '' %>"><button type="submit" class="btn hide-sm">Search</button></form><a class="btn btn-primary only-md" href="/new" aria-label="Create contact">+</a></div>
% if ($notice) {
<p class="banner banner--ok notice"><%= $notice %></p>
% }
% if ($error) {
<p class="banner banner--error error"><%= $error %></p>
% }

@@ _rows.html.ep
% for my $r (@$rows) {
<tr><td class="nm"><a href="<%= card_url($r) %>?back=<%= Mojo::Util::url_escape($back) %>"><%= include '_avatar', r => $r %><span class="n"><%= $r->{name} %></span></a></td>
<td class="em hide-sm"><%= $r->{email} %></td><td class="ph"><%= $r->{tel} %></td><td class="jb hide-md"><%= $r->{job} %></td>
<td class="act"><form method="post" action="<%= card_url($r, '/star') %>"><input type="hidden" name="on" value="<%= $r->{starred} ? 0 : 1 %>"><input type="hidden" name="etag" value="<%= $r->{etag} %>"><input type="hidden" name="back" value="<%= $back %>"><button type="submit" class="btn btn-ghost btn-sm star<%= $r->{starred} ? ' on' : '' %>" title="<%= $r->{starred} ? 'Remove from favorites' : 'Add to favorites' %>" aria-label="<%= $r->{starred} ? 'Remove from favorites' : 'Add to favorites' %>"><%= $r->{starred} ? "\x{2605}" : "\x{2606}" %></button></form></td></tr>
% }

@@ index.html.ep
% my $heading = defined $q ? "Search: $q" : defined $label ? $label : 'Contacts';
% layout 'contacts', title => $heading, where => (defined $q || defined $label ? '' : 'all');
<main class="app__main">
%= include '_toolbar'
<h2 class="hd"><%= $heading %> <small>(<%= $shown %>)</small></h2>
% if (defined $q) {
<p class="meta"><%= $shown == 1 ? '1 contact' : "$shown contacts" %> matching "<%= $q %>"<% if (defined $label) { %> in "<%= $label %>"<% } %> · <a href="<%= defined $label ? '/?label=' . Mojo::Util::url_escape($label) : '/' %>">clear the search</a></p>
% }
% if ((defined $q || defined $label) && $shown) {
% my $exq = join '&', map { "$_->[0]=" . Mojo::Util::url_escape(Mojo::Util::encode('UTF-8', $_->[1])) } grep { defined $_->[1] } [ label => $label ], [ q => $q ];
<p class="meta"><a class="export-these" href="/export/choose?<%= $exq %>">Export <%= $shown == 1 ? 'this contact' : "these $shown" %></a></p>
% }
% if (@$fav || @$rest) {
<table class="table table--sticky contacts"><thead><tr><th>Name</th><th class="hide-sm">Email</th><th>Phone number</th><th class="hide-md">Job title &amp; company</th><th class="act"><span class="sr-only">Favorite</span></th></tr></thead><tbody>
% if (@$fav) {
<tr class="grp"><td colspan="5">&#9733; Favorites (<%= scalar @$fav %>)</td></tr>
%= include '_rows', rows => $fav
% }
% if (@$rest) {
<tr class="grp"><td colspan="5">Contacts (<%= scalar @$rest %>)</td></tr>
%= include '_rows', rows => $rest
% }
</tbody></table>
% } elsif (defined $q) {
<div class="empty"><p class="empty__title">Nothing matches.</p><p>Searches look at names, email addresses, phone numbers, companies, labels and notes.</p></div>
% } elsif (defined $label) {
<div class="empty"><p class="empty__title">No contact carries the label "<%= $label %>".</p><p>Open a contact and add it under Labels, or <a href="/new?label=<%= Mojo::Util::url_escape($label) %>">create one with it</a>.</p></div>
% } else {
<div class="empty"><p class="empty__title">No contacts yet.</p><p><a href="/new">Create the first one</a>, <a href="/import">import a file</a> (a .vcf from a phone, or Google's CSV export), or set a phone up with <code>https://calendar.<%= app->base_domain %>/</code>, your email and your password: the contacts it keeps there show up here.</p></div>
% }
</main>

@@ card.html.ep
% layout 'contacts', title => $r->{name}, where => ($trashed ? 'trash' : '');
% my $card = $r->{card};
<main class="app__main">
%= include '_toolbar'
% if ($trashed) {
<p class="banner banner--warn notice">This contact is in the trash<%= $card->trashed ? ' since ' . substr($card->trashed, 0, 10) : '' %>. It goes for good after <%= app->trash_days %> days.</p>
% }
<div class="card__head"><%= include '_avatar', r => $r, big => 1, src => $photo_src %>
<div class="who"><h2><%= $r->{name} %><%= $r->{starred} ? " \x{2605}" : '' %></h2>
% if (length $r->{nickname} || length $r->{job}) {
<div class="sub"><%= join ' · ', grep { length } $r->{nickname}, $r->{job} %></div>
% }
% if (@{ $r->{labels} }) {
<div class="chips">
% for my $l (@{ $r->{labels} }) {
<a class="pill" href="/?label=<%= Mojo::Util::url_escape($l) %>"><%= $l %></a>
% }
</div>
% }
</div></div>
% if ($trashed) {
<div class="bar"><form method="post" action="/trash/restore"><input type="hidden" name="uid" value="<%= $r->{uid} %>"><button type="submit" class="btn btn-primary">Restore</button></form>
<form method="post" action="/trash/destroy" onsubmit="return confirm('Delete this contact for good?')"><input type="hidden" name="uid" value="<%= $r->{uid} %>"><button type="submit" class="btn btn-danger">Delete for good</button></form>
<span class="sp"></span><a class="btn btn-ghost" href="/trash">Trash</a></div>
% } else {
<div class="bar"><a class="btn btn-primary" href="<%= card_url($r, '/edit') %>?back=<%= Mojo::Util::url_escape($back) %>">Edit</a>
<form method="post" action="<%= card_url($r, '/star') %>"><input type="hidden" name="on" value="<%= $r->{starred} ? 0 : 1 %>"><input type="hidden" name="etag" value="<%= $r->{etag} %>"><input type="hidden" name="back" value="<%= card_url($r) %>"><button type="submit" class="btn"><%= $r->{starred} ? "\x{2606} Unstar" : "\x{2605} Star" %></button></form>
<details class="pop"><summary class="btn">Labels</summary><form class="pop__panel" method="post" action="<%= card_url($r, '/labels') %>"><input type="hidden" name="etag" value="<%= $r->{etag} %>"><input type="hidden" name="back" value="<%= card_url($r) %>">
% my %on = map { lc $_ => 1 } @{ $r->{labels} };
% for my $l (@$labels) {
<label class="check"><input type="checkbox" name="label" value="<%= $l->{name} %>"<%== $on{ lc $l->{name} } ? ' checked' : '' %>> <%= $l->{name} %></label>
% }
<input class="form-input" type="text" name="new" placeholder="New labels, comma-separated" aria-label="New labels" maxlength="500"><button type="submit" class="btn btn-sm">Save labels</button><button type="button" class="btn btn-ghost btn-sm pop__close">Close</button></form></details>
<form method="post" action="<%= card_url($r, '/delete') %>"><input type="hidden" name="back" value="<%= $back %>"><button type="submit" class="btn btn-danger">Delete</button></form>
<span class="sp"></span><a class="btn btn-ghost" href="<%= $back %>">Back</a></div>
% }
<dl class="kv">
% for my $e (@{ $r->{emails} }) {
<dt>Email</dt><dd><a href="mailto:<%= $e->{value} %>"><%= $e->{value} %></a><% if (length type_word($e->{type}) || length $e->{label}) { %><span class="t"><%= $e->{label} || type_word($e->{type}) %></span><% } %></dd>
% }
% for my $t (@{ $r->{tels} }) {
<dt>Phone</dt><dd><a href="tel:<%= $t->{value} =~ s/[^+0-9#*]//gr %>"><%= $t->{value} %></a><% if (length type_word($t->{type}) || length $t->{label}) { %><span class="t"><%= $t->{label} || type_word($t->{type}) %></span><% } %></dd>
% }
% for my $a ($card->adrs) {
<dt>Address</dt><dd class="note"><%= $a->{text} %><% if (length type_word($a->{type})) { %><span class="t"><%= type_word($a->{type}) %></span><% } %></dd>
% }
% if (length $r->{org}) {
<dt>Company</dt><dd><%= join ', ', $r->{org}, $card->org_units %></dd>
% }
% if (length $r->{title}) {
<dt>Job title</dt><dd><%= $r->{title} %></dd>
% }
% if (length $card->bday) {
<dt>Birthday</dt><dd><%= $card->bday =~ s/^--//r %></dd>
% }
% for my $u ($card->urls) {
<dt>Website</dt><dd><% if ($u->{value} =~ m{^https?://}i) { %><a href="<%= $u->{value} %>" rel="noopener"><%= $u->{value} %></a><% } else { %><%= $u->{value} %><% } %></dd>
% }
% if (length $card->note) {
<dt>Notes</dt><dd class="note"><%= $card->note %></dd>
% }
</dl>
<p class="meta"><a href="<%= card_url($r) %>.vcf">Download .vcf</a> · in <%= $r->{book}{name} %><%= $card->rev ? ' · updated ' . substr($card->rev =~ s/T/ /r, 0, 16) : '' %> · vCard <%= $card->version %></p>
</main>

@@ edit.html.ep
% layout 'contacts', title => ($is_new ? 'New contact' : $r->{name});
<main class="app__main">
%= include '_toolbar'
<form class="ct" method="post" action="<%= $is_new ? '/new' : card_url($r) %>" enctype="multipart/form-data" id="contact">
<input type="hidden" name="back" value="<%= $back %>">
% if (!$is_new) {
<input type="hidden" name="etag" value="<%= $etag %>">
% }
<h2 class="hd"><%= $is_new ? 'New contact' : 'Edit ' . $r->{name} %></h2>
<div class="form-row photo">
% if ($photo_src) {
<img class="av av--big" src="<%= $photo_src %>" referrerpolicy="no-referrer" alt="">
% } else {
<span class="av av--big" style="--c:<%= $r ? $r->{color} : '#7F8C8D' %>"><%= $r ? $r->{initial} : '+' %></span>
% }
<div><label class="form-label" for="photo">Photo</label><input class="form-input" type="file" id="photo" name="photo" accept="image/jpeg,image/png,image/gif,image/webp">
% if ($photo_src) {
<label class="check"><input type="checkbox" name="photo_remove" value="1"> Remove the photo</label>
% }
</div></div>
<div class="row"><div class="form-row"><label class="form-label" for="given">First name</label><input class="form-input" id="given" name="given" value="<%= $given %>" maxlength="200" autocomplete="off"<%== $is_new ? ' autofocus' : '' %>></div>
<div class="form-row"><label class="form-label" for="family">Last name</label><input class="form-input" id="family" name="family" value="<%= $family %>" maxlength="200" autocomplete="off"></div></div>
<details class="more"<%== length $prefix || length $additional || length $suffix || length $nickname ? ' open' : '' %>><summary>More name fields</summary>
<div class="row"><div class="form-row sm"><label class="form-label" for="prefix">Prefix</label><input class="form-input" id="prefix" name="prefix" value="<%= $prefix %>" maxlength="200"></div>
<div class="form-row"><label class="form-label" for="additional">Middle name</label><input class="form-input" id="additional" name="additional" value="<%= $additional %>" maxlength="200"></div>
<div class="form-row sm"><label class="form-label" for="suffix">Suffix</label><input class="form-input" id="suffix" name="suffix" value="<%= $suffix %>" maxlength="200"></div>
<div class="form-row"><label class="form-label" for="nickname">Nickname</label><input class="form-input" id="nickname" name="nickname" value="<%= $nickname %>" maxlength="200"></div></div></details>
<div class="row"><div class="form-row"><label class="form-label" for="org">Company</label><input class="form-input" id="org" name="org" value="<%= $org %>" maxlength="200"></div>
<div class="form-row"><label class="form-label" for="title">Job title</label><input class="form-input" id="title" name="title" value="<%= $title %>" maxlength="200"></div></div>
<div class="form-row"><span class="form-label">Email</span><div class="rows" id="emails">
% for my $e (@$emails, { value => '', type => 'home' }) {
<div><input class="form-input" type="email" name="email" value="<%= $e->{value} %>" placeholder="Email address" aria-label="Email address" maxlength="200"><select class="form-select" name="email_type" aria-label="Kind">
% for my $t (@$email_types) {
<option value="<%= $t->[0] %>"<%== ($e->{type} // '') eq $t->[0] ? ' selected' : '' %>><%= $t->[1] %></option>
% }
</select><button type="button" class="btn btn-ghost btn-sm rm" aria-label="Remove" hidden>&times;</button></div>
% }
</div><button type="button" class="btn btn-ghost btn-sm add" data-rows="emails" hidden>+ Add email</button></div>
<div class="form-row"><span class="form-label">Phone</span><div class="rows" id="tels">
% for my $t (@$tels, { value => '', type => 'cell' }) {
<div><input class="form-input" type="tel" name="tel" value="<%= $t->{value} %>" placeholder="Phone number" aria-label="Phone number" maxlength="200"><select class="form-select" name="tel_type" aria-label="Kind">
% for my $k (@$tel_types) {
<option value="<%= $k->[0] %>"<%== ($t->{type} // '') eq $k->[0] ? ' selected' : '' %>><%= $k->[1] %></option>
% }
</select><button type="button" class="btn btn-ghost btn-sm rm" aria-label="Remove" hidden>&times;</button></div>
% }
</div><button type="button" class="btn btn-ghost btn-sm add" data-rows="tels" hidden>+ Add phone</button></div>
<div class="form-row"><span class="form-label">Address</span><div class="rows" id="adrs">
% for my $a (@$adrs, { type => 'home' }) {
<div class="adr"><textarea class="form-textarea" name="adr_street" placeholder="Street" aria-label="Street" maxlength="500"><%= ($a->{street} // '') =~ s/\\n/\n/gr %></textarea>
<div class="line"><input class="form-input" name="adr_city" value="<%= $a->{city} // '' %>" placeholder="City" aria-label="City" maxlength="200"><input class="form-input" name="adr_region" value="<%= $a->{region} // '' %>" placeholder="State or region" aria-label="State or region" maxlength="200"></div>
<div class="line"><input class="form-input" name="adr_code" value="<%= $a->{code} // '' %>" placeholder="Postal code" aria-label="Postal code" maxlength="200"><input class="form-input" name="adr_country" value="<%= $a->{country} // '' %>" placeholder="Country" aria-label="Country" maxlength="200"><select class="form-select" name="adr_type" aria-label="Kind">
% for my $t (@$email_types) {
<option value="<%= $t->[0] %>"<%== ($a->{type} // '') eq $t->[0] ? ' selected' : '' %>><%= $t->[1] %></option>
% }
</select><button type="button" class="btn btn-ghost btn-sm rm" aria-label="Remove" hidden>&times;</button></div></div>
% }
</div><button type="button" class="btn btn-ghost btn-sm add" data-rows="adrs" hidden>+ Add address</button></div>
<div class="row"><div class="form-row"><label class="form-label" for="bday">Birthday</label><input class="form-input" id="bday" name="bday" value="<%= $bday %>" placeholder="YYYY-MM-DD or --MM-DD" maxlength="10" autocomplete="off"><div class="form-hint">Leave the year out as --MM-DD.</div></div>
<div class="form-row"><span class="form-label">Website</span><div class="rows" id="urls">
% for my $u (@$urls, { value => '', type => 'other' }) {
<div><input class="form-input" type="text" name="url" value="<%= $u->{value} %>" placeholder="https://" aria-label="Website" maxlength="200"><input type="hidden" name="url_type" value="<%= $u->{type} // 'other' %>"><button type="button" class="btn btn-ghost btn-sm rm" aria-label="Remove" hidden>&times;</button></div>
% }
</div><button type="button" class="btn btn-ghost btn-sm add" data-rows="urls" hidden>+ Add website</button></div></div>
<div class="form-row"><label class="form-label" for="note">Notes</label><textarea class="form-textarea" id="note" name="note" maxlength="20000"><%= $note %></textarea></div>
<div class="form-row"><span class="form-label">Labels</span>
% my %on = map { lc $_ => 1 } @$card_labels;
% my %known = map { lc $_->{name} => 1 } @$labels;
<div class="lbls">
% for my $l (@$labels, map { { name => $_ } } grep { !$known{ lc $_ } } @$card_labels) {
<label class="check"><input type="checkbox" name="label" value="<%= $l->{name} %>"<%== $on{ lc $l->{name} } ? ' checked' : '' %>> <%= $l->{name} %></label>
% }
</div><input class="form-input" type="text" name="labels_new" placeholder="New labels, comma-separated" aria-label="New labels" maxlength="500" style="margin-top:var(--space-2)"></div>
<div class="bar"><button type="submit" class="btn btn-primary"><%= $is_new ? 'Create' : 'Save' %></button><a class="btn btn-ghost" href="<%= $back %>">Cancel</a></div>
</form>
% if ($conflict) {
<div class="conflict panel"><div class="panel__body"><h3>The saved version</h3>
<p><strong><%= $conflict->{name} %></strong><% if (length $conflict->{job}) { %> · <%= $conflict->{job} %><% } %><br><%= join ' · ', grep { length } map { $_->{value} } @{ $conflict->{emails} }, @{ $conflict->{tels} } %></p>
<p><a href="<%= card_url($conflict) %>">Look at it</a></p></div></div>
% }
<script>
(function () {
  var f = document.getElementById('contact'); if (!f) return;
  // another row of the same shape, emptied; the remove buttons and add buttons show only with scripts
  f.querySelectorAll('.rm, .add').forEach(function (b) { b.hidden = false; });
  f.addEventListener('click', function (e) {
    var add = e.target.closest('.add'), rm = e.target.closest('.rm');
    if (add) { var rows = document.getElementById(add.dataset.rows), last = rows.lastElementChild, n = last.cloneNode(true);
      n.querySelectorAll('input:not([type=hidden]), textarea').forEach(function (i) { i.value = ''; }); rows.appendChild(n); var first = n.querySelector('input, textarea'); if (first) first.focus(); }
    if (rm) { var row = rm.closest('.rows > div'), all = row.parentNode; if (all.children.length > 1) row.remove(); else row.querySelectorAll('input:not([type=hidden]), textarea').forEach(function (i) { i.value = ''; }); }
  });
  var dirty = false;
  f.addEventListener('input', function () { dirty = true; });
  f.addEventListener('submit', function () { dirty = false; });
  window.addEventListener('beforeunload', function (e) { if (dirty) { e.preventDefault(); e.returnValue = ''; } });
})();
</script>
</main>

@@ trash.html.ep
% layout 'contacts', title => 'Trash', where => 'trash';
<main class="app__main">
%= include '_toolbar'
<h2 class="hd">Trash <small>(<%= scalar @$rows %>)</small></h2>
<p class="meta">A contact in the trash is deleted for good after <%= $days %> days, or when you say so here. Phones that sync every address book of your account see the trash as a list called "Trash"; leave it unticked there.</p>
% if (@$rows) {
<table class="table contacts"><thead><tr><th>Name</th><th class="hide-sm">Email</th><th>Phone number</th><th class="hide-md">Deleted</th><th class="act"></th></tr></thead><tbody>
% for my $r (@$rows) {
<tr><td class="nm"><a href="<%= card_url($r) %>?back=/trash"><%= include '_avatar', r => $r %><span class="n"><%= $r->{name} %></span></a></td><td class="em hide-sm"><%= $r->{email} %></td><td class="ph"><%= $r->{tel} %></td><td class="hide-md"><%= substr($r->{card}->trashed // '', 0, 10) %></td>
<td class="act"><form method="post" action="/trash/restore"><input type="hidden" name="uid" value="<%= $r->{uid} %>"><button type="submit" class="btn btn-sm">Restore</button></form> <form method="post" action="/trash/destroy"><input type="hidden" name="uid" value="<%= $r->{uid} %>"><button type="submit" class="btn btn-sm btn-danger">Delete for good</button></form></td></tr>
% }
</tbody></table>
<div class="bar"><form method="post" action="/trash/empty" onsubmit="return confirm('Delete everything in the trash for good?')"><button type="submit" class="btn btn-danger">Empty the trash</button></form><span class="sp"></span><a class="btn btn-ghost" href="/">Back to the contacts</a></div>
% } else {
<div class="empty"><p class="empty__title">The trash is empty.</p><p><a href="/">Back to the contacts.</a></p></div>
% }
</main>

@@ labels.html.ep
% layout 'contacts', title => 'Labels';
<main class="app__main">
%= include '_toolbar'
<h2 class="hd">Labels <small>(<%= scalar @$labels %>)</small></h2>
<p class="meta">A label lives on the contacts that carry it (the vCard's categories, which a phone shows as groups). Renaming or removing one changes every contact that has it.</p>
% if (@$labels) {
<table class="table"><thead><tr><th>Label</th><th class="num">Contacts</th><th></th></tr></thead><tbody>
% for my $l (@$labels) {
<tr><td><a href="/?label=<%= Mojo::Util::url_escape($l->{name}) %>"><%= $l->{name} %></a></td><td class="num"><%= $l->{count} %></td><td class="act"><div class="bar" style="margin:0">
<form method="post" action="/labels" class="inline"><input type="hidden" name="action" value="rename"><input type="hidden" name="name" value="<%= $l->{name} %>"><input class="form-input" name="to" value="<%= $l->{name} %>" maxlength="100" aria-label="New name" required style="width:12rem"><button type="submit" class="btn btn-sm">Rename</button></form>
<form method="post" action="/labels" onsubmit="return confirm('Remove the label <%= $l->{name} =~ s/'/\\'/gr %> from every contact?')"><input type="hidden" name="action" value="delete"><input type="hidden" name="name" value="<%= $l->{name} %>"><button type="submit" class="btn btn-sm btn-danger">Remove</button></form></div></td></tr>
% }
</tbody></table>
% } else {
<div class="empty"><p class="empty__title">No labels yet.</p><p>Open a contact and add one under Labels.</p></div>
% }
</main>

@@ merge.html.ep
% layout 'contacts', title => 'Merge & fix', where => 'merge';
<main class="app__main">
%= include '_toolbar'
<h2 class="hd">Merge &amp; fix <small>(<%= scalar @$pairs %>)</small></h2>
<p class="meta">Contacts that may be one person, in three tiers. Merge keeps the card updated most recently, every line of it as it is, and adds the other card's emails, phones, addresses, websites, labels, notes and everything else it lacks; the other goes to the trash. Not duplicates remembers that on both cards, and the pair is not proposed again in any tier.</p>
% if ($run) {
<p class="banner banner--info merge-running">A Merge all of the <%= $run->{tier} %> tier is <%= $run->{state} eq 'queued' ? 'waiting to start' : 'running' %>: <%= $run->{summary} %>. <a href="/merge/runs/<%= $run->{merge_id} %>">Follow it</a>.</p>
% }
% if (my $nc = 0 + grep { $_ } values %$crowded) {
%   my $groups = 0; $groups += $_ for values %$crowded;
<p class="hint crowded"><%= $groups %> group<%= $groups == 1 ? '' : 's' %> of more than <%= Hearth::Contacts::Duplicates::CROWD() %> contacts sharing one phone number, email address, name or company detail <%= $groups == 1 ? 'is' : 'are' %> left out: something that many contacts share (a switchboard, a team address) says nothing about one person.</p>
% }
% my %intro = (sure => 'They share an email address and their names agree (the same name, or one a short form or an initial of the other).', likely => 'They share a phone number or a name, or a rule of thumb says they look like one person -- two people share a home line, an office number or a name as often as one person has two cards; read why before merging.');
% for my $tier (qw(sure likely)) {
% my $list = $tier eq 'sure' ? $sure : $likely;
% my $bg = !$merge_inline->{$tier};
<section class="tier" id="<%= $tier %>" aria-labelledby="tier-<%= $tier %>">
<h3 id="tier-<%= $tier %>"><%= ucfirst $tier %> <small>(<%= scalar @$list %>)</small></h3>
<p class="hint"><%= $intro{$tier} %><%= $tier eq 'sure' && @$list > 1 ? ' Merge all sure pairs does every one of them in order, the card updated most recently kept each time' . ($bg ? ', in the background: this page follows it and you may leave it.' : '.') : '' %></p>
% if ($tier eq 'sure' && @$list > 1 && !$run) {
<form method="post" action="/merge/all" class="all" onsubmit="return confirm('Merge all <%= scalar @$list %> sure pairs? The card updated most recently is kept in each pair; the other goes to the trash.')"><input type="hidden" name="tier" value="sure"><input type="hidden" name="confirm" value="yes"><button type="submit" class="btn btn-sm">Merge all <%= scalar @$list %> sure pairs</button></form>
% }
% if (@$list) {
<ul class="pairs">
% for my $p (@$list > $shown_max ? @$list[ 0 .. $shown_max - 1 ] : @$list) {
<li data-a="<%= $p->{a}{uid} %>" data-b="<%= $p->{b}{uid} %>"><div class="two">
% for my $r ($p->{a}, $p->{b}) {
<div><%= include '_avatar', r => $r %><div><a href="<%= card_url($r) %>?back=/merge"><%= $r->{name} %></a><%= $r eq $p->{a} ? ' (kept)' : '' %><div class="d"><%= join ' · ', grep { length } (map { $_->{value} } @{ $r->{emails} }, @{ $r->{tels} }), $r->{job} %></div></div></div>
% }
</div>
<p class="why">Why: <%= join('; ', @{ $p->{why} }) %>.</p>
<p class="why verdict" hidden></p>
<div class="bar"><form method="post" action="/merge"><input type="hidden" name="keep" value="<%= $p->{a}{uid} %>"><input type="hidden" name="drop" value="<%= $p->{b}{uid} %>"><button type="submit" class="btn btn-primary btn-sm">Merge into <%= $p->{a}{name} %></button></form>
<form method="post" action="/merge/not"><input type="hidden" name="a" value="<%= $p->{a}{uid} %>"><input type="hidden" name="b" value="<%= $p->{b}{uid} %>"><button type="submit" class="btn btn-ghost btn-sm">Not duplicates</button></form>
% if ($ai->{mode} eq 'on') {
<button type="button" class="btn btn-ghost btn-sm suggest" data-a="<%= $p->{a}{uid} %>" data-b="<%= $p->{b}{uid} %>">Suggest the merged card</button>
% }
</div><div class="sugg" hidden></div></li>
% }
</ul>
% if (@$list > $shown_max) {
<p class="hint more-pairs">And <%= @$list - $shown_max %> more <%= $tier %> pair<%= @$list - $shown_max == 1 ? '' : 's' %>: the first <%= $shown_max %> are shown<%= $tier eq 'sure' ? '; Merge all takes every one' : '' %>.</p>
% }
% } else {
<p class="hint empty-tier">Nothing in this tier<%= $tier eq 'sure' && $marked ? ' (pairs marked Not duplicates are left alone)' : '' %>.</p>
% }
</section>
% }
% if ($ai->{mode} ne 'off') {
<section class="tier ai" id="ai" aria-labelledby="tier-ai">
<h3 id="tier-ai">The AI thinks <small id="ai-count"></small></h3>
% if ($ai->{mode} eq 'unconfigured') {
<p class="hint ai-off">The AI is not set up on this server, so there is no third tier here: the two above are the rules' work.</p>
%   if ($ai->{why} && @{ $ai->{why} }) {
<div class="hint ai-why"><p>For you as an administrator -- why: <%= join('; ', @{ $ai->{why} }) %>.</p>
%     if (@{ $ai->{fix} // [] }) {
<p>To turn it on: <%= join('; ', @{ $ai->{fix} }) %>. <code>sudo hearth contacts ai</code> on the node says the same; docs/contacts.md "The AI tier" has the settings.</p>
%     }
</div>
%   }
% } elsif ($ai->{mode} eq 'unavailable') {
<p class="hint ai-off">The AI is not available right now (the database that keeps your agreement did not answer).</p>
% } elsif ($ai->{mode} eq 'consent') {
<p class="hint">The AI can look at your contacts for pairs the rules miss -- a misspelt name, a maiden name, a typo in a number -- and give its view of the pairs above. Before the first use, please read what it sends and to whom.</p>
<pre class="ai-notice"><%= $ai->{notice} %></pre>
<form method="post" action="/ai/consent" class="ai-agree"><input type="hidden" name="sha" value="<%= $ai->{sha} %>"><button type="submit" class="btn btn-primary">Agree</button></form>
% } else {
<p class="hint">Ask the AI sends the name, nickname, emails, phones, company and birthday of every contact to the AI, which answers with the pairs it thinks are one person and its view of the pairs above. It merges nothing: you do, pair by pair.</p>
<div class="bar"><button type="button" class="btn" id="ai-go">Ask the AI</button><span id="ai-status" class="hint" role="status"></span><span class="sp"></span>
<form method="post" action="/ai/consent"><input type="hidden" name="action" value="withdraw"><button type="submit" class="btn btn-ghost btn-sm" title="Stop sending your contacts to the AI">Turn the AI off</button></form></div>
<ul class="pairs" id="ai-pairs" hidden></ul>
% }
</section>
% }
</main>
% if ($ai->{mode} eq 'on') {
<script>
(function () {
  var $ = function (id) { return document.getElementById(id); };
  var el = function (tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  var hidden = function (form, name, value) { var i = el('input'); i.type = 'hidden'; i.name = name; i.value = value; form.appendChild(i); };
  var cardUrl = function (uid) { return '/c/' + encodeURIComponent(uid) + '?back=/merge'; };
  var ask = function (method, url, body) {
    var o = { method: method, headers: { 'Accept': 'application/json' }, credentials: 'same-origin' };
    if (body) { o.headers['Content-Type'] = 'application/json'; o.body = JSON.stringify(body); }
    return fetch(url, o).then(function (r) { return r.json().then(function (j) { j._status = r.status; return j; }); });
  };
  // "Suggest the merged card": the AI's merged card under the pair, shown, never applied
  var suggest = function (btn) {
    var li = btn.closest('li'), box = li.querySelector('.sugg');
    btn.disabled = true; box.hidden = false; box.textContent = 'Asking the AI ...';
    ask('POST', '/api/merge/suggest', { a: btn.dataset.a, b: btn.dataset.b }).then(function (j) {
      btn.disabled = false; box.textContent = '';
      if (!j.ok) { box.appendChild(el('p', 'hint', j.error || 'The AI did not answer.')); return; }
      var s = j.suggestion;
      box.appendChild(el('h4', null, 'The AI would keep'));
      var dl = el('dl', 'kv');
      var row = function (k, v) { if (v == null || v === '' || (Array.isArray(v) && !v.length)) return; dl.appendChild(el('dt', null, k)); dl.appendChild(el('dd', null, Array.isArray(v) ? v.join(', ') : v)); };
      row('Name', s.name); row('Nickname', s.nickname); row('Emails', s.emails); row('Phones', s.tels); row('Company', s.org); row('Birthday', s.birthday);
      box.appendChild(dl);
      if (s.why) box.appendChild(el('p', 'hint', s.why));
      box.appendChild(el('p', 'hint', 'Shown, not applied: Merge keeps the older card and adds the other\'s fields; edit the card afterwards to match.'));
    }).catch(function () { btn.disabled = false; box.textContent = 'The AI could not be reached.'; });
  };
  document.querySelectorAll('button.suggest').forEach(function (b) { b.addEventListener('click', function () { suggest(b); }); });
  var pairItem = function (p) {
    var li = el('li'); li.dataset.a = p.keep; li.dataset.b = p.drop;
    var two = el('div', 'two');
    [p.a, p.b].forEach(function (c, i) {
      var d = el('div'), who = el('div');
      var a = el('a', null, c.name); a.href = cardUrl(c.uid); who.appendChild(a);
      if (i === 0) who.appendChild(document.createTextNode(' (kept)'));
      who.appendChild(el('div', 'd', [c.email, c.tel, c.org].filter(function (x) { return x; }).join(' · ')));
      d.appendChild(who); two.appendChild(d);
    });
    li.appendChild(two);
    li.appendChild(el('p', 'why', 'The AI thinks: ' + (p.why || []).join('; ') + ' (' + Math.round((p.confidence || 0) * 100) + ' % sure).'));
    var bar = el('div', 'bar');
    var f1 = el('form'); f1.method = 'post'; f1.action = '/merge'; hidden(f1, 'keep', p.keep); hidden(f1, 'drop', p.drop); f1.appendChild(el('button', 'btn btn-primary btn-sm', 'Merge into ' + p.keep_name)); bar.appendChild(f1);
    var f2 = el('form'); f2.method = 'post'; f2.action = '/merge/not'; hidden(f2, 'a', p.keep); hidden(f2, 'b', p.drop); f2.appendChild(el('button', 'btn btn-ghost btn-sm', 'Not duplicates')); bar.appendChild(f2);
    var sb = el('button', 'btn btn-ghost btn-sm suggest', 'Suggest the merged card'); sb.type = 'button'; sb.dataset.a = p.keep; sb.dataset.b = p.drop; sb.addEventListener('click', function () { suggest(sb); }); bar.appendChild(sb);
    li.appendChild(bar); li.appendChild(el('div', 'sugg')); li.lastChild.hidden = true;
    return li;
  };
  // "Ask the AI": the third tier filled in, the AI's verdict written under every pair of the first two
  $('ai-go').addEventListener('click', function () {
    var go = $('ai-go'), st = $('ai-status'), list = $('ai-pairs');
    go.disabled = true; st.textContent = 'Asking the AI about your contacts ...'; list.hidden = true; list.textContent = '';
    ask('GET', '/api/duplicates?tier=ai').then(function (j) {
      go.disabled = false;
      if (j._status !== 200) { st.textContent = j.error || 'The AI did not answer.'; if (j.consent_required) location.reload(); return; }
      var pairs = j.items.filter(function (p) { return p.tier === 'ai'; });
      $('ai-count').textContent = '(' + pairs.length + ')';
      st.textContent = pairs.length ? '' : 'The AI found no pair the rules missed' + (j.ai && j.ai.truncated ? ' in the first ' + j.ai.considered + ' contacts' : '') + '.';
      if (j.ai && j.ai.truncated && pairs.length) st.textContent = 'The first ' + j.ai.considered + ' contacts were looked at.';
      pairs.forEach(function (p) { list.appendChild(pairItem(p)); });
      list.hidden = !pairs.length;
      j.items.forEach(function (p) {
        if (!p.ai_verdict) return;
        document.querySelectorAll('section.tier li[data-a="' + CSS.escape(p.keep) + '"][data-b="' + CSS.escape(p.drop) + '"] .verdict').forEach(function (v) {
          var word = { same: 'one person', different: 'two people', unsure: 'not sure' }[p.ai_verdict.verdict] || p.ai_verdict.verdict;
          v.textContent = 'The AI thinks: ' + word + (p.ai_verdict.why ? ' -- ' + p.ai_verdict.why : '') + '.'; v.hidden = false;
        });
      });
    }).catch(function () { go.disabled = false; st.textContent = 'The AI could not be reached.'; });
  });
})();
</script>
% }

@@ birthdays.html.ep
% layout 'contacts', title => 'Birthdays', where => 'birthdays';
<main class="app__main">
%= include '_toolbar'
<h2 class="hd">Birthdays <small>(<%= $total %>)</small></h2>
<p class="meta">Everyone whose card has a birthday, the next one first, on past New Year. The age is the one they turn, shown when the card has the year.</p>
% if (@$groups) {
<table class="table table--sticky contacts bdays"><thead><tr><th>Name</th><th>Birthday</th><th>Turns</th><th class="hide-sm">When</th></tr></thead><tbody>
% for my $g (@$groups) {
<tr class="grp"><td colspan="4"><%= $g->{name} %> (<%= scalar @{ $g->{rows} } %>)</td></tr>
% for my $r (@{ $g->{rows} }) {
<tr><td class="nm"><a href="<%= card_url($r) %>?back=%2Fbirthdays"><%= include '_avatar', r => $r %><span class="n"><%= $r->{name} %></span></a></td>
<td class="dt"><%= $r->{when} %></td><td class="age"><%= $r->{next}{age} // '' %></td><td class="in hide-sm"><%= $r->{in} == 0 ? 'today' : $r->{in} == 1 ? 'tomorrow' : "in $r->{in} days" %></td></tr>
% }
% }
</tbody></table>
% } else {
<div class="empty"><p class="empty__title">No birthdays yet.</p><p>Open a contact, <strong>Edit</strong>, and fill in the birthday (<code>YYYY-MM-DD</code>, or <code>--MM-DD</code> without the year); the ones a phone keeps come along on their own.</p></div>
% }
</main>

@@ merge_run.html.ep
% layout 'contacts', title => 'Merge all', where => 'merge';
% my $r = $run;
% my $open = $r->{state} eq 'queued' || $r->{state} eq 'running';
% my $pill = $r->{state} eq 'done' ? 'pill--ok' : $r->{state} eq 'failed' ? 'pill--error' : $r->{state} eq 'cancelled' ? 'pill--warn' : 'pill--info';
% my %word = (done => 'done', running => 'merging', queued => 'waiting to start', failed => 'failed', cancelled => 'cancelled');
<main class="app__main">
%= include '_toolbar'
<h2 class="hd">Merge all <small>(<%= $r->{tier} %>)</small></h2>
<div class="panel import-card merge-run" id="merge-<%= $r->{merge_id} %>" data-merge="<%= $r->{merge_id} %>" data-state="<%= $r->{state} %>">
<div class="panel__body">
<p><strong><%= $r->{pairs_found} %> <%= $r->{tier} %> pair<%= $r->{pairs_found} == 1 ? '' : 's' %></strong> <small class="meta">(<%= ($r->{asked_at} // '') =~ s/T/ /r =~ s/:\d\dZ$//r %>)</small> <span class="pill <%= $pill %> merge-state"><%= $word{ $r->{state} } // $r->{state} %></span></p>
% if ($open) {
%   my $p = $r->{progress};
<div class="progress" aria-hidden="true"><div class="progress__bar merge-bar" style="width:<%= $p->{total} ? int(100 * $p->{done} / $p->{total}) : 0 %>%"></div></div>
<p class="hint merge-progress"><%= $r->{state} eq 'queued' ? 'Merging in the background: it starts within the minute.' : "Merging in the background: $p->{done} of $p->{total} pairs done ($r->{merged} merged, $r->{skipped} skipped)." %></p>
<form method="post" action="/merge/runs/<%= $r->{merge_id} %>/cancel"><button type="submit" class="btn btn-ghost btn-sm">Stop</button></form>
<p class="hint">Each merge writes the kept card first and moves the other to the trash only after it: stopping at any point loses no contact. The pairs merged so far stay merged.</p>
% } elsif ($r->{state} eq 'failed') {
<p class="banner banner--error"><%= $r->{error} // 'The merge failed.' %></p>
<p class="meta merge-summary"><%= $r->{summary} %> before it stopped.</p>
% } else {
<p class="merge-summary"><%= $r->{summary} %>.</p>
% }
% if (@{ $r->{reasons} // [] }) {
<details<%= $open ? '' : ' open' %>><summary class="hint">Skipped (<%= scalar @{ $r->{reasons} } %><%= $r->{skipped} > @{ $r->{reasons} } ? ' of ' . $r->{skipped} : '' %>)</summary><ul class="import-errors">
%   for my $why (@{ $r->{reasons} }) {
<li><%= $why %></li>
%   }
</ul></details>
% }
</div></div>
<div class="bar"><a class="btn btn-ghost" href="/merge">Back to Merge &amp; fix</a><a class="btn btn-ghost" href="/">The contacts</a></div>
</main>
% if ($open) {
<script>
// repainted every few seconds while it runs: the page again, as the import's card does
setTimeout(function () { location.reload(); }, 3000);
</script>
% }

@@ import.html.ep
% layout 'contacts', title => ($one ? 'Import ' . $one->{file} : 'Import'), where => 'import';
<main class="app__main">
%= include '_toolbar'
% if ($one) {
<h2 class="hd">Import</h2>
%= include '_import_card', r => $one, live => 1
<div class="bar"><a class="btn btn-ghost" href="/import">Import another</a><a class="btn btn-ghost" href="/">Back to the contacts</a></div>
% } else {
<h2 class="hd">Import</h2>
<p class="hint">A <strong>.vcf</strong> file (vCard 3.0 or 4.0: what a phone, Outlook, Thunderbird or Apple Contacts exports, any number of cards in one file) or <strong>Google's CSV</strong> (contacts.google.com: Export, "Google CSV"). A contact that is here already -- the same card imported before -- is left alone, so importing the same file twice adds nothing. Up to 50 MB.</p>
<form class="ct" method="post" action="/import" enctype="multipart/form-data">
<div class="form-row"><label class="form-label" for="file">File</label><input class="form-input" type="file" id="file" name="file" accept=".vcf,.csv,text/vcard,text/csv" required></div>
% if (@{ $books->{live} } > 1) {
<div class="form-row"><label class="form-label" for="book">Into</label><select class="form-select" id="book" name="book">
% for my $b (@{ $books->{live} }) {
<option value="<%= $b->{slug} %>"><%= $b->{name} %></option>
% }
</select></div>
% }
<div class="bar"><button type="submit" class="btn btn-primary">Import</button><a class="btn btn-ghost" href="/">Cancel</a></div>
</form>
<p class="hint">A small file is in your contacts when this page comes back; a big one (hundreds or thousands of contacts, an export from Google) is imported in the background -- the page says how many contacts it found and follows the import, and you may leave it meanwhile. Your phone sees the contacts at its next sync.</p>
<p class="hint">The command line does the same for a file already on the server: <code>sudo hearth contacts import you@<%= app->base_domain %> contacts.csv</code>.</p>
%   if ($unavailable) {
<p class="hint">Your earlier imports cannot be listed right now (the database did not answer).</p>
%   } elsif (@$imports) {
<h3>Your imports</h3>
%     for my $r (@$imports) {
%= include '_import_card', r => $r, live => 0
%     }
%   }
% }
</main>

@@ _import_card.html.ep
%# one import as a card: the file, what the scan found, the state, the progress or the counts, the first failures; `live` repaints it while it runs
% my $open = $r->{state} eq 'queued' || $r->{state} eq 'running';
% my $pill = $r->{state} eq 'done' ? ($r->{failed} ? 'pill--warn' : 'pill--ok') : $r->{state} eq 'failed' ? 'pill--error' : $r->{state} eq 'cancelled' ? 'pill--warn' : 'pill--info';
% my %word = (done => ($r->{failed} ? 'done, with failures' : 'done'), running => 'importing', queued => 'waiting to start', failed => 'failed', cancelled => 'cancelled');
<div class="panel import-card" id="import-<%= $r->{import_id} // 'x' %>" data-import="<%= $r->{import_id} // '' %>" data-state="<%= $r->{state} %>">
<div class="panel__body">
<p><% if (!$live && defined $r->{import_id}) { %><a href="/import/<%= $r->{import_id} %>"><strong><%= $r->{file} %></strong></a><% } else { %><strong><%= $r->{file} %></strong><% } %> <small class="meta">(<%= human_size($r->{size}) %><%= $r->{asked_at} ? ', ' . $r->{asked_at} =~ s/T/ /r =~ s/:\d\dZ$//r : '' %>)</small> <span class="pill <%= $pill %> import-state"><%= $word{ $r->{state} } // $r->{state} %></span></p>
<p class="meta import-found"><%= $r->{cards_found} %> contact<%= $r->{cards_found} == 1 ? '' : 's' %> found<%= $r->{kind} eq 'csv' ? ' (Google CSV)' : '' %>: <%= $r->{with_email} %> with an email, <%= $r->{with_phone} %> with a phone<%= $r->{book} && $r->{book}{name} ? ", into $r->{book}{name}" : '' %>.</p>
% if ($open) {
%   my $p = $r->{progress};
<div class="progress" aria-hidden="true"><div class="progress__bar import-bar" style="width:<%= $p->{total} ? int(100 * $p->{done} / $p->{total}) : 0 %>%"></div></div>
<p class="hint import-progress"><%= $r->{state} eq 'queued' ? 'Importing in the background: it starts within the minute.' : "Importing in the background: $p->{done} of $p->{total} done ($r->{added} added, $r->{skipped} already there, $r->{failed} failed)." %></p>
%   if ($live) {
<form method="post" action="/import/<%= $r->{import_id} %>/cancel"><button type="submit" class="btn btn-ghost btn-sm">Cancel the import</button></form>
%   }
% } elsif ($r->{state} eq 'failed') {
<p class="banner banner--error"><%= $r->{error} // 'The import failed.' %></p>
<p class="meta"><%= $r->{summary} %> before it stopped.</p>
% } else {
<p class="import-summary"><%= $r->{summary} %><%= $r->{state} eq 'cancelled' ? ' -- cancelled after ' . $r->{progress}{done} . ' of ' . $r->{progress}{total} : '' %>.</p>
% }
% if (@{ $r->{errors} // [] }) {
<details<%= $live ? ' open' : '' %>><summary class="hint">What failed (<%= scalar @{ $r->{errors} } %><%= $r->{failed} > @{ $r->{errors} } ? ' of ' . $r->{failed} : '' %>)</summary><ul class="import-errors">
%   for my $e (@{ $r->{errors} }) {
<li><strong><%= $e->{name} %></strong> <span class="meta">(card <%= $e->{card} %>)</span>: <%= $e->{why} %></li>
%   }
</ul></details>
% }
% if ($r->{failed_cards_path}) {
<p><a class="btn btn-ghost btn-sm" href="/import/<%= $r->{import_id} %>/failed">Download the cards that failed (.vcf)</a></p>
% }
</div></div>
% if ($live && $open && defined $r->{import_id}) {
<noscript><meta http-equiv="refresh" content="5"></noscript>
<script>
(function () {
  var card = document.getElementById('import-<%= $r->{import_id} %>'); if (!card) return;
  function tick() {
    fetch('/api/imports/<%= $r->{import_id} %>', { credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
      .then(function (r) { return r.json(); })
      .then(function (j) {
        if (!j || !j.state) return setTimeout(tick, 5000);
        if (j.state !== 'queued' && j.state !== 'running') { location.reload(); return; }
        var p = j.progress, bar = card.querySelector('.import-bar'), text = card.querySelector('.import-progress'), pill = card.querySelector('.import-state');
        if (pill) pill.textContent = j.state === 'running' ? 'importing' : 'waiting to start';
        if (bar && p && p.total) bar.style.width = Math.floor(100 * p.done / p.total) + '%';
        if (text) text.textContent = j.state === 'queued' ? 'Importing in the background: it starts within the minute.'
          : 'Importing in the background: ' + p.done + ' of ' + p.total + ' done (' + j.added + ' added, ' + j.skipped + ' already there, ' + j.failed + ' failed).';
        setTimeout(tick, 3000);
      }, function () { setTimeout(tick, 5000); });
  }
  setTimeout(tick, 3000);
})();
</script>
% }

@@ export.html.ep
% layout 'contacts', title => 'Export', where => 'export';
<main class="app__main">
%= include '_toolbar'
<h2 class="hd">Export</h2>
% my @what = grep { length } (map { "the label \"$_\"" } grep { length } $ex->{label}), (map { "contacts matching \"$_\"" } grep { length } $ex->{q});
<p class="hint"><%= $ex_count == 1 ? '1 contact' : "$ex_count contacts" %><%= @what ? ' -- ' . join(', ', @what) : '' %>, as a file. The trash is left out.<% if (@what) { %> <a href="/export/choose">Export every contact instead</a>.<% } %></p>
% if (@{ $books->{live} } > 1) {
<form class="ct" method="get" action="/export/choose"><div class="form-row"><label class="form-label" for="book">Address book</label><select class="form-select" id="book" name="book" onchange="this.form.submit()">
<option value="">All of them</option>
% for my $b (@{ $books->{live} }) {
<option value="<%= $b->{slug} %>"<%= $b->{slug} eq ($ex->{book} // '') ? ' selected' : '' %>><%= $b->{name} %></option>
% }
</select></div>
% for my $k (qw(label q)) {
%   if (length $ex->{$k}) {
<input type="hidden" name="<%= $k %>" value="<%= $ex->{$k} %>">
%   }
% }
<noscript><button type="submit" class="btn btn-sm">Show</button></noscript></form>
% }
% my $with = sub { my ($f, @more) = @_; return '/export?' . join '&', "format=$f", grep { length } $ex_qs, @more };
<div class="export-choices">
<div class="export-choice"><a class="btn btn-primary" href="<%= $with->('vcf') %>" download>vCard (.vcf)</a><p class="hint">For other address books: a phone, Apple Contacts, Outlook, Thunderbird, Google. Every field and photo, as stored.</p></div>
<div class="export-choice"><a class="btn" href="<%= $with->('csv') %>" download>CSV (.csv)</a><p class="hint">For spreadsheets. Google's own columns, which Google Contacts, Outlook.com and this page's Import read back; several emails or phones in numbered columns. <a href="<%= $with->('csv', 'bom=1') %>" download>For Excel</a> (UTF-8 marked, so accents show right).</p></div>
<div class="export-choice"><a class="btn" href="<%= $with->('md') %>" download>Markdown (.md)</a><p class="hint">A table you can paste into notes: name, email, phone, organisation, birthday, notes. No photos.</p></div>
</div>
<p class="hint">The command line does the same: <code>hearth-cli contacts export --format csv -o contacts.csv</code>.</p>
</main>

@@ fail.html.ep
% layout 'contacts', title => 'Contacts', no_nav => 1;
<main class="app__main">
<p class="banner banner--error error"><%= $error %></p>
<p class="hint">The page asks the contacts server (Radicale, on this machine) for everything it shows; nothing is kept here. Try again in a moment; <code>hearth calendar status</code> on the server says what is wrong.</p>
</main>
