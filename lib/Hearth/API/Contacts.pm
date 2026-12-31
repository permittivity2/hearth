package Hearth::API::Contacts;
use v5.36;
use Mojo::Util ();
use Hearth::API::Abilities ();

# The contacts through the API (docs/api.md, "Contacts"): the account's address book, relayed (Hearth::API::Relay) to the
# contacts app's JSON family on a node that runs the contacts feature, through contacts.<base_domain>/api/..., with the
# caller's token. The app does everything over CardDAV as the account (Hearth::Contacts::App, "The JSON family"), so a
# phone, the page and a call always agree; its answers come back as they are. The records are Hearth::API::Abilities'
# (contacts()); register($app) binds each to the handler here named after its id.
#
#   GET    /api/v1/contacts/books                    address-books    -> GET    /api/books
#   GET    /api/v1/contacts?q=&label=&starred=&limit=&offset=   contacts-list -> GET /api/contacts
#   POST   /api/v1/contacts {...}                    contacts-create  -> POST   /api/contacts
#   GET    /api/v1/contacts/trash                    contacts-trash   -> GET    /api/trash
#   GET    /api/v1/contacts/labels                   contacts-labels  -> GET    /api/labels
#   GET    /api/v1/contacts/export?format=&book=&label=&q=&starred=&bom=   contacts-export -> GET /api/export   (the file: text/vcard, text/csv or text/markdown, streamed)
#   POST   /api/v1/contacts/import                   contacts-import  -> POST   /api/import   (the body as it came: JSON {text}, a .vcf, multipart; 200 done or 202 queued)
#   GET    /api/v1/contacts/imports?limit=           contacts-imports        -> GET  /api/imports
#   GET    /api/v1/contacts/imports/<id>             contacts-import-status  -> GET  /api/imports/<id>
#   POST   /api/v1/contacts/imports/<id>/cancel      contacts-import-cancel  -> POST /api/imports/<id>/cancel
#   GET    /api/v1/contacts/imports/<id>/failed      contacts-import-failed  -> GET  /api/imports/<id>/failed   (text/vcard)
#   GET    /api/v1/contacts/duplicates?tier=         contacts-duplicates      -> GET  /api/duplicates   (tier=ai: the AI's answer may take a while -- the long timeout)
#   POST   /api/v1/contacts/merge {keep, drop}       contacts-merge           -> POST /api/merge
#   POST   /api/v1/contacts/merge/all {tier}         contacts-merge-all       -> POST /api/merge/all   (200 done now, or 202: a run in the background)
#   GET    /api/v1/contacts/merges?limit=            contacts-merges          -> GET  /api/merges
#   GET    /api/v1/contacts/merges/<id>              contacts-merge-status    -> GET  /api/merges/<id>
#   POST   /api/v1/contacts/merges/<id>/cancel       contacts-merge-cancel    -> POST /api/merges/<id>/cancel
#   POST   /api/v1/contacts/merge/suggest {a, b}     contacts-merge-suggestion -> POST /api/merge/suggest   (the long timeout)
#   POST   /api/v1/contacts/not-duplicates {a, b}    contacts-not-duplicates  -> POST /api/not-duplicates
#   GET|POST|DELETE /api/v1/contacts/ai-consent      contacts-ai-consent | contacts-ai-agree | contacts-ai-withdraw -> /api/ai/consent
#   GET    /api/v1/contacts/<uid>                    contacts-get     -> GET    /api/contacts/<uid>   (Accept: text/vcard passes through: the .vcf)
#   PATCH  /api/v1/contacts/<uid> {...}              contacts-update  -> PATCH  /api/contacts/<uid>
#   DELETE /api/v1/contacts/<uid>                    contacts-delete  -> DELETE /api/contacts/<uid>
#   POST   /api/v1/contacts/<uid>/restore            contacts-restore -> POST   /api/contacts/<uid>/restore
#   POST   /api/v1/contacts/<uid>/labels {labels}    contacts-label   -> POST   /api/contacts/<uid>/labels
#   DELETE /api/v1/contacts/<uid>/labels/<label>     contacts-unlabel -> DELETE /api/contacts/<uid>/labels/<label>
#   POST   /api/v1/contacts/<uid>/star               contacts-star    -> POST   /api/contacts/<uid>/star
#   DELETE /api/v1/contacts/<uid>/star               contacts-unstar  -> DELETE /api/contacts/<uid>/star
#   GET    /api/v1/contacts/<uid>/vcard              contacts-vcard   -> GET    /api/contacts/<uid>/vcard   (text/vcard, a download)
#   POST   /api/v1/contacts/trash/empty {confirm}    contacts-empty-trash  -> POST   /api/trash/empty
#   DELETE /api/v1/contacts/trash/<uid>?confirm=true contacts-destroy      -> DELETE /api/trash/<uid>?confirm=true
#   GET    /api/v1/contacts/<uid>/photo              contacts-photo        -> GET    /api/contacts/<uid>/photo   (the image's bytes)
#   PUT    /api/v1/contacts/<uid>/photo              contacts-set-photo    -> PUT    /api/contacts/<uid>/photo   (the body as it came: an image, multipart, JSON)
#   DELETE /api/v1/contacts/<uid>/photo              contacts-remove-photo -> DELETE /api/contacts/<uid>/photo
#
# books, trash, labels, export, import, imports, duplicates, merge, not-duplicates and ai-consent are registered before contacts-get, so
# /contacts/trash is never read as a uid (a card whose uid is one of those words is reached through the page).

sub register ($class, $app) {
    $app->ability(%$_, handler => Hearth::API::Abilities::handler_of(__PACKAGE__, $_->{id})) for Hearth::API::Abilities::contacts();
    return 1;
}

sub relay ($c, %o) { return $c->app->relay->relay($c, feature => 'contacts', %o) }
sub query ($c) { return $c->req->url->query->to_string }
sub esc ($s) { return Mojo::Util::url_escape(Mojo::Util::encode('UTF-8', $s), '^A-Za-z0-9\-._~') }
# a contact's uid from the path: one segment of printable characters (what a phone or the page wrote), else 400
sub uid ($c) {
    my $u = $c->param('uid') // '';
    return $u if length $u && length $u <= 255 && $u !~ m{/} && $u !~ /[\x00-\x1f]/;
    $c->api_error(400, 'a contact\'s uid is one path segment, as contacts-list gives it');
    return undef;
}
# a vCard asked for: the client's Accept passes through when it names one, so the app answers the .vcf
sub accept_vcard ($c) { my $a = $c->req->headers->accept // ''; return $a =~ m{text/(?:x-)?vcard} ? (headers => { Accept => 'text/vcard' }) : () }

sub address_books ($c) { return relay($c, path => '/api/books') }
sub contacts_list ($c) { return relay($c, path => '/api/contacts', query => query($c)) }
sub contacts_create ($c) { return relay($c, path => '/api/contacts', method => 'POST', body => 1) }
sub contacts_trash ($c) { return relay($c, path => '/api/trash') }
sub contacts_labels ($c) { return relay($c, path => '/api/labels') }
sub contacts_export ($c) { return relay($c, path => '/api/export', query => query($c), stream => 1) }
sub contacts_import ($c) { return relay($c, path => '/api/import', method => 'POST', body => 1, query => query($c)) }
# ---- BEGIN contacts import: a queued import's row, the list, the cancel, the failed cards (docs/contacts.md "Importing") ----
sub import_id ($c) { my $id = $c->param('import_id') // ''; return $id if $id =~ /^\d{1,18}$/; $c->api_error(404, 'No such import.'); return undef }
sub contacts_imports ($c) { return relay($c, path => '/api/imports', query => query($c)) }
sub contacts_import_status ($c) { my $id = import_id($c) // return; return relay($c, path => "/api/imports/$id") }
sub contacts_import_cancel ($c) { my $id = import_id($c) // return; return relay($c, path => "/api/imports/$id/cancel", method => 'POST') }
sub contacts_import_failed ($c) { my $id = import_id($c) // return; return relay($c, path => "/api/imports/$id/failed", stream => 1) }
# ---- END contacts import ----
# Merge & fix (docs/contacts.md "Merge & fix"): the tiers, a merge, a tier merged whole, not duplicates, the AI's merged card, the consent.
# An AI call waits on the model: stream => 1 gives the relay its long timeout (the app's own is 240 s)
sub contacts_duplicates ($c) { my $q = query($c); return relay($c, path => '/api/duplicates', query => $q, ($q =~ /\b(?:ai|all)\b/ ? (stream => 1) : ())) }
sub contacts_merge ($c) { return relay($c, path => '/api/merge', method => 'POST', body => 1) }
sub contacts_merge_all ($c) { return relay($c, path => '/api/merge/all', method => 'POST', body => 1) }
sub merge_id ($c) { my $id = $c->param('merge_id') // ''; return $id if $id =~ /^\d{1,18}$/; $c->api_error(404, 'No such merge.'); return undef }
sub contacts_merges ($c) { return relay($c, path => '/api/merges', query => query($c)) }
sub contacts_merge_status ($c) { my $id = merge_id($c) // return; return relay($c, path => "/api/merges/$id") }
sub contacts_merge_cancel ($c) { my $id = merge_id($c) // return; return relay($c, path => "/api/merges/$id/cancel", method => 'POST') }
sub contacts_not_duplicates ($c) { return relay($c, path => '/api/not-duplicates', method => 'POST', body => 1) }
sub contacts_merge_suggestion ($c) { return relay($c, path => '/api/merge/suggest', method => 'POST', body => 1, stream => 1) }
sub contacts_ai_consent ($c) { return relay($c, path => '/api/ai/consent') }
sub contacts_ai_agree ($c) { return relay($c, path => '/api/ai/consent', method => 'POST', body => 1) }
sub contacts_ai_withdraw ($c) { return relay($c, path => '/api/ai/consent', method => 'DELETE') }
sub contacts_get ($c) { my $u = uid($c) // return; return relay($c, path => '/api/contacts/' . esc($u), accept_vcard($c)) }
sub contacts_update ($c) { my $u = uid($c) // return; return relay($c, path => '/api/contacts/' . esc($u), method => 'PATCH', body => 1) }
sub contacts_delete ($c) { my $u = uid($c) // return; return relay($c, path => '/api/contacts/' . esc($u), method => 'DELETE') }
sub contacts_restore ($c) { my $u = uid($c) // return; return relay($c, path => '/api/contacts/' . esc($u) . '/restore', method => 'POST') }
sub contacts_label ($c) { my $u = uid($c) // return; return relay($c, path => '/api/contacts/' . esc($u) . '/labels', method => 'POST', body => 1) }
sub contacts_unlabel ($c) {
    my $u = uid($c) // return;
    my $l = $c->param('label') // '';
    return $c->api_error(400, 'the label is one path segment') unless length $l && length $l <= 100 && $l !~ m{/};
    return relay($c, path => '/api/contacts/' . esc($u) . '/labels/' . esc($l), method => 'DELETE');
}
sub contacts_star ($c) { my $u = uid($c) // return; return relay($c, path => '/api/contacts/' . esc($u) . '/star', method => 'POST') }
sub contacts_unstar ($c) { my $u = uid($c) // return; return relay($c, path => '/api/contacts/' . esc($u) . '/star', method => 'DELETE') }
# BEGIN pim-contacts-identities
sub contacts_empty_trash ($c) { return relay($c, path => '/api/trash/empty', method => 'POST', body => 1) }
sub contacts_destroy ($c) { my $u = uid($c) // return; return relay($c, path => '/api/trash/' . esc($u), method => 'DELETE', query => query($c)) }
sub contacts_photo ($c) { my $u = uid($c) // return; return relay($c, path => '/api/contacts/' . esc($u) . '/photo', stream => 1) }
sub contacts_set_photo ($c) { my $u = uid($c) // return; return relay($c, path => '/api/contacts/' . esc($u) . '/photo', method => 'PUT', body => 1) }
sub contacts_remove_photo ($c) { my $u = uid($c) // return; return relay($c, path => '/api/contacts/' . esc($u) . '/photo', method => 'DELETE') }
# END pim-contacts-identities
sub contacts_vcard ($c) { my $u = uid($c) // return; return relay($c, path => '/api/contacts/' . esc($u) . '/vcard', headers => { Accept => 'text/vcard' }) }

1;
