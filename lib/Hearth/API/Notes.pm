package Hearth::API::Notes;
use v5.36;
use Hearth::API::Abilities ();

# The notes through the API (docs/api.md, "Notes"): the account's notes and notebooks, relayed (Hearth::API::Relay)
# to the notes app's own JSON routes on a node that runs the notes feature, through notes.<base_domain>, with the
# caller's token. The bodies go through as they came (the notes app reads JSON on its /api routes), the answers
# come back as the app gives them. The records are Hearth::API::Abilities' (notes()); register($app) binds each to
# the handler here named after its id.
#
#   GET    /api/v1/notes[?q=&notebook=&folder=&pinned=1&trash=1]   notes-list      -> GET    /api/notes            { notes: [ ... ] }
#   POST   /api/v1/notes {title, body, format, notebook, folder, pinned}  notes-create  -> POST /api/notes    201, the note
#   GET    /api/v1/notes/export                 notes-export    -> GET    /export               every note as JSON, a download
#   GET    /api/v1/notes/<id>                   notes-get       -> GET    /api/notes/<id>       the note with its body
#   PUT    /api/v1/notes/<id> {title, body, revision, ...}  notes-update -> PUT /api/notes/<id>   the note; 409 when the revision is stale
#   DELETE /api/v1/notes/<id>                   notes-delete    -> DELETE /api/notes/<id>       to the trash
#   POST   /api/v1/notes/<id>/restore           notes-restore   -> POST   /api/notes/<id>/restore
#   GET    /api/v1/notes/<id>/versions          notes-versions  -> GET    /api/notes/<id>/versions
#   GET    /api/v1/notebooks                    notebooks       -> GET    /api/notebooks
#
# notes-export is registered before notes-get: /notes/export is not a note's id (the ids are numbers; anything else is 400).

sub register ($class, $app) {
    $app->ability(%$_, handler => Hearth::API::Abilities::handler_of(__PACKAGE__, $_->{id})) for Hearth::API::Abilities::notes();
    return 1;
}

sub relay ($c, %o) { return $c->app->relay->relay($c, feature => 'notes', %o) }
sub query ($c) { return $c->req->url->query->to_string }
# a note's id from the path: digits, or 400
sub note_id ($c) {
    my $id = $c->param('id') // '';
    return $id if $id =~ /^\d{1,18}$/;
    $c->api_error(400, 'a note\'s id is a number');
    return undef;
}

sub notes_list ($c) { return relay($c, path => '/api/notes', query => query($c)) }
sub notes_create ($c) { return relay($c, path => '/api/notes', method => 'POST', body => 1) }
sub notes_export ($c) { return relay($c, path => '/export', stream => 1) }
sub notes_get ($c) { my $id = note_id($c) // return; return relay($c, path => "/api/notes/$id") }
sub notes_update ($c) { my $id = note_id($c) // return; return relay($c, path => "/api/notes/$id", method => 'PUT', body => 1) }
sub notes_delete ($c) { my $id = note_id($c) // return; return relay($c, path => "/api/notes/$id", method => 'DELETE') }
sub notes_restore ($c) { my $id = note_id($c) // return; return relay($c, path => "/api/notes/$id/restore", method => 'POST') }
sub notes_versions ($c) { my $id = note_id($c) // return; return relay($c, path => "/api/notes/$id/versions") }
sub notebooks ($c) { return relay($c, path => '/api/notebooks') }

1;
