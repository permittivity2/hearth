package Hearth::API::Chat;
use v5.36;
use Hearth::API::Abilities ();
use Hearth::Util ();

# The chat relay through the API (docs/api.md "Chat", docs/chat.md): the abilities are the chat app's own JSON family,
# relayed (Hearth::API::Relay) to a node that runs the chat feature, through chat.<base_domain>, with the caller's token
# and the device it acts as (X-Hearth-Device, passed through as it came). Bodies go as they came and come back as the app
# gives them: base64 ciphertext and routing, nothing the server (or this relay) can read. The records are
# Hearth::API::Abilities' (chat()); every one is mcp => 0: no MCP tool, no AI path -- a server-side caller has no keys.
#
#   GET    /api/v1/chat/devices                       chat-devices              -> GET    /api/devices
#   POST   /api/v1/chat/devices                       chat-device-add           -> POST   /api/devices
#   DELETE /api/v1/chat/devices/<id>                  chat-device-remove        -> DELETE /api/devices/<id>
#   POST   /api/v1/chat/keypackages                   chat-keypackages-upload   -> POST   /api/keypackages
#   GET    /api/v1/chat/keypackages                   chat-keypackages-count    -> GET    /api/keypackages
#   POST   /api/v1/chat/keypackages/claim             chat-keypackages-claim    -> POST   /api/keypackages/claim
#   GET    /api/v1/chat/conversations                 chat-conversations        -> GET    /api/conversations
#   GET    /api/v1/chat/conversations/<id>            chat-conversation         -> GET    /api/conversations/<id>
#   POST   /api/v1/chat/conversations                 chat-conversation-create  -> POST   /api/conversations
#   POST   /api/v1/chat/conversations/<id>/commits    chat-commit               -> POST   /api/conversations/<id>/commits
#   POST   /api/v1/chat/conversations/<id>/messages   chat-send                 -> POST   /api/conversations/<id>/messages
#   GET    /api/v1/chat/changes?since=&limit=         chat-changes              -> GET    /api/changes
#   GET    /api/v1/chat/wait?since=&timeout=          chat-wait                 -> GET    /api/wait (held up to 25 s)
#   POST   /api/v1/chat/ack                           chat-ack                  -> POST   /api/ack
#   (stage M1)
#   PUT    /api/v1/chat/identity                      chat-identity-set         -> PUT    /api/identity
#   GET    /api/v1/chat/identity/<address>            chat-identity             -> GET    /api/identity/<address>
#   POST   /api/v1/chat/conversations/<id>/proposals  chat-proposal             -> POST   /api/conversations/<id>/proposals
#   GET    /api/v1/chat/settings                      chat-settings             -> GET    /api/settings
#   PUT    /api/v1/chat/settings                      chat-settings-set         -> PUT    /api/settings
#   GET    /api/v1/chat/lookup?address=               chat-lookup               -> GET    /api/lookup
#   GET    /api/v1/chat/requests                      chat-requests             -> GET    /api/requests
#   POST   /api/v1/chat/requests/<id>/accept|decline|block   chat-request-*     -> POST   /api/requests/<id>/<answer>
#   POST   /api/v1/chat/reports                       chat-report               -> POST   /api/reports
#   GET    /api/v1/chat/app/version                   chat-web-version          -> GET    /app/version
# and the administrator's, answered here from the realm's database (counts and the reports; no relay, no device):
#   GET    /api/v1/admin/chat                         admin-chat-status
#   GET    /api/v1/admin/chat/reports                 admin-chat-reports
#   PATCH  /api/v1/admin/chat/reports/<id>            admin-chat-report
# The live WebSocket is not relayed: it is chat.<base_domain>/api/live itself (docs/chat.md "The live connection").

sub register ($class, $app) {
    $app->ability(%$_, handler => Hearth::API::Abilities::handler_of(__PACKAGE__, $_->{id})) for Hearth::API::Abilities::chat();
    return 1;
}

sub relay ($c, %o) {
    my $dev = $c->req->headers->header('X-Hearth-Device');
    return $c->app->relay->relay($c, feature => 'chat', (defined $dev ? (headers => { 'X-Hearth-Device' => $dev }) : ()), %o);
}
sub query ($c) { return $c->req->url->query->to_string }
# an id from the path: base64url, or 400 (the app checks it again)
sub id_of ($c) {
    my $id = $c->param('id') // '';
    return $id if $id =~ /^[A-Za-z0-9_-]{11,86}$/;
    $c->api_error(400, 'an id is base64url');
    return undef;
}

sub chat_devices ($c) { return relay($c, path => '/api/devices') }
sub chat_device_add ($c) { return relay($c, path => '/api/devices', method => 'POST', body => 1) }
sub chat_device_remove ($c) { my $id = id_of($c) // return; return relay($c, path => "/api/devices/$id", method => 'DELETE') }
sub chat_keypackages_upload ($c) { return relay($c, path => '/api/keypackages', method => 'POST', body => 1) }
sub chat_keypackages_count ($c) { return relay($c, path => '/api/keypackages') }
sub chat_keypackages_claim ($c) { return relay($c, path => '/api/keypackages/claim', method => 'POST', body => 1) }
sub chat_conversations ($c) { return relay($c, path => '/api/conversations') }
sub chat_conversation ($c) { my $id = id_of($c) // return; return relay($c, path => "/api/conversations/$id") }
sub chat_conversation_create ($c) { return relay($c, path => '/api/conversations', method => 'POST', body => 1) }
sub chat_commit ($c) { my $id = id_of($c) // return; return relay($c, path => "/api/conversations/$id/commits", method => 'POST', body => 1) }
sub chat_send ($c) { my $id = id_of($c) // return; return relay($c, path => "/api/conversations/$id/messages", method => 'POST', body => 1) }
sub chat_changes ($c) { return relay($c, path => '/api/changes', query => query($c)) }
sub chat_wait ($c) { return relay($c, path => '/api/wait', query => query($c)) }
sub chat_ack ($c) { return relay($c, path => '/api/ack', method => 'POST', body => 1) }
sub chat_identity_set ($c) { return relay($c, path => '/api/identity', method => 'PUT', body => 1) }
sub chat_identity ($c) {
    my $a = $c->param('address') // '';
    return $c->api_error(400, 'an address') unless $a =~ /^[^\/\s]{3,320}$/;
    require Mojo::Util;
    return relay($c, path => '/api/identity/' . Mojo::Util::url_escape($a));
}
sub chat_proposal ($c) { my $id = id_of($c) // return; return relay($c, path => "/api/conversations/$id/proposals", method => 'POST', body => 1) }
sub chat_settings ($c) { return relay($c, path => '/api/settings') }
sub chat_settings_set ($c) { return relay($c, path => '/api/settings', method => 'PUT', body => 1) }
sub chat_lookup ($c) { return relay($c, path => '/api/lookup', query => query($c)) }
sub chat_requests ($c) { return relay($c, path => '/api/requests') }
sub chat_request_accept ($c) { my $id = id_of($c) // return; return relay($c, path => "/api/requests/$id/accept", method => 'POST') }
sub chat_request_decline ($c) { my $id = id_of($c) // return; return relay($c, path => "/api/requests/$id/decline", method => 'POST') }
sub chat_request_block ($c) { my $id = id_of($c) // return; return relay($c, path => "/api/requests/$id/block", method => 'POST') }
sub chat_report ($c) { return relay($c, path => '/api/reports', method => 'POST', body => 1) }
sub chat_web_version ($c) { return relay($c, path => '/app/version') }

# ---- the administrator's (who => admin: the step-up's admin token, checked before these run) -------------------------

# the chat store on the API daemon's own handle on the realm's database, or a 503 where the realm has no chat schema
sub admin_store ($c) {
    my $dbh = eval { $c->app->identity->dbh };
    my ($ok) = $dbh ? eval { $dbh->selectrow_array(q{SELECT to_regclass('chat.group_accounts') IS NOT NULL}) } : ();
    unless ($ok) { $c->api_error(503, 'the realm\'s database has no chat schema yet (sudo hearth enable chat on a chat node)'); return undef }
    require Hearth::Chat::Store;
    return Hearth::Chat::Store->new(dbh => $dbh);
}
sub iso ($t) { return Hearth::Util::iso_time($t) }
sub report_out ($r) {
    require MIME::Base64;
    return { report_id => $r->{report_id} + 0, reporter => $r->{reporter}, reported => $r->{reported}, reported_device => $r->{reported_device},
             group_id => (defined $r->{group_id} ? MIME::Base64::encode_base64url($r->{group_id}) : undef), reason => $r->{reason}, comment => $r->{comment},
             proof => MIME::Base64::encode_base64($r->{proof} // '', ''), verified => ($r->{verified} ? \1 : \0), state => $r->{state},
             created_at => iso($r->{created_at}), resolved_at => iso($r->{resolved_at}), resolved_by => $r->{resolved_by} };
}
sub admin_chat_status ($c) {
    my $s = admin_store($c) or return;
    my $st = eval { $s->stats } or return $c->api_error(500, 'the chat numbers could not be read');
    return $c->render(json => $st);
}
sub admin_chat_reports ($c) {
    my $s = admin_store($c) or return;
    my $state = $c->param('state') // 'open';
    return $c->api_error(400, 'state is open, resolved, dismissed or all') unless $state =~ /^(?:open|resolved|dismissed|all)$/;
    my $limit = $c->param('limit') // 50;
    return $c->api_error(400, 'limit is a whole number from 1 to 200') unless $limit =~ /^\d+$/ && $limit >= 1 && $limit <= 200;
    my $rows = eval { $s->reports(state => $state, limit => $limit) } or return $c->api_error(500, 'the reports could not be read');
    $c->audit('chat.reports.read', state => $state, count => scalar @$rows);
    return $c->render(json => { reports => [ map { report_out($_) } @$rows ] });
}
sub admin_chat_report ($c) {
    my $s = admin_store($c) or return;
    my $j = $c->req->json;
    return $c->api_error(400, 'the body is a JSON object with state') unless ref $j eq 'HASH';
    my $id = $c->param('id') // '';
    return $c->api_error(404, 'no such report') unless $id =~ /^\d{1,18}$/;
    my $me = $c->api_current;
    my $r = eval { $s->report_set($id, $j->{state}, by => $me->{account_id}) };
    if (my $e = $@) { return ref $e eq 'HASH' ? $c->api_error($e->{status}, $e->{error}) : $c->api_error(500, 'the report could not be changed') }
    $c->audit("chat.report.$r->{state}", report => $id + 0);
    return $c->render(json => { report_id => $r->{report_id} + 0, state => $r->{state}, resolved_at => iso($r->{resolved_at}), resolved_by => $r->{resolved_by} });
}

1;
