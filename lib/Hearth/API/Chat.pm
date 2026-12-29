package Hearth::API::Chat;
use v5.36;
use Hearth::API::Abilities ();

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

1;
