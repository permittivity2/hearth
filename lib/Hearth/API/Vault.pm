package Hearth::API::Vault;
use v5.36;
use JSON::PP ();
use Hearth::API::Abilities ();
use Hearth::Identity::Vault ();
use Hearth::Identity::Admin ();
use Hearth::Realm ();
use Hearth::Util ();

# The Vault's availability through the API (docs/vault.md, docs/api.md "The Vault"). The records are Hearth::API::Abilities'
# (vault()); the handlers are the subs here named after the ids.
#
#   GET    /api/v1/vault                       vault-status   {available, available_until, enrolled}
#   GET    /api/v1/admin/vault?account=        vault-list     the grants, one account or all (paged), with the history
#   POST   /api/v1/admin/accounts/<id>/vault   vault-grant    {for, note}: available for a term (0 = no end)
#   DELETE /api/v1/admin/accounts/<id>/vault   vault-revoke   every running or waiting grant ends now

sub register ($class, $app) {
    $app->ability(%$_, handler => Hearth::API::Abilities::handler_of(__PACKAGE__, $_->{id})) for Hearth::API::Abilities::vault();
    return 1;
}

sub jbool ($v) { return $v ? JSON::PP::true : JSON::PP::false }
sub realm_default ($app) { return Hearth::Realm::vault($app->hearth)->{available_to_all} }
sub ready ($c) {
    return 1 if Hearth::Identity::Vault::ready($c->app->identity);
    return $c->api_error(503, 'the Vault\'s availability is not in the realm\'s database yet (identity 034): an administrator runs sudo hearth apply on an identity node');
}
sub body ($c) {
    my $b = $c->req->json;
    return $b if ref $b eq 'HASH';
    return {} unless length($c->req->body // '');
    return $c->api_error(400, 'the body must be a JSON object');
}
sub via_of ($me) { return (via => 'api', (($me->{kind} // '') eq 'personal' && defined $me->{name} ? (token => $me->{name}) : ())) }
# the account the path (or `account`) names: an id or an address, as Hearth::API::Admin::target reads it; 404 after the answer
sub target ($c, $id = $c->param('id')) {
    require Hearth::API::Admin;
    $id //= '';
    my $store = $c->app->identity;
    my $a = $id =~ /^\d+$/ ? eval { $store->find_by_id($id) } : Hearth::Identity::Admin::target($store, $id);
    $a = undef if $a && $a->{status} eq 'deleted';
    return $a // $c->api_error(404, 'no such account');
}
# the account answer's `vault` block for one account (absent fields never: a realm whose database lacks identity 034 says not available, or available when the realm default says so)
sub block ($app, $account_id) {
    return Hearth::Identity::Vault::status_out(Hearth::Identity::Vault::status($app->identity, $account_id, realm_default => realm_default($app)));
}

sub vault_status ($c) {
    my $me = $c->api_current;
    return $c->render(json => block($c->app, $me->{account_id}));
}

sub vault_list ($c) {
    ready($c) or return;
    my $app = $c->app;
    my %o = (limit => $c->param('limit'), offset => $c->param('offset'), active => Hearth::Util::bool($c->param('active')));
    my ($a, $st);
    my $acct = $c->param('account');
    if (defined $acct && length $acct) {
        $a = target($c, $acct) or return;
        $o{account_id} = $a->{account_id};
        $st = Hearth::Identity::Vault::status($app->identity, $a->{account_id}, realm_default => realm_default($app));
    }
    my $r = Hearth::Identity::Vault::list($app->identity, %o);
    return $c->render(json => { items => [ map { Hearth::Identity::Vault::row_out($_) } @{ $r->{items} } ], total => $r->{total}, limit => $r->{limit}, offset => $r->{offset}, realm_default => jbool(realm_default($app)),
                                ($st ? (status => { email => $a->{email}, %{ Hearth::Identity::Vault::status_out($st) } }) : ()) });
}

sub vault_grant ($c) {
    my $me = $c->api_current; ready($c) or return;
    my $a = target($c) or return;
    my $b = body($c) // return;
    my $for = $b->{for};
    $for = "$for" if defined $for && !ref $for;
    my $store = $c->app->identity;
    my $row = eval { Hearth::Identity::Vault::grant($store, $a->{account_id}, for => $for, note => (ref $b->{note} ? undef : $b->{note}), by => $me->{email}, via_of($me), client => $c->tx->remote_address) };
    return $c->api_error(400, Hearth::Util::errmsg($@)) unless $row;
    my $st = Hearth::Identity::Vault::status($store, $a->{account_id}, realm_default => realm_default($c->app));
    return $c->render(status => 201, json => { grant => Hearth::Identity::Vault::row_out($row), email => $a->{email}, %{ Hearth::Identity::Vault::status_out($st) }, said => "$a->{email}: the Vault is " . Hearth::Identity::Vault::words($st) . '.' });
}

sub vault_revoke ($c) {
    my $me = $c->api_current; ready($c) or return;
    my $a = target($c) or return;
    my $store = $c->app->identity;
    my $n = Hearth::Identity::Vault::revoke($store, $a->{account_id}, note => $c->param('note'), by => $me->{email}, via_of($me), client => $c->tx->remote_address);
    my $st = Hearth::Identity::Vault::status($store, $a->{account_id}, realm_default => realm_default($c->app));
    return $c->render(json => { email => $a->{email}, revoked => $n + 0, %{ Hearth::Identity::Vault::status_out($st) },
                                said => "$a->{email}: " . ($n ? ($n == 1 ? '1 grant' : "$n grants") . ' ended' : 'no grant was running') . '; the Vault is ' . Hearth::Identity::Vault::words($st) . '.' });
}

1;
