package Hearth::API::Search;
use v5.36;
use Hearth::API::Abilities ();

# The search through the API (docs/api.md, "Search"): one box over the account's notes, files, calendar, contacts
# and mail, relayed (Hearth::API::Relay) to the search app's /api/search on a node that runs the search feature,
# through search.<base_domain>, with the caller's token. The record is Hearth::API::Abilities' (search()).
#
#   GET /api/v1/search?q=words[&in=notes&in=files...][&from=YYYY-MM-DD][&to=YYYY-MM-DD]   search -> GET /api/search
#       { q, sources: [...], range: { from, to }, results: { <source>: { total, more, hits: [ ... ], error } } }

sub register ($class, $app) {
    $app->ability(%$_, handler => Hearth::API::Abilities::handler_of(__PACKAGE__, $_->{id})) for Hearth::API::Abilities::search();
    return 1;
}

sub search ($c) { return $c->app->relay->relay($c, feature => 'search', path => '/api/search', query => $c->req->url->query->to_string) }

1;
