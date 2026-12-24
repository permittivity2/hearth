package Hearth::API::Admin;
use v5.36;

# The administrator's half of the API (docs/api.md): the accounts (search, show, invite, status, password, roles, limits, delete), the fleet's state, the requests, the activity.
# register($app) adds the abilities with $app->ability(...) (Hearth::API::App's one way to add a route);
# this is the skeleton's empty one, replaced whole when the abilities land.

sub register ($class, $app) { return }

1;
