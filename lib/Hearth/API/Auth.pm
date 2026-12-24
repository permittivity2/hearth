package Hearth::API::Auth;
use v5.36;

# The sign-in half of the API (docs/api.md): sign-in, refresh-token, sign-out, check-token, change-password, the sessions and the personal tokens, accept-invitation.
# register($app) adds the abilities with $app->ability(...) (Hearth::API::App's one way to add a route);
# this is the skeleton's empty one, replaced whole when the abilities land.

sub register ($class, $app) { return }

1;
