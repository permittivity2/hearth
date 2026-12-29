#!/usr/bin/perl
# fake-stripe-server.pl -- Stripe's double (t/lib/FakeStripe.pm) on a loopback port, for the CI smoke test of the billing
# feature (features.billing.api_base points at it): the catalog sync, a Checkout link, nothing reaching Stripe. Nothing
# under t/ is shipped.
#
#   perl t/fake-stripe-server.pl http://127.0.0.1:12111
use v5.36;
use FindBin ();
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use Mojo::Server::Daemon;
use FakeStripe;

my $listen = shift // 'http://127.0.0.1:12111';
die "listen on the loopback only\n" unless $listen =~ m{^http://127\.0\.0\.1:\d+$};
my $f = FakeStripe->new(now => time);
Mojo::Server::Daemon->new(app => $f->app, listen => [$listen], silent => 1)->run;
