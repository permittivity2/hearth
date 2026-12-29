package Hearth;
use v5.36;

our $VERSION = '0.123.0';

=head1 NAME

Hearth - one config-gated package for a self-hosted home server

=head1 DESCRIPTION

Everything is off by default; features are enabled per machine from
F</etc/hearth/hearth.conf> plus F</etc/hearth/config.d/>, and the C<hearth>
CLI installs, configures, starts, stops and reports on them. See
L<Hearth::CLI> for the commands and L<Hearth::Apply> for the reconcile step
that C<hearth-apply.service> runs before C<hearth.target>.

=cut

1;
