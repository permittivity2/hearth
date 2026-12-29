package Hearth::API::Identities;
use v5.36;
use Hearth::Webmail::Identities ();
use Hearth::API::Account ();

# The mail-identity-* abilities (docs/api.md "Mail", docs/webmail.md "Your identities, over the API and on the account
# page"): the person's identities as the webmail keeps them, read and changed through Hearth::Webmail::Identities -- the
# same code the account page's "Your identities" runs. Hearth::API::Mail binds the records (mail()) to the subs here.
#
#   GET    /api/v1/mail/identities/list?q=&limit=&offset=   mail-identity-list     { items, total, offset, limit, next, default, synced }
#   GET    /api/v1/mail/identities/<id>                     mail-identity          one row
#   POST   /api/v1/mail/identities {email, name, ...}       mail-identity-create   201, the row
#   PATCH  /api/v1/mail/identities/<id> {...}               mail-identity-update   the row
#   DELETE /api/v1/mail/identities/<id>                     mail-identity-delete   { id, removed }
#
# The address of a new or changed identity is held to the rule the submission port enforces (Hearth::API::Mail::
# not_own_sender, the store's address_kind): the refusal names what the account may write from. Every write is audited
# (identity.created | identity.changed | identity.removed, via api).

# the handle, or the error rendered (undef)
sub handle ($c) {
    my $w = eval { Hearth::Webmail::Identities->for_app($c->app) };
    return $w if $w;
    my ($status, $msg) = Hearth::Webmail::Identities::failure($@);
    $c->app->log->warn("identities: $msg") if $status >= 500;
    return $c->api_error($status, $msg);
}
# run $code; an error of the module is rendered with its status
sub run ($c, $code) {
    my $ok = eval { $code->(); 1 };
    return 1 if $ok;
    my ($status, $msg) = Hearth::Webmail::Identities::failure($@);
    $c->app->log->error("identities: $msg") if $status >= 500;
    return $c->api_error($status, $msg);
}
# the body's fields, checked (undef: the 400 rendered)
sub fields ($c, %o) {
    my $b = Hearth::API::Account::body($c) // return undef;
    my $f = eval { Hearth::Webmail::Identities::fields($b, %o) };
    return $f if $f;
    my ($status, $msg) = Hearth::Webmail::Identities::failure($@);
    return $c->api_error($status, $msg);
}
# the address held to the account's rule: undef when it may write from it, else the refusal rendered (0)
sub address_refused ($c, $me, $address) {
    my $no = Hearth::API::Mail::not_own_sender($c, $me, $address);
    return 0 unless defined $no;
    $c->api_error(400, $no);
    return 1;
}

sub list ($c) {
    my $me = $c->api_current;
    my $w = handle($c) // return;
    my $res;
    run($c, sub { $res = $w->list($me->{email}, q => scalar $c->param('q'), limit => scalar $c->param('limit'), offset => scalar $c->param('offset')) }) or return;
    return $c->render(json => $res);
}
sub get ($c) {
    my $me = $c->api_current;
    my $w = handle($c) // return;
    my $row;
    run($c, sub { $row = $w->get($me->{email}, $c->param('id')) }) or return;
    return $c->render(json => $row);
}
sub create ($c) {
    my $me = $c->api_current;
    my $f = fields($c, create => 1) // return;
    return if address_refused($c, $me, $f->{email});
    $f->{name} //= do { my $a = eval { $c->app->identity->find($me->{email}) } // {}; $a->{display_name} // $me->{display_name} // '' };
    my $w = handle($c) // return;
    my $row;
    run($c, sub { $row = $w->create($me->{email}, $f) }) or return;
    $c->audit('identity.created', identity => $row->{id}, address => $row->{email});
    return $c->render(json => $row, status => 201);
}
sub update ($c) {
    my $me = $c->api_current;
    my $f = fields($c) // return;
    return if defined $f->{email} && address_refused($c, $me, $f->{email});
    my $w = handle($c) // return;
    my $row;
    run($c, sub { $row = $w->update($me->{email}, $c->param('id'), $f) }) or return;
    $c->audit('identity.changed', identity => $row->{id}, address => $row->{email}, fields => join(',', sort keys %$f));
    return $c->render(json => $row);
}
sub remove ($c) {
    my $me = $c->api_current;
    my $w = handle($c) // return;
    my $id = $c->param('id');
    my $row;
    run($c, sub { $row = $w->get($me->{email}, $id); $w->remove($me->{email}, $id) }) or return;
    $c->audit('identity.removed', identity => $row->{id}, address => $row->{email});
    return $c->render(json => { id => $row->{id}, removed => \1 });
}

1;
