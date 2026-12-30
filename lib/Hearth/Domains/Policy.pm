package Hearth::Domains::Policy;
use v5.36;

# STUB (branch account-domains): who may ask the realm to register a domain through a registrar account (the realm
# registers in its own name and is always the registrant; an account only ever leases). The admin registrars work (item
# 2026-12-30_feature_registrars-admin-and-account-domains, part 1) brings the real policy -- per registrar account an
# allow list (all | usernames | ids) and a deny list -- under this same name and signature; this file is replaced by
# that one when the two branches meet. Until then: administrators may, nobody else. (The name says purchase; what it
# answers is whether the account may ask the realm to register through that registrar account.)
#
#   may_purchase($store, $account, $registrar_account)  -> (1) or (0, $reason)
#     $store              a store with ->dbh (Hearth::Domains::Store or Hearth::Identity::Store)
#     $account            the account: { account_id, email, roles => [...] } (roles read from the database when absent)
#     $registrar_account  the registrar account's name (undef: the realm's default for registering)

sub may_purchase ($store, $account, $registrar_account = undef) {
    return (0, 'not allowed') unless ref $account eq 'HASH' && defined $account->{account_id};
    my @roles = ref $account->{roles} eq 'ARRAY' ? @{ $account->{roles} } : ();
    if (!@roles && $store && $store->can('dbh') && $store->dbh) {
        my $r = eval { $store->dbh->selectcol_arrayref('SELECT role FROM identity.account_roles WHERE account_id = ?', undef, $account->{account_id}) };
        @roles = @$r if ref $r eq 'ARRAY';
    }
    return (grep { ($_ // '') eq 'admin' } @roles) ? (1) : (0, 'not allowed');
}

1;
