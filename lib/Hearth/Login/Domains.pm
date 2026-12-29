package Hearth::Login::App::Controller::Domains;
# the login's controller lives in Hearth::Login::App (Hearth::Login::App::Controller::Main): this one extends it
BEGIN { require Hearth::Login::App unless Hearth::Login::App::Controller::Main->can('new') }
use Mojo::Base 'Hearth::Login::App::Controller::Main', -signatures;
use Mojo::Util ();
use POSIX ();
use Hearth::Util ();
use Hearth::Domains::Check ();
use Hearth::Domains::Store ();

# The admin page's Domains (docs/domains.md, docs/login.md "The admin page"): every domain of the realm with its owner,
# registrar, state, expiry and the glue per public resolver; one domain's status in words; Check now.
#
#   GET  /admin/domains                 the table (?state= one state)
#   GET  /admin/domains/show?domain=    one domain: the status in plain words, the resolvers' answers, the registrar's
#   POST /admin/domains/check           domain [, back]: the resolvers asked now from this node and the answer recorded;
#                                       the registrar's half queued as the fleet request domains.check (a node with the
#                                       domains feature and the registrar account takes it within a minute)
#   POST /admin/domains/add             domain, registrar, owner [, dry_run]: Add a domain (dry_run: the steps shown, nothing written)
#   POST /admin/domains/assign          domain, owner ('' = no user): the owner and the catch-all in one step
#   POST /admin/domains/glue            domain, to (suite|registrar), confirm (the name typed): the registrar write queued
#   POST /admin/domains/remove          domain, confirm (the name typed) [, force, restore_registrar_dns]: the removal starts (a
#                                       tombstone: a config domain too; restorable for keep_days)
#   POST /admin/domains/restore         domain: a removal undone (the Removed list's Restore, or the domain's page)
#   GET  /admin/domains/show?domain=&fragment=1   the status panel alone: the page repaints it every 15 s while the domain
#                                       waits (added, glue-pending, removing, a registrar write pending)
#
# Read from the realm's database (identity.domains) on the login's own handle; the page never holds a registrar key: the
# changes are Hearth::Domains::Manage's, the registrar write a fleet request for the node that holds the account.

use constant NO_TABLE => 'The domains table is not in the realm\'s database yet: it comes with schema identity 021 (hearth apply on an identity node after the upgrade), then sudo hearth domains import on a node with the domains feature.';

sub domains_store ($c) { return $c->app->domains }

sub admin_domains ($c, %o) {
    my $st = $c->domains_store;
    my $state = $c->param('state');
    $state = undef unless defined $state && grep { $_ eq $state } Hearth::Domains::Store::STATES();
    my @rows = $st ? eval { $st->list(defined $state ? (state => $state) : ()) } : ();
    my $now = time;
    my @all = map { { %$_, w => Hearth::Domains::Check::words($_, now => $now) } } @rows;
    # the removed ones (their tombstones) in a list of their own with Restore, unless one state is asked for
    my @items = defined $state ? @all : grep { !Hearth::Domains::Store::gone_state($_->{state}) } @all;
    my @removed = defined $state ? () : grep { Hearth::Domains::Store::gone_state($_->{state}) } @all;
    my %n; $n{ $_->{w}{level} }++ for @items;
    my @res = sort keys %{ { map { %{ ref $_->{glue} eq 'HASH' ? $_->{glue}{resolvers} // {} : {} } } @rows } };
    @res = (Hearth::Domains::Check::RESOLVERS) unless @res;
    return $c->admin_render('admin_domains', active => 'domains', table_ok => ($st ? 1 : 0), can_022 => ($st && $st->has_022 ? 1 : 0), items => \@items, removed => \@removed, counts => \%n, state => $state, resolvers => \@res, now => $now, %o);
}

sub admin_domain ($c, %o) {
    my $st = $c->domains_store or return $c->admin_domains(error => NO_TABLE);
    my $d = lc($c->param('domain') // '');
    my $row = Hearth::Util::valid_domain($d) ? eval { $st->get($d) } : undef;
    return $c->admin_domains(error => "No such domain: $d is not one of the realm's domains.", status => 404) unless $row;
    my $now = time;
    my $w = Hearth::Domains::Check::words($row, now => $now);
    # the status panel alone, for its repaint
    return $c->render('admin_domain_status', r => $row, w => $w, now => $now, live => live($row)) if $c->param('fragment');
    my $rq = $c->app->requests;
    my @reqs = $rq ? grep { ($_->{args}{domain} // '') eq $d } map { eval { $rq->list(limit => 50, kind => $_) } } qw(domains.check domains.set-glue) : ();
    @reqs = sort { ($b->{asked_at} // 0) <=> ($a->{asked_at} // 0) } @reqs;
    my @aliases = eval { $st->aliases_at($d) };
    my @accounts = eval { $st->accounts_at($d) };
    # what Remove would do, in words (Hearth::Domains::Manage::plan_remove: the registration expired, a config names it, ...)
    my $plan = Hearth::Domains::Store::gone_state($row->{state}) ? undef : eval { require Hearth::Domains::Manage; Hearth::Domains::Manage::plan_remove($c->manage_ctx, $d) };
    return $c->admin_render('admin_domain', active => 'domains', r => $row, w => $w, now => $now, live => live($row), reqs => [ @reqs[0 .. ($#reqs < 4 ? $#reqs : 4)] ],
                            aliases => \@aliases, accounts => \@accounts, can_022 => ($st->has_022 ? 1 : 0), can_023 => ($st->has_023 ? 1 : 0), remove_plan => $plan, %o);
}
# does the domain's status move on its own now (the page repaints it)
sub live ($row) { return ($row->{state} ne 'active' && $row->{state} ne 'removed') || $row->{pending} ? 1 : 0 }

# ---- the changes (Hearth::Domains::Manage) -------------------------------------------------------------------------------
sub manage_ctx ($c) {
    require Hearth::Domains::Manage;
    my $s = $c->current;
    return { store => $c->domains_store, identity => $c->app->store, requests => $c->app->requests, cfg => $c->app->hearth, facts => [ $c->facts ], by => $s->{email}, by_id => $s->{account_id}, via => 'page' };
}
sub _err ($e) { my $m = Hearth::Util::errmsg($e) =~ s/^domains: //r; return ucfirst($m) . ($m =~ /[.!?]$/ ? '' : '.') }
sub _show ($d) { return '/admin/domains/show?domain=' . Mojo::Util::url_escape($d) }

sub admin_domain_add ($c) {
    my $st = $c->domains_store or return $c->admin_domains(error => NO_TABLE);
    return $c->admin_domains(error => 'The domains table has no columns of identity 022 yet: hearth apply on an identity node after the upgrade.') unless $st->has_022;
    my $x = $c->manage_ctx;
    my %o = (domain => $c->param('domain') // '', registrar => $c->param('registrar'), owner => $c->param('owner'));
    $o{owner} = undef if defined $o{owner} && $o{owner} !~ /\S/;
    if ($c->param('dry_run')) {
        my $plan = Hearth::Domains::Manage::plan_add($x, %o);
        return $c->admin_domains(error => 'It cannot be added: ' . join('; ', @{ $plan->{problems} }) . '.', form => \%o) if @{ $plan->{problems} };
        return $c->admin_domains(plan => $plan, form => \%o);
    }
    my $r = eval { Hearth::Domains::Manage::add($x, %o) } or return $c->admin_domains(error => _err($@), form => \%o);
    $c->flash(notice => $r->{said});
    return $c->redirect_to(_show($r->{domain}));
}
sub admin_domain_assign ($c) {
    my $st = $c->domains_store or return $c->admin_domains(error => NO_TABLE);
    my $d = lc($c->param('domain') // '');
    my $owner = $c->param('owner'); $owner = undef if !defined $owner || $owner !~ /\S/ || $c->param('none');
    my $r = eval { Hearth::Domains::Manage::assign($c->manage_ctx, $d, $owner) } or do { $c->flash(error => _err($@)); return $c->redirect_to($st->get($d) ? _show($d) : '/admin/domains') };
    $c->flash(notice => $r->{said});
    return $c->redirect_to(_show($r->{domain}));
}
sub admin_domain_glue ($c) {
    my $st = $c->domains_store or return $c->admin_domains(error => NO_TABLE);
    my $d = lc($c->param('domain') // '');
    my $r = eval { Hearth::Domains::Manage::set_glue($c->manage_ctx, $d, $c->param('to') // '', confirm => $c->param('confirm')) } or do { $c->flash(error => _err($@)); return $c->redirect_to($st->get($d) ? _show($d) : '/admin/domains') };
    $c->flash(notice => $r->{said});
    return $c->redirect_to(_show($r->{domain}));
}
sub admin_domain_remove ($c) {
    my $st = $c->domains_store or return $c->admin_domains(error => NO_TABLE);
    my $d = lc($c->param('domain') // '');
    my $r = eval { Hearth::Domains::Manage::remove($c->manage_ctx, $d, confirm => $c->param('confirm'), force => ($c->param('force') ? 1 : 0), restore_registrar_dns => ($c->param('restore_registrar_dns') ? 1 : 0)) }
        or do { $c->flash(error => _err($@)); return $c->redirect_to($st->get($d) ? _show($d) : '/admin/domains') };
    $c->flash(notice => $r->{said});
    return $c->redirect_to(_show($r->{domain}));
}
sub admin_domain_restore ($c) {
    my $st = $c->domains_store or return $c->admin_domains(error => NO_TABLE);
    my $d = lc($c->param('domain') // '');
    my $r = eval { Hearth::Domains::Manage::restore($c->manage_ctx, $d) }
        or do { $c->flash(error => _err($@)); return $c->redirect_to($st->get($d) ? _show($d) : '/admin/domains') };
    $c->flash(notice => $r->{said});
    return $c->redirect_to(_show($r->{domain}));
}
# the registrar accounts the realm holds (the domains feature's facts), for the Add form
sub registrar_choices ($c) { require Hearth::Domains::Manage; return Hearth::Domains::Manage::registrar_names({ facts => [ $c->facts ] }) }

# where Check now goes back to: the table, or the domain's own page
sub _back ($c, $d) { my $b = $c->param('back') // ''; return $b eq 'show' ? '/admin/domains/show?domain=' . Mojo::Util::url_escape($d) : '/admin/domains' }

sub admin_domain_check ($c) {
    my $st = $c->domains_store or return $c->admin_domains(error => NO_TABLE);
    my $d = lc($c->param('domain') // '');
    my $row = Hearth::Util::valid_domain($d) ? eval { $st->get($d) } : undef;
    return $c->admin_domains(error => 'Which domain? That is not one of the realm\'s domains.') unless $row;
    my $app = $c->app;
    my $exp = Hearth::Domains::Check::expected_for(cfg => $app->hearth, facts => [ $c->facts ]);
    my $r = $app->hearth->{features}{domains};
    my $res = ref $r eq 'HASH' && ref $r->{resolvers} eq 'ARRAY' && @{ $r->{resolvers} } ? $r->{resolvers} : [ Hearth::Domains::Check::RESOLVERS ];
    my $g = Hearth::Domains::Check::glue($d, $exp, probe => $app->{domains_probe}, resolvers => $res);
    my $to = eval { Hearth::Domains::Check::record_glue($st, $row, $g, $exp) } // $row->{state};
    my @said = ($g->{ok} ? "$d: both resolvers send it to the realm's nameservers." : "$d: the resolvers do not agree with the realm yet" . (@{ $g->{problems} } ? ' -- ' . $g->{problems}[0] : '') . '.');
    push @said, "It is $to now." if $to ne $row->{state};
    if (length($row->{registrar} // '')) {
        my $rq = $app->requests;
        my $id = $rq ? eval { $rq->add(kind => 'domains.check', args => { domain => $d }, target => undef, asked_by => $c->current->{email}) } : undef;
        push @said, defined $id ? "The registrar is asked by a node with the domains feature within a minute (request $id)." : 'The registrar could not be asked: ' . ($rq ? 'the request was not queued.' : 'the request queue is not set up on this realm.');
    }
    $c->flash(notice => join(' ', @said));
    return $c->redirect_to($c->_back($d));
}

1;

__DATA__

@@ admin_domains.html.ep
%# Domains: every domain of the realm -- owner, registrar, state, expiry, the glue per resolver -- and Check now per row
% layout 'hearth', title => 'Domains', app_name => 'Admin', menu_email => $s->{email};
% my %pill = (ok => 'pill--ok', note => 'pill--warn', waiting => 'pill--warn', problem => 'pill--error', unknown => '', removed => '');
<div class="wide">
<h1>Domains</h1>
%= include 'admin_banners'
% if (!$table_ok) {
<p class="banner banner--info"><%= Hearth::Login::App::Controller::Domains::NO_TABLE %></p>
% } else {
<p class="lead">The domains the realm serves: who each belongs to, at which registrar account, and whether the world finds it. The nameservers are checked at the public resolvers <%= join(' and ', @$resolvers) %> every 5 minutes while a domain waits for its delegation and every hour once it is live; the registrar is asked at most once an hour. Check now asks the resolvers at once and the registrar within a minute.</p>
% if ($can_022) {
%   my $f = stash('form') // {};
%   my @regs = $c->registrar_choices;
<details class="panel" id="add"<%= (stash('plan') || stash('form')) ? ' open' : '' %>><summary class="panel__head"><h2 class="panel__title">Add a domain</h2></summary><div class="panel__body">
<p>A domain the registrar account already holds -- nothing is bought here. The realm serves its zone and takes its mail within a minute; once its nameservers answer, the node that holds the registrar account points the domain at them (one write, skipped when it is so already), and the public resolvers are watched every 5 minutes until both agree.</p>
<form method="post" action="/admin/domains/add">
  <div class="form-row"><label class="form-label" for="add-domain">Domain</label><input class="form-input" id="add-domain" name="domain" type="text" placeholder="example.org" value="<%= $f->{domain} // '' %>" autocomplete="off" spellcheck="false" required></div>
  <div class="form-row"><label class="form-label" for="add-registrar">Registrar account</label><select class="form-select" id="add-registrar" name="registrar">
%   for my $n (@regs) {
    <option value="<%= $n %>"<%= ($f->{registrar} // '') eq $n ? ' selected' : '' %>><%= $n %></option>
%   }
    <option value="none"<%= ($f->{registrar} // '') eq 'none' || !@regs ? ' selected' : '' %>>none: I set the nameservers at the registrar myself</option>
  </select></div>
  <div class="form-row"><label class="form-label" for="add-owner">Owner (optional)</label><div class="suggest"><input class="form-input" id="add-owner" name="owner" type="text" placeholder="no user: mail to it is refused" value="<%= $f->{owner} // '' %>" autocomplete="off" spellcheck="false" data-suggest="/admin/accounts/suggest" data-suggest-key="email"></div></div>
  <div class="form-row"><label class="check"><input type="checkbox" name="dry_run" value="1"> <span>Show me the steps first (nothing is written)</span></label></div>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Add</button></div>
</form>
%   if (my $plan = stash('plan')) {
<h3>Adding <%= $plan->{domain} %> would</h3>
<ol>
%     for my $step (@{ $plan->{steps} }) {
<li><%= $step %></li>
%     }
</ol>
<p class="text-muted">Nothing was written. Untick "Show me the steps first" to add it.</p>
%   }
</div></details>
% }
<form method="get" action="/admin/domains" class="search-row" role="search">
  <select class="form-select" name="state" aria-label="Which state">
    <option value="">every state</option>
%   for my $x (Hearth::Domains::Store::STATES()) {
    <option value="<%= $x %>"<%= ($state // '') eq $x ? ' selected' : '' %>><%= $x %></option>
%   }
  </select>
  <button type="submit" class="btn">Show</button>
  <span class="text-muted"><%= scalar @$items %> domain<%= @$items == 1 ? '' : 's' %><% for my $l (qw(problem waiting note ok)) { next unless $counts->{$l}; %> · <%= $counts->{$l} %> <%= $l %><% } %></span>
</form>
<section class="panel" id="domains"><div class="panel__body">
%   if (!@$items) {
<p class="text-muted">No domains recorded<%= defined $state ? " in the state $state" : '' %>. <code>sudo hearth domains import</code> on a node with the domains feature makes the rows for the domains the realm serves.</p>
%   } else {
<div class="table-wrap"><table class="table table--compact"><thead><tr><th>Domain</th><th>Owner</th><th>Registrar</th><th>State</th><th>Expires</th>
%     for my $res (@$resolvers) {
<th>Glue <%= $res %></th>
%     }
<th>Says</th><th></th></tr></thead><tbody>
%     for my $r (@$items) {
%       my $w = $r->{w};
<tr class="domain domain--<%= $w->{level} %>">
<td><a href="/admin/domains/show?domain=<%= Mojo::Util::url_escape($r->{domain}) %>"><strong><%= $r->{domain} %></strong></a></td>
<td><% if ($r->{base}) { %><span class="text-muted">the realm</span><% } elsif (defined $r->{owner}) { %><a href="/admin/accounts/show?email=<%= Mojo::Util::url_escape($r->{owner}) %>"><%= $r->{owner} %></a><% } else { %><span class="text-muted">no user</span><% } %></td>
<td><% if ($r->{no_registrar}) { %><span class="pill pill--warn" title="added with no registrar: no registrar account of the realm holds it">TEST</span> <small class="sub">no registrar</small><% } else { %><%= length($r->{registrar} // '') ? $r->{registrar} : '–' %><% } %></td>
<td><%= $r->{state} %></td>
<td><% if (defined $r->{reg_expires}) { %><%= $r->{reg_expires} %><small class="sub"><%= defined $r->{reg_days_left} ? ($r->{reg_days_left} < 0 ? 'expired' : "$r->{reg_days_left} days left") : '' %><%= defined $r->{reg_auto_renew} ? ($r->{reg_auto_renew} ? ', auto-renew' : ', no auto-renew') : '' %></small><% } else { %>–<% } %></td>
%       for my $res (@$resolvers) {
%         my $x = ref $r->{glue} eq 'HASH' ? $r->{glue}{resolvers}{$res} : undef;
<td><% if ($x) { %><span class="pill <%= $x->{ok} ? 'pill--ok' : 'pill--error' %>"><%= $x->{ok} ? 'ok' : 'no' %></span><small class="sub"><%= Hearth::Domains::Check::ago($x->{at}, $now) %></small><% } else { %><span class="text-muted">not checked</span><% } %></td>
%       }
<td><span class="pill <%= $pill{ $w->{level} } %>"><%= $w->{headline} %></span></td>
<td><form method="post" action="/admin/domains/check"><input type="hidden" name="domain" value="<%= $r->{domain} %>"><button type="submit" class="btn btn-sm">Check now</button></form><% if (!$r->{base} && !Hearth::Domains::Store::gone_state($r->{state})) { %> <a class="btn btn-sm btn-danger" href="/admin/domains/show?domain=<%= Mojo::Util::url_escape($r->{domain}) %>#remove">Remove</a><% } %></td>
</tr>
%     }
</tbody></table></div>
%   }
</div></section>
%   if (@{ stash('removed') // [] }) {
<section class="panel" id="removed"><div class="panel__head"><h2 class="panel__title">Removed</h2></div><div class="panel__body">
<p>Domains taken out of the realm. Their tombstones keep them out of every list -- a node's config that still names one included -- until their time is up; Restore brings one back as it was (its mail, its zone, its DKIM keys, the addresses at it).</p>
<div class="table-wrap"><table class="table table--compact"><thead><tr><th>Domain</th><th>State</th><th>Removed</th><th>Can be restored until</th><th></th></tr></thead><tbody>
%     for my $r (@{ stash('removed') }) {
%       my $rm = $r->{removal} // {};
<tr class="domain domain--removed"><td><a href="/admin/domains/show?domain=<%= Mojo::Util::url_escape($r->{domain}) %>"><strong><%= $r->{domain} %></strong></a><% if ($r->{no_registrar}) { %> <span class="pill pill--warn">TEST</span><% } %></td>
<td><%= $r->{state} %></td>
<td><%= defined $rm->{at} ? substr($rm->{at}, 0, 10) : '–' %><small class="sub"><%= $rm->{by} // '' %></small></td>
<td><%= defined $r->{keep_epoch} ? POSIX::strftime('%Y-%m-%d %H:%M', gmtime $r->{keep_epoch}) . ' UTC' : '–' %></td>
<td><% if (!defined $r->{keep_epoch} || $r->{keep_epoch} > $now) { %><form method="post" action="/admin/domains/restore"><input type="hidden" name="domain" value="<%= $r->{domain} %>"><button type="submit" class="btn btn-sm btn-primary">Restore</button></form><% } else { %><span class="text-muted">time over</span><% } %></td></tr>
%     }
</tbody></table></div>
</div></section>
%   }
% }
</div>

@@ admin_domain.html.ep
%# One domain: its status in plain words, what each resolver said, the registrar's word, the recent Check now requests
% layout 'hearth', title => $r->{domain}, app_name => 'Admin', menu_email => $s->{email};
% my %pill = (ok => 'pill--ok', note => 'pill--warn', waiting => 'pill--warn', problem => 'pill--error', unknown => '', removed => '');
<div class="wide">
<p><a href="/admin/domains">&larr; Domains</a></p>
<h1><%= $r->{domain} %> <span class="pill <%= $pill{ $w->{level} } // '' %>"><%= $w->{headline} %></span><% if ($r->{no_registrar}) { %> <span class="pill pill--warn" title="added with no registrar: no registrar account of the realm holds it">TEST · no registrar</span><% } %></h1>
%= include 'admin_banners'
%= include 'admin_domain_status'
% if ($can_022 && !$r->{base}) {
%   my $d = $r->{domain};
%   my $gone = Hearth::Domains::Store::gone_state($r->{state});
%   if ($gone && stash('can_023')) {
<section class="panel" id="restore"><div class="panel__head"><h2 class="panel__title">Restore</h2></div><div class="panel__body">
%     if (!defined $r->{keep_epoch} || $r->{keep_epoch} > $now) {
<p>It was removed<%= defined(($r->{removal} // {})->{by}) ? ' by ' . $r->{removal}{by} : '' %>. Restore brings it back as it was<%= defined(($r->{removal} // {})->{prev_state}) ? " ($r->{removal}{prev_state})" : '' %>: its mail from the next minute, its zone, its DKIM keys from the archive, and the addresses that were at it (<%= join(', ', @{ ($r->{removal} // {})->{aliases} // [] }) || 'none' %>).</p>
<form method="post" action="/admin/domains/restore"><input type="hidden" name="domain" value="<%= $d %>"><div class="form-actions"><button type="submit" class="btn btn-primary">Restore <%= $d %></button></div></form>
%     } else {
<p>Its time to be restored ran out. Add it again (Domains -> Add a domain) to bring it back as a new domain.</p>
%     }
</div></section>
%   }
%   if (!$gone) {
<section class="panel" id="assign"><div class="panel__head"><h2 class="panel__title">Owner</h2></div><div class="panel__body">
<p>It belongs to <strong><%= $r->{owner} // 'no user' %></strong>. The owner gets the mail of every address at <%= $d %> (its catch-all); with no user, mail to it is refused when it is sent, and the sender is told nobody receives mail there.</p>
<form method="post" action="/admin/domains/assign"><input type="hidden" name="domain" value="<%= $d %>">
  <div class="form-row"><label class="form-label" for="owner">Give it to</label><div class="suggest"><input class="form-input" id="owner" name="owner" type="text" placeholder="an address; empty for no user" autocomplete="off" spellcheck="false" data-suggest="/admin/accounts/suggest" data-suggest-key="email"></div></div>
  <div class="form-actions"><button type="submit" class="btn btn-primary">Assign</button> <button type="submit" class="btn" name="none" value="1" onclick="return confirm('Leave <%= $d %> with no user? Mail to it will be refused.')">No user</button></div>
</form>
</div></section>
%   }
%   if (length($r->{registrar} // '') && !$r->{no_registrar}) {
<section class="panel" id="glue-set"><div class="panel__head"><h2 class="panel__title">Nameservers at the registrar</h2></div><div class="panel__body">
<p>Its DNS is meant to be <strong><%= $r->{delegate} eq 'registrar' ? "at the registrar's own nameservers" : "at the realm's nameservers" %></strong>. The registrar account "<%= $r->{registrar} %>" is changed by the node that holds it, once, after the realm's nameservers answer for the domain -- not at all when it is so already.</p>
<form method="post" action="/admin/domains/glue"><input type="hidden" name="domain" value="<%= $d %>">
  <div class="form-row"><label class="form-label" for="glue-to">Point it at</label><select class="form-select" id="glue-to" name="to">
%     if (!$gone) {
    <option value="suite"<%= $r->{delegate} eq 'suite' ? ' selected' : '' %>>the realm's nameservers</option>
%     }
    <option value="registrar"<%= $r->{delegate} eq 'registrar' || $gone ? ' selected' : '' %>>the registrar's own DNS (hand it back)</option>
  </select></div>
  <div class="form-row"><label class="form-label" for="glue-confirm">Type the domain to confirm</label><input class="form-input" id="glue-confirm" name="confirm" type="text" placeholder="<%= $d %>" autocomplete="off" spellcheck="false" required></div>
  <div class="form-actions"><button type="submit" class="btn">Set the nameservers</button></div>
</form>
</div></section>
%   }
%   if (!$gone) {
%     my $rp = stash('remove_plan');
<section class="panel danger-zone" id="remove"><div class="panel__head"><h2 class="panel__title">Remove</h2></div><div class="panel__body">
%     if (@$accounts) {
<p>It cannot be removed while these accounts have their own address at it: <%= join(', ', @$accounts) %>. Give them another address or delete them first.</p>
%     } else {
<p><strong>What removing it does:</strong></p>
<ul>
%       for my $l (@{ $rp ? $rp->{words} : [] }) {
<li><%= $l %></li>
%       }
</ul>
<form method="post" action="/admin/domains/remove"><input type="hidden" name="domain" value="<%= $d %>">
%       if (length($r->{registrar} // '') && !$r->{no_registrar} && !($rp && $rp->{expired})) {
  <div class="form-row"><label class="check"><input type="checkbox" name="restore_registrar_dns" value="1"> <span>Also hand its DNS back to the registrar "<%= $r->{registrar} %>" (its own nameservers)</span></label></div>
%       }
  <div class="form-row"><label class="check"><input type="checkbox" name="force" value="1"> <span>Drop the zone at the next check, without waiting for the resolvers</span></label></div>
  <div class="form-row"><label class="form-label" for="remove-confirm">Type the domain to confirm</label><input class="form-input" id="remove-confirm" name="confirm" type="text" placeholder="<%= $d %>" autocomplete="off" spellcheck="false" required></div>
  <div class="form-actions"><button type="submit" class="btn btn-danger" onclick="return confirm('Remove <%= $d %> from the realm?')">Remove</button></div>
</form>
%     }
</div></section>
%   }
% }
<section class="panel" id="glue"><div class="panel__head"><h2 class="panel__title">The nameservers, as the public resolvers see them</h2></div><div class="panel__body">
% my $exp = ref $r->{expected} eq 'HASH' ? $r->{expected} : {};
% if (@{ $exp->{nameservers} // [] }) {
<p>The realm's nameservers: <% for my $h (@{ $exp->{nameservers} }) { %><code><%= $h %></code><%= @{ $exp->{addresses}{$h} // [] } ? ' at ' . join(', ', @{ $exp->{addresses}{$h} }) : '' %> <% } %></p>
% }
% my $g = ref $r->{glue} eq 'HASH' ? $r->{glue}{resolvers} // {} : {};
% if (!%$g) {
<p class="text-muted">Not checked yet.</p>
% } else {
<div class="table-wrap"><table class="table table--compact"><thead><tr><th>Resolver</th><th></th><th>Nameservers it names</th><th>Their addresses</th><th>Checked</th></tr></thead><tbody>
%   for my $res (sort keys %$g) {
%     my $x = $g->{$res};
<tr><td><%= $res %></td><td><span class="pill <%= $x->{ok} ? 'pill--ok' : 'pill--error' %>"><%= $x->{ok} ? 'ok' : 'no' %></span></td>
<td><% if (defined $x->{error}) { %><%= $x->{error} %><% } else { %><%= join(', ', @{ $x->{ns} // [] }) || 'none' %><% } %></td>
<td><% for my $h (sort keys %{ $x->{a} // {} }) { %><div><code><%= $h %></code> <%= join(', ', @{ $x->{a}{$h} // [] }) || 'no address' %></div><% } %></td>
<td><%= when_text($x->{at}) %><small class="sub"><%= Hearth::Domains::Check::ago($x->{at}, $now) %></small></td></tr>
%   }
</tbody></table></div>
% }
</div></section>
% if (@$reqs) {
<section class="panel" id="requests"><div class="panel__head"><h2 class="panel__title">Recent requests to the registrar's node</h2><a class="btn btn-sm" href="/admin/requests">Requests</a></div><div class="panel__body">
<div class="table-wrap"><table class="table table--compact"><thead><tr><th>Asked</th><th>By</th><th>State</th><th>Node</th><th>Result</th></tr></thead><tbody>
%   for my $q (@$reqs) {
<tr><td><%= when_text($q->{asked_at}) %></td><td><%= $q->{asked_by} %></td><td><span class="state--<%= $q->{state} %>"><%= $q->{state} %></span></td><td><%= $q->{node} // '–' %></td><td><% if (defined $q->{result} && length $q->{result}) { %><div class="result"><%= $q->{result} %></div><% } else { %>–<% } %></td></tr>
%   }
</tbody></table></div>
</div></section>
% }
</div>

@@ admin_domain_status.html.ep
%# the status in plain words -- repainted every 15 s while the domain waits (fragment=1)
<section class="panel" id="words"<%== $live ? ' data-src="/admin/domains/show?domain=' . Mojo::Util::url_escape($r->{domain}) . '&amp;fragment=1" data-every="15"' : '' %>><div class="panel__head"><h2 class="panel__title">In plain words<%= $live ? ' (updates by itself)' : '' %></h2>
<form method="post" action="/admin/domains/check"><input type="hidden" name="domain" value="<%= $r->{domain} %>"><input type="hidden" name="back" value="show"><button type="submit" class="btn btn-primary btn-sm">Check now</button></form></div>
<div class="panel__body">
<p><strong>State: <%= $r->{state} %></strong><%= $r->{state} eq 'glue-pending' ? " -- waiting for the public resolvers since " . Hearth::Domains::Check::ago($r->{state_epoch}, $now) : '' %></p>
% for my $l (@{ $w->{lines} }) {
%   if ($l =~ /^  (.*)$/) {
<p class="text-muted" style="margin-left:1.5rem"><%= $1 %></p>
%   } else {
<p><%= $l %></p>
%   }
% }
% for my $p (@{ $w->{problems} }) {
<p class="banner banner--error"><%= $p =~ s/^\S+: //r %></p>
% }
% for my $n (@{ $w->{notes} }) {
<p class="banner banner--info"><%= $n =~ s/^\S+: //r %></p>
% }
</div></section>
