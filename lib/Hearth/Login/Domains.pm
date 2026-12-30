package Hearth::Login::App::Controller::Domains;
# the login's controller lives in Hearth::Login::App (Hearth::Login::App::Controller::Main): this one extends it
BEGIN { require Hearth::Login::App unless Hearth::Login::App::Controller::Main->can('new') }
use Mojo::Base 'Hearth::Login::App::Controller::Main', -signatures;
use Mojo::Util ();
use POSIX ();
use Hearth::Util ();
use Hearth::Domains::Check ();
use Hearth::Domains::Store ();
use Hearth::Domains::Query ();
use Mojo::URL ();
use Mojo::ByteStream ();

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
#   POST /admin/domains/glue            domain, id (the uuid, a hidden field), to (suite|registrar), confirm (the name typed): the
#                                       registrar write queued
#   POST /admin/domains/remove          domain, id, confirm (the name typed) [, force, restore_registrar_dns]: the removal starts (a
#                                       tombstone: a config domain too; restorable for keep_days)
#   POST /admin/domains/restore         domain: a removal undone (the Removed list's Restore, or the domain's page)
#   GET  /admin/domains/show?domain=&fragment=1   the status panel alone: the page repaints it every 15 s while the domain
#                                       waits (added, glue-pending, removing, a registrar write pending)
#
# Read from the realm's database (identity.domains) on the login's own handle; the page never holds a registrar key: the
# changes are Hearth::Domains::Manage's, the registrar write a fleet request for the node that holds the account.

use constant NO_TABLE => 'The domains table is not in the realm\'s database yet: it comes with schema identity 021 (hearth apply on an identity node after the upgrade), then sudo hearth domains import on a node with the domains feature.';

sub domains_store ($c) { return $c->app->domains }

# the list asked for (Hearth::Domains::Query: the search, the filters, the sort, the page): the rows of the main table (the
# page and every match), the removed ones (their own list, when no state is asked), the counts per level, the resolvers
sub domains_query ($c) {
    my $st = $c->domains_store;
    my %p = map { ($_ => scalar $c->param($_)) } qw(q state registrar owner level expires glue sort dir per page);
    my ($q, @bad) = Hearth::Domains::Query::parse(\%p);
    my @rows = $st ? eval { $st->list(defined $q->{state} ? (state => $q->{state}) : ()) } : ();
    my $now = time;
    my @main = defined $q->{state} ? @rows : grep { !Hearth::Domains::Store::gone_state($_->{state}) } @rows;
    my @gone = defined $q->{state} ? () : grep { Hearth::Domains::Store::gone_state($_->{state}) } @rows;
    my $res = Hearth::Domains::Query::run(\@main, $q, now => $now);
    # the page asked for may be past the end (a filter narrowed the list): the last page instead
    if ($q->{page} > 1 && !@{ $res->{rows} } && $res->{total}) {
        $q->{page} = int(($res->{total} - 1) / $q->{per}) + 1; $q->{offset} = ($q->{page} - 1) * $q->{per};
        $res = Hearth::Domains::Query::run(\@main, $q, now => $now);
    }
    my $removed = Hearth::Domains::Query::run(\@gone, { %$q, limit => undef, offset => 0 }, now => $now)->{all};
    my %n; $n{ $_->{w}{level} }++ for @{ $res->{all} };
    my $r = $c->app->hearth->{features}{domains};
    my @res = Hearth::Domains::Query::resolvers_of(\@rows, ref $r eq 'HASH' ? $r->{resolvers} : undef);
    my %regs = map { ($_ => 1) } grep { length } map { $_->{registrar} // '' } @rows;
    $regs{$_} = 1 for $c->registrar_choices;
    return { q => $q, bad => \@bad, res => $res, removed => $removed, counts => \%n, resolvers => \@res, now => $now, registrars => [ sort keys %regs ], any => scalar(@rows) };
}
# a link to the list with the query changed (a header to sort by, a page, the CSV): the parameters as given, over the query's
sub list_url ($c, $q, $path = '/admin/domains', %over) {
    my $p = Hearth::Domains::Query::params($q, %over);
    my $u = Mojo::URL->new($path); $u->query(map { ($_ => $p->{$_}) } sort keys %$p);
    return $u->to_string;
}
# the header of a sortable column: a link that sorts by it (again: the other way), aria-sort on the current one
sub sort_head ($c, $q, $key, $label) {
    my $cur = ($q->{sort} // '') eq $key;
    my $next = $cur && !$q->{desc} ? "-$key" : $key;
    my $aria = $cur ? ($q->{desc} ? 'descending' : 'ascending') : undef;
    my $href = Mojo::Util::xml_escape($c->list_url($q, '/admin/domains', sort => $next, page => undef));
    return Mojo::ByteStream->new('<th class="sortable"' . (defined $aria ? qq{ aria-sort="$aria"} : '') . qq{><a href="$href" class="sort-link">} . Mojo::Util::xml_escape($label) . '</a></th>');
}

sub admin_domains ($c, %o) {
    my $st = $c->domains_store;
    my $l = $c->domains_query;
    my $q = $l->{q};
    my %v = (table_ok => ($st ? 1 : 0), can_022 => ($st && $st->has_022 ? 1 : 0), items => $l->{res}{rows}, total => $l->{res}{total}, removed => $l->{removed}, counts => $l->{counts},
             query => $q, bad => $l->{bad}, state => $q->{state}, resolvers => $l->{resolvers}, now => $l->{now}, registrars => $l->{registrars}, any => $l->{any});
    # the results alone, for the page's own script (the search box repaints them as you type)
    return $c->render('admin_domains_results', %v, %o) if $c->param('fragment');
    return $c->admin_render('admin_domains', active => 'domains', buy => $c->buy_state, %v, %o);
}
# GET /admin/domains/csv: the list as the page has it (the search, the filters, the sort) -- every match, not one page
sub admin_domains_csv ($c) {
    my $st = $c->domains_store or return $c->admin_domains(error => NO_TABLE);
    my $l = $c->domains_query;
    my $name = 'domains-' . ($c->app->base_domain =~ s/[^A-Za-z0-9.-]//gr) . '-' . POSIX::strftime('%Y%m%d', gmtime) . '.csv';
    my $h = $c->res->headers;
    $h->content_type('text/csv; charset=utf-8');
    $h->content_disposition(qq{attachment; filename="$name"});
    $h->header('Cache-Control' => 'private, no-store');
    $h->header('X-Content-Type-Options' => 'nosniff');
    return $c->render(data => Mojo::Util::encode('UTF-8', Hearth::Domains::Query::csv($l->{res}{all}, resolvers => $l->{resolvers}, now => $l->{now})));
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
    my $r = eval { Hearth::Domains::Manage::set_glue($c->manage_ctx, $d, $c->param('to') // '', confirm => $c->param('confirm'), id => $c->param('id')) } or do { $c->flash(error => _err($@)); return $c->redirect_to($st->get($d) ? _show($d) : '/admin/domains') };
    $c->flash(notice => $r->{said});
    return $c->redirect_to(_show($r->{domain}));
}
sub admin_domain_remove ($c) {
    my $st = $c->domains_store or return $c->admin_domains(error => NO_TABLE);
    my $d = lc($c->param('domain') // '');
    my $r = eval { Hearth::Domains::Manage::remove($c->manage_ctx, $d, confirm => $c->param('confirm'), id => $c->param('id'), force => ($c->param('force') ? 1 : 0), restore_registrar_dns => ($c->param('restore_registrar_dns') ? 1 : 0)) }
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

# ---- Buy a domain (docs/domains.md "Buying a domain"): queued as the fleet request domains.buy for the node that holds the
# domains vip and the registrar account, behind every guard of Hearth::Domains::Buy. Step 1 is the dry run, shown in words
# when that node has answered; step 2 the order, the domain typed again and the dry run's price.

# what the Buy box needs: the guard's numbers (the realm's settings over the domains nodes' config), the registrar accounts
# that register by API, whether the purchases table and the request queue are there
sub buy_state ($c) {
    require Hearth::Domains::Buy;
    my $st = $c->domains_store;
    my $dbh = $st ? $st->dbh : undef;
    my @facts = $c->facts;
    my $v = Hearth::Domains::Buy::settings_view($dbh, $c->app->hearth, config => Hearth::Domains::Buy::config_from_facts(\@facts, $c->app->hearth), candidates => [ Hearth::Domains::Buy::buy_registrars(\@facts) ]);
    return { %$v, on => ($v->{on} ? 1 : 0), registrars => [ Hearth::Domains::Buy::buy_registrars(\@facts) ], table_ok => ($dbh && Hearth::Domains::Buy::table_ok($dbh) ? 1 : 0), queue_ok => ($c->app->requests ? 1 : 0) };
}
# POST /admin/domains/buy  domain, registrar [, confirm, cost, quote_id]: the dry run (none of them), or the order (all three)
sub admin_domain_buy ($c) {
    my $st = $c->domains_store or return $c->admin_domains(error => NO_TABLE);
    my $b = $c->buy_state;
    my %form = (domain => $c->param('domain') // '', registrar => $c->param('registrar') // '');
    return $c->admin_domains(error => 'Buying is off: set features.domains.buy.max_usd (or the ceiling under Settings -> Buying domains).', buy_form => \%form, status => 400) unless $b->{on};
    return $c->admin_domains(error => 'The purchases table is not in the realm\'s database yet (identity 024): sudo hearth apply on an identity node after the upgrade.', buy_form => \%form, status => 503) unless $b->{table_ok};
    my $rq = $c->app->requests or return $c->admin_domains(error => 'The request queue is not set up on this realm.', buy_form => \%form, status => 503);
    my $s = $c->current;
    my $args = eval { Hearth::Domains::Buy::request_args(%form, confirm => scalar $c->param('confirm'), cost => scalar $c->param('cost'), quote => scalar $c->param('quote_id'), by => $s->{email}) }
        or return $c->admin_domains(error => ucfirst(Hearth::Util::errmsg($@)) . '.', buy_form => \%form, status => 400);
    my $real = defined $args->{confirm} ? 1 : 0;
    my $id = eval { $rq->add(kind => 'domains.buy', args => $args, target => undef, asked_by => $s->{email}) };
    return $c->admin_domains(error => 'The request could not be queued: ' . Hearth::Util::errmsg($@), buy_form => \%form, status => 503) unless defined $id;
    eval { $c->app->store->audit($s->{account_id}, 'domain.buy-asked', { domain => $args->{domain}, request_id => $id + 0, dry_run => ($real ? 0 : 1), ($real ? (cost => $args->{cost}, quote_id => $args->{quote}) : ()), registrar => $args->{registrar}, via => 'page' }) };
    $c->flash(notice => $real ? "The order of $args->{domain} at \$$args->{cost} is queued for the node that holds the registrar account (request $id): it is made there only if every guard holds."
                              : "A dry run of buying $args->{domain} is queued for the node that holds the registrar account (request $id). Nothing is bought.");
    return $c->redirect_to('/admin/domains/buy?request=' . ($id + 0));
}
# GET /admin/domains/buy?request=N: the request's state and words; a dry run that found nothing in the way offers step 2
sub admin_domain_buy_show ($c) {
    my $rq = $c->app->requests or return $c->admin_domains(error => 'The request queue is not set up on this realm.');
    my $id = $c->param('request') // '';
    my $r = $id =~ /^\d{1,12}$/ ? eval { $rq->get($id) } : undef;
    return $c->admin_domains(error => 'No such purchase request.', status => 404) unless $r && $r->{kind} eq 'domains.buy';
    require Hearth::Domains::Buy;
    my $a = ref $r->{args} eq 'HASH' ? $r->{args} : {};
    my $real = defined $a->{confirm} ? 1 : 0;
    my $ready = !$real && $r->{state} eq 'done' ? Hearth::Domains::Buy::ready_line($r->{result}) : undef;
    my $live = ($r->{state} eq 'queued' || $r->{state} eq 'running') ? 1 : 0;
    my %v = (req => $r, args => $a, real => $real, ready => $ready, live => $live, buy => $c->buy_state);
    return $c->render('admin_domain_buy_status', %v) if $c->param('fragment');
    return $c->admin_render('admin_domain_buy', active => 'domains', %v);
}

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
% my $q = $query;
% my %lv = (ok => 'ok', note => 'note', waiting => 'waiting', problem => 'problem', unknown => 'not checked', removed => 'removed');
<form method="get" action="/admin/domains" class="filters" role="search" data-live="#domains-results">
  <div class="form-row filters__q"><label class="form-label" for="dq">Search by name</label><input class="form-input" id="dq" name="q" type="search" value="<%= $q->{q} // '' %>" placeholder="part of a domain name, any case" autocomplete="off" spellcheck="false" maxlength="253"></div>
  <div class="form-row"><label class="form-label" for="dstate">State</label><select class="form-select" id="dstate" name="state">
    <option value="">every state</option>
%   for my $x (Hearth::Domains::Store::STATES()) {
    <option value="<%= $x %>"<%= ($q->{state} // '') eq $x ? ' selected' : '' %>><%= $x %></option>
%   }
  </select></div>
  <div class="form-row"><label class="form-label" for="dlevel">Level</label><select class="form-select" id="dlevel" name="level">
    <option value="">any level</option>
%   for my $x (Hearth::Domains::Query::LEVELS()) {
    <option value="<%= $x %>"<%= ($q->{level} // '') eq $x ? ' selected' : '' %>><%= $lv{$x} %></option>
%   }
  </select></div>
  <div class="form-row"><label class="form-label" for="dreg">Registrar account</label><select class="form-select" id="dreg" name="registrar">
    <option value="">any registrar</option>
%   for my $x (@$registrars) {
    <option value="<%= $x %>"<%= lc($q->{registrar} // '') eq lc $x ? ' selected' : '' %>><%= $x %></option>
%   }
    <option value="none"<%= lc($q->{registrar} // '') eq 'none' ? ' selected' : '' %>>none (TEST or not recorded)</option>
  </select></div>
  <div class="form-row"><label class="form-label" for="dglue">Nameservers</label><select class="form-select" id="dglue" name="glue">
    <option value="">either</option>
    <option value="ok"<%= ($q->{glue} // '') eq 'ok' ? ' selected' : '' %>>glue ok</option>
    <option value="bad"<%= ($q->{glue} // '') eq 'bad' ? ' selected' : '' %>>glue not ok</option>
  </select></div>
  <div class="form-row"><label class="form-label" for="downer">Owner</label><div class="suggest"><input class="form-input" id="downer" name="owner" type="text" value="<%= $q->{owner} // '' %>" placeholder="an address, or none" autocomplete="off" spellcheck="false" data-suggest="/admin/accounts/suggest" data-suggest-key="email"></div></div>
  <div class="form-row"><label class="form-label" for="dexp">Expires within (days)</label><input class="form-input" id="dexp" name="expires" type="number" min="0" max="99999" step="1" value="<%= $q->{expires_within_days} // '' %>" placeholder="any"></div>
  <div class="form-row"><label class="form-label" for="dper">Per page</label><select class="form-select" id="dper" name="per">
%   for my $n (Hearth::Domains::Query::PAGE_SIZES()) {
    <option value="<%= $n %>"<%= $q->{per} == $n ? ' selected' : '' %>><%= $n %></option>
%   }
  </select></div>
% if (defined $q->{sort}) {
  <input type="hidden" name="sort" value="<%= ($q->{desc} ? '-' : '') . $q->{sort} %>">
% }
  <div class="filters__actions"><button type="submit" class="btn btn-primary">Show</button> <a class="btn btn-ghost" href="/admin/domains">Clear</a></div>
</form>
% for my $e (@$bad) {
<p class="banner banner--warn">Left out of the filter: <%= $e %>.</p>
% }
%= include 'admin_domains_results'
%= include 'admin_domains_buy'
% }
</div>

@@ admin_domains_results.html.ep
%# the list's results: the count, the CSV download, the table of this page, the pager, the removed ones -- the page's own
%# script repaints this block as the search box is typed in (GET /admin/domains?fragment=1 with the same query)
% my %pill = (ok => 'pill--ok', note => 'pill--warn', waiting => 'pill--warn', problem => 'pill--error', unknown => '', removed => '');
% my $q = $query;
% my $from = $total ? $q->{offset} + 1 : 0;
% my $to = $q->{offset} + scalar @$items;
% my $pages = $total ? int(($total - 1) / $q->{per}) + 1 : 1;
<div id="domains-results">
<div class="listbar">
<span class="text-muted"><%= $total %> domain<%= $total == 1 ? '' : 's' %><% for my $l (qw(problem waiting note ok unknown)) { next unless $counts->{$l}; %> · <%= $counts->{$l} %> <%= $l eq 'unknown' ? 'not checked' : $l %><% } %><%= $total > @$items ? " -- showing $from to $to" : '' %></span>
% if ($total) {
<a class="btn btn-sm" href="<%= $c->list_url($q, '/admin/domains/csv', page => undef, per => undef) %>" download>Download CSV</a>
% }
</div>
<section class="panel" id="domains"><div class="panel__body">
%   if (!@$items) {
%     if ($any) {
<p class="text-muted">No domain matches<%= defined $q->{q} ? " \"$q->{q}\"" : '' %> with these filters. <a href="/admin/domains">Clear them</a>.</p>
%     } else {
<p class="text-muted">No domains recorded<%= defined $state ? " in the state $state" : '' %>. <code>sudo hearth domains import</code> on a node with the domains feature makes the rows for the domains the realm serves.</p>
%     }
%   } else {
<div class="table-wrap"><table class="table table--compact"><thead><tr><%= $c->sort_head($q, 'domain', 'Domain') %><%= $c->sort_head($q, 'owner', 'Owner') %><%= $c->sort_head($q, 'registrar', 'Registrar') %><%= $c->sort_head($q, 'state', 'State') %><%= $c->sort_head($q, 'expires', 'Expires') %>
%     for my $res (@$resolvers) {
<th>Glue <%= $res %></th>
%     }
<%= $c->sort_head($q, 'checked', 'Checked') %><th>Says</th><th></th></tr></thead><tbody>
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
<td><% if ($x) { %><span class="pill <%= $x->{ok} ? 'pill--ok' : 'pill--error' %>"><%= $x->{ok} ? 'ok' : 'no' %></span><% } else { %><span class="text-muted">not checked</span><% } %></td>
%       }
<td><%= defined $r->{glue_checked_epoch} ? Hearth::Domains::Check::ago($r->{glue_checked_epoch}, $now) : '–' %></td>
<td><span class="pill <%= $pill{ $w->{level} } %>"><%= $w->{headline} %></span></td>
<td><form method="post" action="/admin/domains/check"><input type="hidden" name="domain" value="<%= $r->{domain} %>"><button type="submit" class="btn btn-sm">Check now</button></form><% if (!$r->{base} && !Hearth::Domains::Store::gone_state($r->{state})) { %> <a class="btn btn-sm btn-danger" href="/admin/domains/show?domain=<%= Mojo::Util::url_escape($r->{domain}) %>#remove">Remove</a><% } %></td>
</tr>
%     }
</tbody></table></div>
%   }
% if ($pages > 1) {
<nav class="pager" aria-label="Pages">
<span class="pager__range"><%= $from %>–<%= $to %> of <%= $total %></span>
<a class="btn btn-sm<%= $q->{page} > 1 ? '' : ' is-disabled' %>" href="<%= $c->list_url($q, '/admin/domains', page => 1) %>">First</a>
<a class="btn btn-sm<%= $q->{page} > 1 ? '' : ' is-disabled' %>" href="<%= $c->list_url($q, '/admin/domains', page => $q->{page} - 1) %>" rel="prev">Previous</a>
<span class="text-muted">page <%= $q->{page} %> of <%= $pages %></span>
<a class="btn btn-sm<%= $q->{page} < $pages ? '' : ' is-disabled' %>" href="<%= $c->list_url($q, '/admin/domains', page => $q->{page} + 1) %>" rel="next">Next</a>
<a class="btn btn-sm<%= $q->{page} < $pages ? '' : ' is-disabled' %>" href="<%= $c->list_url($q, '/admin/domains', page => $pages) %>">Last</a>
</nav>
% }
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
</div>

@@ admin_domains_buy.html.ep
%# Buy a domain: step 1 asks for a dry run (the node that holds the registrar account answers it in words); step 2 is on
%# the request's page once the dry run found nothing in the way. Off, the box says why.
% my $bf = stash('buy_form') // {};
<section class="panel" id="buy"><div class="panel__head"><h2 class="panel__title">Buy a domain</h2></div><div class="panel__body">
% if (!$buy->{on}) {
<p class="banner banner--info">Buying is off: set features.domains.buy.max_usd (on the domains nodes' config), or the ceiling under <a href="/admin/settings#domains-buy">Settings -> Buying domains</a>.</p>
% } elsif (!@{ $buy->{registrars} }) {
<p class="text-muted">No registrar account of the realm registers domains by its API (Porkbun does; Namecheap does not): buy it at the registrar's site, then Add a domain above.</p>
% } elsif (!$buy->{table_ok}) {
<p class="banner banner--info">The purchases table is not in the realm's database yet (identity 024): <code>sudo hearth apply</code> on an identity node after the upgrade.</p>
% } else {
<p>Money is spent here, so it goes in two steps. First a <strong>dry run</strong>: the node that holds the registrar account asks the registrar whether the name is available, its price, whether the TLD can be registered by API, how it would be paid and the account's balance -- nothing is bought. Then, if nothing is in the way, <strong>Buy &lt;domain&gt; for $X</strong>, with the domain typed again. At most <strong>$<%= $buy->{max_usd} %></strong> an order and <strong><%= $buy->{per_day} %></strong> order<%= $buy->{per_day} == 1 ? '' : 's' %> in any 24 hours (<a href="/admin/settings#domains-buy">Settings</a>).</p>
<form method="post" action="/admin/domains/buy">
  <div class="form-row"><label class="form-label" for="buy-domain">Domain</label><input class="form-input" id="buy-domain" name="domain" type="text" placeholder="newname.example" value="<%= $bf->{domain} // '' %>" autocomplete="off" spellcheck="false" required></div>
%   if (@{ $buy->{registrars} } > 1) {
  <div class="form-row"><label class="form-label" for="buy-registrar">Registrar account</label><select class="form-select" id="buy-registrar" name="registrar">
%     for my $n (@{ $buy->{registrars} }) {
    <option value="<%= $n %>"<%= ($bf->{registrar} // '') eq $n ? ' selected' : '' %>><%= $n %></option>
%     }
  </select></div>
%   } else {
  <input type="hidden" name="registrar" value="<%= $buy->{registrars}[0] %>">
  <p class="text-muted">At the registrar account "<%= $buy->{registrars}[0] %>".</p>
%   }
  <div class="form-actions"><button type="submit" class="btn btn-primary">Dry run: what would it cost?</button></div>
</form>
<p class="text-muted">A domain bought is not served yet: Add a domain brings it into the realm. Hearth never renews or tops up anything.</p>
% }
</div></section>

@@ admin_domain_buy.html.ep
%# one purchase request (domains.buy): its state and words; a dry run with nothing in the way offers the order
% layout 'hearth', title => 'Buy ' . ($args->{domain} // 'a domain'), app_name => 'Admin', menu_email => $s->{email};
<div class="wide">
<p><a href="/admin/domains#buy">&larr; Domains</a></p>
<h1><%= $real ? 'Buying' : 'Dry run:' %> <%= $args->{domain} %></h1>
%= include 'admin_banners'
%= include 'admin_domain_buy_status'
</div>

@@ admin_domain_buy_status.html.ep
%# repainted every 5 s while the node has not answered (fragment=1)
<div id="buy-status"<%== $live ? ' data-src="/admin/domains/buy?request=' . ($req->{request_id} + 0) . '&amp;fragment=1" data-every="5"' : '' %>>
<section class="panel"><div class="panel__head"><h2 class="panel__title"><%= $real ? 'The order' : 'What the registrar says' %></h2><span class="state--<%= $req->{state} %>"><%= $req->{state} %></span></div><div class="panel__body">
<p class="text-muted">Request <%= $req->{request_id} %>, asked by <%= $req->{asked_by} %> <%= when_text($req->{asked_at}) %><%= defined $args->{registrar} ? " at the registrar account \"$args->{registrar}\"" : '' %><%= $real ? " for \$$args->{cost}" : ' -- nothing is bought' %>.</p>
% if ($live) {
<p>Waiting for the node that holds the registrar account (it takes requests every minute)<%= $req->{state} eq 'running' ? ': it is asking the registrar now' : '' %>. This updates by itself.</p>
% } elsif ($req->{state} eq 'cancelled') {
<p>Cancelled.</p>
% } else {
%   for my $l (grep { !/^ready to buy: / } split /\n/, $req->{result} // '') {
%     if ($l =~ /^cannot be bought: (.*)$/) {
<p class="banner banner--error">Cannot be bought: <%= $1 %></p>
%     } elsif ($l =~ /^\s+(.*)$/) {
<p class="text-muted" style="margin-left:1.5rem"><%= $1 %></p>
%     } else {
<p<%== $req->{state} eq 'failed' ? ' class="banner banner--error"' : '' %>><%= $l %></p>
%     }
%   }
% }
</div></section>
% if ($ready && !$live) {
<section class="panel danger-zone" id="order"><div class="panel__head"><h2 class="panel__title">Buy <%= $ready->{domain} %> for $<%= $ready->{price} %></h2></div><div class="panel__body">
%   if (!$buy->{on}) {
<p class="banner banner--info">Buying is off: set features.domains.buy.max_usd (or the ceiling under <a href="/admin/settings#domains-buy">Settings</a>).</p>
%   } else {
%     if (!defined $ready->{quote_id}) {
<p class="banner banner--info">The node that answered made no quote (the quotes table, identity 025, is not in the realm's database yet, or the node runs an older hearthd): an order needs one. Run <code>sudo hearth apply</code> on an identity node, then a new dry run.</p>
%     } else {
<p>This spends <strong>$<%= $ready->{price} %></strong> at the registrar account "<%= $ready->{registrar} %>". The node that holds it checks every guard again first (the price must still be $<%= $ready->{price} %>, under the ceiling of $<%= $buy->{max_usd} %>, the day's count) and makes the order only within 15 minutes of this click, with this dry run's quote <code title="<%= $ready->{quote_id} %>"><%= substr($ready->{quote_id}, 0, 8) %></code> (good for one order, 15 minutes). An order whose answer is lost is never sent twice.</p>
<form method="post" action="/admin/domains/buy">
  <input type="hidden" name="domain" value="<%= $ready->{domain} %>"><input type="hidden" name="registrar" value="<%= $ready->{registrar} %>"><input type="hidden" name="cost" value="<%= $ready->{price} %>"><input type="hidden" name="quote_id" value="<%= $ready->{quote_id} %>">
  <div class="form-row"><label class="form-label" for="buy-confirm">Type the domain again to confirm</label><input class="form-input" id="buy-confirm" name="confirm" type="text" placeholder="<%= $ready->{domain} %>" autocomplete="off" spellcheck="false" required></div>
  <div class="form-actions"><button type="submit" class="btn btn-danger">Buy <%= $ready->{domain} %> for $<%= $ready->{price} %></button></div>
</form>
%     }
%   }
</div></section>
% } elsif ($real && $req->{state} eq 'done') {
<p><a class="btn btn-primary" href="/admin/domains?q=<%= Mojo::Util::url_escape($args->{domain}) %>#add">Next: Add <%= $args->{domain} %> to the realm</a></p>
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
<form method="post" action="/admin/domains/glue"><input type="hidden" name="domain" value="<%= $d %>"><input type="hidden" name="id" value="<%= $r->{uuid} // '' %>">
  <div class="form-row"><label class="form-label" for="glue-to">Point it at</label><select class="form-select" id="glue-to" name="to">
%     if (!$gone) {
    <option value="suite"<%= $r->{delegate} eq 'suite' ? ' selected' : '' %>>the realm's nameservers</option>
%     }
    <option value="registrar"<%= $r->{delegate} eq 'registrar' || $gone ? ' selected' : '' %>>the registrar's own DNS (hand it back)</option>
  </select></div>
  <div class="form-row"><label class="form-label" for="glue-confirm">Type the domain to confirm<% if (defined $r->{uuid}) { %> <small class="text-muted">(id <code title="<%= $r->{uuid} %>"><%= substr($r->{uuid}, 0, 8) %></code>)</small><% } %></label><input class="form-input" id="glue-confirm" name="confirm" type="text" placeholder="<%= $d %>" autocomplete="off" spellcheck="false" required></div>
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
<form method="post" action="/admin/domains/remove"><input type="hidden" name="domain" value="<%= $d %>"><input type="hidden" name="id" value="<%= $r->{uuid} // '' %>">
%       if (length($r->{registrar} // '') && !$r->{no_registrar} && !($rp && $rp->{expired})) {
  <div class="form-row"><label class="check"><input type="checkbox" name="restore_registrar_dns" value="1"> <span>Also hand its DNS back to the registrar "<%= $r->{registrar} %>" (its own nameservers)</span></label></div>
%       }
  <div class="form-row"><label class="check"><input type="checkbox" name="force" value="1"> <span>Drop the zone at the next check, without waiting for the resolvers</span></label></div>
  <div class="form-row"><label class="form-label" for="remove-confirm">Type the domain to confirm<% if (defined $r->{uuid}) { %> <small class="text-muted">(id <code title="<%= $r->{uuid} %>"><%= substr($r->{uuid}, 0, 8) %></code>)</small><% } %></label><input class="form-input" id="remove-confirm" name="confirm" type="text" placeholder="<%= $d %>" autocomplete="off" spellcheck="false" required></div>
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
% if (defined $r->{uuid}) {
<p class="text-muted">Id: <code><%= $r->{uuid} %></code></p>
% }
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
