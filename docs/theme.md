# theme -- the look every Hearth web app shares

Every page a Hearth app serves (login, notes, drive, calendar's web view, search, and Roundcube's logo
and tab icon) takes its look from **one place**: a *skin*, a directory of a few files. The package ships
the skin `default` (dark, no web fonts, nothing fetched from outside the suite) in
`/usr/share/hearth/theme/default/`:

| file | what it is |
|---|---|
| `theme.css` | the stylesheet (colours as CSS variables at the top, the top bar, menus, buttons, forms, tables, the responsive rules) |
| `shell.js` | the small script behind the menus (the app launcher, the account menu, modals, toasts) |
| `logo.svg` | the logo in the top bar; the stock one says NEED LOGO |
| `favicon.svg` | the tab icon |
| `head.html.ep` | the `<head>` parts of a page (title, icon, stylesheet) |
| `header.html.ep` | the top bar: logo, the app's name, the invite box (`docs/invites.md`; on a phone a row of its own under the bar), the launcher (one tile per app of the suite; the admin tiles for an admin), the account menu (settings, account page, the admin entries, sign out) |
| `footer.html.ep` | the footer line and the script tag |

## Changing the look

Put a file of the same name under `/etc/hearth/theme/default/` and run `hearth apply`: it replaces the
stock one, on every site of this node. The usual first step is the logo:

```sh
sudo install -D -m 644 my-logo.svg /etc/hearth/theme/default/logo.svg
sudo hearth apply
hearth web theme          # which file comes from where
```

A whole skin of your own is a directory under `/etc/hearth/theme/<name>/` (or
`/usr/share/hearth/theme/<name>/` if you package it) named in the config; anything the skin leaves out
comes from `default` (your `/etc/hearth/theme/default/` files first, then the stock ones), so a skin can
be one stylesheet:

```yaml
theme:
  skin: blue                 # /etc/hearth/theme/blue/ over /usr/share/hearth/theme/blue/ (default: default)
  product: Blue Suite        # the name in page titles and the logo's alt text (default: base_domain)
  footer: "Blue Suite is run by Us - https://us.example/"   # the footer line; links written out are clickable
  sites:                     # the launcher's tiles instead of the derived ones (every enabled app, alphabetical)
    - { href: "//drive.example.com/", label: Drive, icon: drive }      # icons: account calendar chat contacts drive mail notes search
```

The derived tiles are the apps of the **suite**, alphabetical, scheme-relative: Calendar, Chat, Contacts, Drive,
Email (webmail), Notes, Search, and **Account** (`account.<base_domain>`, the login's account page). In a
fleet (`fleet.nodes` set) an app counts when it is enabled on **any** node that answered the last fleet
overview (docs/fleet.md, "The fleet screen": the suite's database, else the file on this node; read at most
once a minute), so a drive node whose trio runs drive alone still offers the suite's seven apps -- plus
whatever this node's own config enables; a node in no fleet, or one where no overview is kept yet, shows
its own apps. Roundcube's account menu (`docs/webmail.md`) is built from the same list at `hearth apply`. An account with the **admin** role gets two more, under an "Admin" caption after the apps,
and the same two entries under an "Admin" heading in the account menu: **Admin** (`login.<base_domain>/admin`,
the accounts page) and **Metrics** (`metrics.<base_domain>`), the latter only when the metrics feature runs
somewhere in the fleet (`fleet.metrics` names its node, or the feature is enabled here). A plain user never
sees them; `theme.sites` does not change them. The header learns the roles the way it learns the address:
from the app's `current` (a session row carries `admin,user`; an app behind `auth_request` reads
`X-Hearth-Roles`), or outright from `theme_header ... roles => '...'`.

Every tile and menu entry is a plain `<a href>` and `shell.js` never handles its click (a modified or
middle click is the browser's: a new tab), so a tile opens in a new tab like any link.

`hearth apply` merges the layers into `/var/lib/hearth/theme/`; nginx serves that directory at `/_theme/`
on every site (`/_theme/theme.css`, `/_theme/logo.svg`, ...), and the daemons read their page parts from
it. The files are the same on every node that serves pages, and **`hearth export | hearth import` carries them**:
the bundle takes every file under `/etc/hearth/theme/` (any skin, and the landing page's files under
`/etc/hearth/theme/landing/` -- `docs/web.md`, "The landing page"; text as text, a png as base64; **up to 8 MB in
all** -- a bigger skin is a package, a landing page that size a static site of its own) and the `theme:` block, and
import writes the files to the same paths (root, 0644, directories 0755) and the block as
`/etc/hearth/config.d/theme.yml` when the node has no `theme:` of its own anywhere. So put the logo -- and the landing
page, if you have one -- on the first node before the others join, and they join with it; a node that joined before
gets them from the next `export | import` (then `hearth apply` there). Import adds and replaces, it never removes: a
file a node has that the bundle lacks stays until you remove it by hand. A skin under
`/usr/share/hearth/theme/<name>/` travels as a package instead and is never in the bundle. The `landing` directory is
not a skin (`theme.skin: landing` is a config problem); `/etc/hearth/theme/` holds the skins and it, nothing else.

## For an app's templates

An app built on `Hearth::App` has the helpers (`Hearth::Theme::install` gives them to any Mojolicious app):

```
<!doctype html><html lang="en"><head><%= theme_head 'Trash' %></head><body class="app">
<%= theme_header app => 'Drive', links => [ { href => '/new', label => 'New' } ], settings => '/settings' %>
<div class="app__body"> ... </div>
<%= theme_footer %>
</body></html>
```

The header shows the launcher and the account menu when someone is signed in (`current`), and only the
logo and the app's name otherwise (the sign-in page). An app adds its own few rules in a `<style>` of its
own, written against the variables of `theme.css` (`--surface`, `--border`, `--text-muted`, ...), so a
skin's palette carries through.

A desktop page uses most of the screen: `.container` (and the login's pages) stop at
`--container-max-width`, `min(1600px, 94vw)`. Listings, grids and panels take that width; prose and forms
keep a readable measure of their own (a `max-width` on the app's `.reading`, on a form's fields -- the
account page caps its fields at 40rem).

## The class vocabulary

`theme.css` carries the parts the apps share, so an app's own `<style>` is only its layout. The names,
by component (every colour and size is a variable, so a skin's palette carries through):

| component | classes |
|---|---|
| the shell | `.app` on `<body>`, `.app__body` (the row of side nav and main), `.app__main`, `.container`, `.container--narrow` (a sign-in-style page) |
| the top bar | `.topbar`, `.topbar__brand`, `.topbar__logo`, `.topbar__app`, `.topbar__spacer`, `.topbar__actions`; the invite box `.topbar__invite` (+ `.is-closed`), `.invitebar__input`, `.invitebar__btn`; the launcher `.launcher`, `.launcher-btn`, `.launcher__panel`, `.launcher__grid`, `.launcher__group` (the caption over the admin tiles), `.launcher__tile`, `.launcher__icon`, `.launcher__label`; the account menu `.profile`, `.profile-btn`, `.avatar`, `.caret` |
| menus | `.menu` (+ `.open`), `.menu--left`, `.menu-head`, `.menu-email`, `.menu-sub`, `.menu-group` (a caption over a group of entries), `.menu-item` (+ `.danger`), `.menu-sep`; a trigger carries `data-menu="<panel id>"` |
| side nav | `.sidenav` (a column; a scrolling row under 860px, fading at its right edge to say so), `.sidenav__item` (+ `.is-active`), `.sidenav__group`, `.sidenav__foot` (pinned to the bottom, above a line), `.badge` (a count at the end of an item) |
| side nav, tree variant | `.sidenav--tree` stays a column on narrow screens, hidden until the checkbox `.sidenav-toggle` before `.app__body` is ticked by a `.sidenav-btn` label in the page (the markup is in `theme.css`) |
| tree | `.tree`, `.tree__root`, `.tree__list` (nested lists indent; `[hidden]` ones are closed), `.tree--lazy` / `.tree--full` (a tree fetched as it opens is drawn twice; the full one shows when `<html>` lacks the class `js`, which the page adds from a script in its head), `.tree--lazy` / `.tree--full` (a tree fetched as it opens is drawn twice; the full one shows when `<html>` lacks the class `js`, which the page adds from a script in its head), `.tree__row` (+ `.is-active`, `.is-drop`), `.tree__toggle` (`aria-expanded` turns the arrow, `aria-busy` dims it, `.is-leaf` is the empty one), `.tree__name`, `.tree__cut` |
| buttons | `.btn`, `.btn-primary`, `.btn-ghost`, `.btn-danger`, `.btn-sm`, `.btn-icon`, `.is-loading`, `[disabled]` |
| forms | `.form-row`, `.form-label`, `.form-input`, `.form-select`, `.form-textarea`, `.form-hint`, `.form-error`, `.is-invalid`, `.form-actions`, `.form-inline`, `.check` (a label around a checkbox or radio) |
| panels | `.panel`, `.panel__head`, `.panel__title`, `.panel__body`, `.panel__foot` |
| tables | `.table-wrap` (scrolls sideways), `.table`, `.table--compact`, `.table--sticky` (a table outside a wrap: its head sticks under the top bar), `th.sortable` + `aria-sort`, `.num` (right-aligned, tabular figures) |
| popover | `details.pop` (+ `.pop--right`: the panel hangs from the right edge), `.pop__panel`, `.pop__close` (shown on narrow screens, where the panel is a sheet at the bottom); `shell.js` keeps one open at a time and closes on Escape. `summary.no-marker` is a summary without the disclosure triangle |
| icons | `theme_icon('drive')` draws a launcher icon (28px, `.launcher__icon`); `theme_icon('pdf', size => 18)` a file-type icon (`.icon .icon--pdf`; `.icon--folder` is the brighter one). Names: `account admin calendar chat contacts drive mail metrics notes search` and `folder file image video audio text document spreadsheet presentation archive pdf code`; an unknown name draws the generic one |
| chips, banners, toasts | `.pill` (+ `--ok --warn --error --info`), `.banner` (+ the same), `.toasts` / `.toast` (made by `HearthShell.toast(text, kind)`) |
| modal | `.backdrop`, `.modal`, `.modal__head`, `.modal__body`, `.modal__foot`; `data-modal-open="<id>"` and `data-modal-close` on buttons |
| small patterns | `.kv` (a definition list in two columns), `.progress` / `.progress__bar`, `.stat` / `.stat-grid`, `.breadcrumb` / `.breadcrumb__sep`, `.empty` / `.empty__title`, `.spinner`, `.toolbar` / `.toolbar__spacer`, `.appfoot` |
| utilities | `.sr-only`, `.text-muted`, `.text-center`, `.stack`, `.row`, `.mono`, `.tabular`, `.hide`; the responsive helpers `.hide-md` (gone under 860px), `.hide-sm` (under 480px), `.only-md` and `.only-sm` (shown only there) -- for table columns mostly |

Breakpoints: 860px (the side nav becomes a row, the popover a sheet, inputs grow to 16px so iOS does not
zoom) and 480px (the app's name leaves the top bar); `pointer: coarse` makes every control 40px tall.
