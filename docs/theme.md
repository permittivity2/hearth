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
| `header.html.ep` | the top bar: logo, the app's name, the launcher (one tile per app of the suite), the account menu (settings, account page, sign out) |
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
    - { href: "//drive.example.com/", label: Drive, icon: drive }      # icons: account calendar drive mail notes search
```

`hearth apply` merges the layers into `/var/lib/hearth/theme/`; nginx serves that directory at `/_theme/`
on every site (`/_theme/theme.css`, `/_theme/logo.svg`, ...), and the daemons read their page parts from
it. The files are the same on every node that serves pages: put the skin on each (or ship it in a package).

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
