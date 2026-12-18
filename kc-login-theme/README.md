![Sweden Connect](../../docs/images/sweden-connect.png)

# kc-login-theme

Four Keycloak 26.x login themes, packaged as a single provider JAR. Two carry DIGG's look and two
carry Digitaliseringsmyndighetens (DMY):

- **`DiggDs`** is identity-provider selection only, no username/password form.
- **`DiggDSPsw`** is `DiggDs`'s look, but with a username/password badge inside the `Legitimering`
  tab.
- **`DmyDs`** is `DiggDs` in DMY's colours and with DMY's logo.
- **`DmyDsPsw`** is `DiggDSPsw` in DMY's colours and with DMY's logo.

All four extend the stock `keycloak.v2` login theme and override only what differs. Every other
page, such as password reset and OTP, comes from `keycloak.v2` and takes its colours and typeface
from the stylesheet of the theme in use.

Dark mode is turned off in all four. The DIGG themes follow a reference portal that has no dark
variant; DMY's design system does have one, but these themes only implement the light mode.


## Identity-provider grouping

The alias patterns for the `Tjänstelegitimation` tab are matched in `isServiceIdp()` in each
theme's `login.ftl`. An alias that matches none of them lands in `Legitimering`, so a newly added
identity provider always appears somewhere on the page. Note that a plain `freja` alias (personal
Freja eID) is **not** matched — only `frejaorg` (Freja eID for organisations) counts as a service
credential.

## Contents

Everything is under `src/main/resources/`.

| File | Purpose |
| :--- | :--- |
| `META-INF/keycloak-themes.json` | Tells Keycloak that the JAR holds the themes `DiggDs`, `DiggDSPsw`, `DmyDs` and `DmyDsPsw`, all of type `login`. |
| `theme/<name>/login/theme.properties` | Sets the parent theme `keycloak.v2`, turns off dark mode, sets `locales=sv,en` and adds the stylesheet. |
| `theme/<name>/login/template.ftl` | The page frame for every page, including error pages: a copy of `keycloak.v2`'s `template.ftl` with the card top bar (language switcher + logo) inside the card. |
| `theme/DiggDs/login/login.ftl`, `theme/DmyDs/login/login.ftl` | The login page: the `Legitimering`/`Tjänstelegitimation` tabs. No password form. |
| `theme/DiggDSPsw/login/login.ftl`, `theme/DmyDsPsw/login/login.ftl` | The same, plus the `Användarnamn Lösenord` badge and its password form. |
| `theme/DiggDs/login/resources/css/digg-ds.css` | Colours, typeface, the top bar, the tabs and the button styling. |
| `theme/DiggDSPsw/login/resources/css/digg-ds-psw.css` | The same, plus the password badge and the primary submit button, kept in step with `digg-ds.css` by hand. |
| `theme/DmyDs/login/resources/css/dmy-ds.css` | The same as `digg-ds.css`, in the colours of Digitaliseringsmyndighetens design system. |
| `theme/DmyDsPsw/login/resources/css/dmy-ds-psw.css` | The same, plus the password badge and the primary submit button, kept in step with `dmy-ds.css` by hand. |
| `theme/Digg*/login/resources/img/` | DIGG's own logo (the full wordmark, used in `.ds-card-topbar`) and favicon. |
| `theme/Dmy*/login/resources/img/` | DMY's stacked wordmark in Blå 800, and DMY's favicon. |
| `theme/Digg*/login/resources/fonts/` | Ubuntu 400 and 700, latin and latin-ext (separate copies per theme; Keycloak resource directories are not shared between themes). The DMY themes ship no fonts. |
| `theme/<name>/login/messages/messages_en.properties`, `messages_sv.properties` | The page title (`loginAccountTitle`), the two tab labels (`scLegitimering`, `scServiceIdp`) and the language switcher's accessible name (`scChangeLanguage`); in the `*Psw` themes also the password badge label (`scUsernamePassword`). |

Theme names have no space, because Keycloak uses them as directory names.

## Colours and typeface

The DIGG themes take their colours and the Ubuntu typeface from DIGG's own discovery service.

The DMY themes take their colours from the light-mode values of Digitaliseringsmyndighetens design
system (*Färger för webb för tjänster, webbplatser och system*, version 1.1): Blå 500 (`#3261e5`)
as the action colour for buttons and links, Blå 700 (`#143792`) as its hover state, Blå 800
(`#051b56`) for the logo and the focus outline, Grå 900 (`#141414`) for text, Grå 100 (`#e8e8e8`)
for lines, Sand 100 (`#f6f4f0`) for the page behind the card and Röd 700 (`#9d2925`) for errors.
Each is a named variable at the top of `dmy-ds.css`. The typeface is the Arial/Helvetica stack that
DMY's own branding banner uses, so no webfont is shipped.

## Build

```bash
mvn -U -DskipTests clean package
```

(Run from the repository root or from `keycloak/kc-login-theme/`.)

The JAR holds resources only. There is no Java code, and nothing is filtered, so the fonts and the
logos reach the JAR byte for byte.

The module is part of the plugin distribution ZIP that `keycloak/plugin-distribution` assembles, so
`compose/keycloak-scripts/install-keycloak-plugins.sh` builds it and installs it next to the other
plugin JARs.

## Install into Keycloak 26.x

```bash
cp target/kc-login-theme-<version>.jar /opt/keycloak/providers/
/opt/keycloak/bin/kc.sh build
/opt/keycloak/bin/kc.sh start --optimized
```

Restart Keycloak after the JAR has been added. A Keycloak that runs with `start --optimized` needs
`kc.sh build` first, as for any provider.

## Configure in the Admin Console

1. Go to **Realm settings** → **Themes**.
2. Set **Login theme** to `DiggDs`, `DiggDSPsw`, `DmyDs` or `DmyDsPsw`.
3. Save.

To give a single client another look than the rest of the realm, set the login theme on the client
instead, under **Clients** → *client* → **Advanced**.

All four themes list `locales=sv,en` in `theme.properties`, with `loginAccountTitle=Logga in` set as
the Swedish page title. Swedish is used whenever the browser's `Accept-Language` header, a `kc_locale`
parameter or a saved locale selects it; otherwise Keycloak falls back through its normal locale
resolution (see the realm's **Localization** settings for the realm-wide default, and **Language
switcher** above for the globe button). Language selection requires Swedish and English to both be
enabled for the realm, under **Realm settings** →
**Localization**.

The identity providers must already be configured under **Identity providers**; aliases that match
`siths`, `efos` or `frejaorg` land in the `Tjänstelegitimation` tab, everything else lands in
`Legitimering` (see **Identity-provider grouping** above).

## Changing the look

**All four themes** (same base structure, separate resource trees kept in step by hand):

- **Colours, typeface and logo:** edit the design tokens at the top of the theme's stylesheet —
  `digg-ds.css` (`DiggDs`), `digg-ds-psw.css` (`DiggDSPsw`), `dmy-ds.css` (`DmyDs`) or
  `dmy-ds-psw.css` (`DmyDsPsw`). Each `*-psw.css` is kept in step with its plain counterpart by
  hand.
- **Which alias counts as a service credential:** edit `isServiceIdp()` in the theme's `login.ftl`.
- **A tab label, or the password badge label:** edit the `scLegitimering`/`scServiceIdp` (all four
  themes) or `scUsernamePassword` (the `*Psw` themes only) key in the theme's `messages` files.
- **The layout of the login page:** edit `login.ftl`.
- **The logo, the language switcher or anything else shared by all pages:** edit `template.ftl`.

Any change means a rebuild. For quick iteration against a real Keycloak instance, a copy of the
theme directory can be mounted at
`/opt/keycloak/themes/<theme-name>/login`. The Docker Compose file already
mounts `compose/config/keycloak/themes` there, and starts Keycloak with theme caching turned off, so
a reload shows the change. Remove that copy again before using the JAR, since two themes with the
same name conflict.

## A note on stability

Each `login.ftl` and `template.ftl` is a copy of the corresponding file of `keycloak.v2`, with the
changes described above. `DiggDSPsw` and `DmyDsPsw` also rely on the macros of that theme
(`field.ftl`, `buttons.ftl` and `passkeys.ftl`), since they have a password form to submit.
`template.ftl` relies on the `locale` bean (`locale.currentLanguageTag`,
`locale.supported[].languageTag`/`.url`) for the language switcher. Keycloak does not treat any of
these as a stable API. All four themes match the `keycloak.v2` login theme of Keycloak 26.8.1 (its `login.ftl` and `template.ftl` are unchanged
since 26.7.3). On
every Keycloak upgrade, compare each `login.ftl` and `template.ftl` with the same file of the new
`keycloak.v2` theme and bring over what has changed.

In the DIGG themes, the title/tab typography and button metrics (colour, radius, shadow, size, font
weight — see the design-token comment at the top of `digg-ds.css`) are matched byte-for-byte to the
reference design's actual rendered page (a Material-UI app), not to DIGG's generic published design
tokens, since that was the explicit goal. If the reference's own styling changes, these values will
need re-measuring against it, not against DIGG's design-token documentation.

---

Copyright &copy; 2026, [Myndigheten för digital förvaltning - Swedish Agency for
Digital Government (DIGG)](https://www.digg.se). Licensed under version 2.0 of the
[Apache License](https://www.apache.org/licenses/LICENSE-2.0).
