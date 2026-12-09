# TunnelMac guide

Everything the [README](../README.md) leaves out: how each protocol is handled, what the
app stores and where, updates, migration and removal.

- [Installation details](#installation-details)
- [Usage](#usage) · [OpenVPN](#openvpn) · [WireGuard](#wireguard) · [GlobalProtect](#globalprotect) · [Certificates](#fortinet-client-certificates-and-gateway-certificates)
- [Settings](#settings)
- [Update check](#update-check)
- [Updates, migration and removal](#updates-migration-and-removal)
- [Behavior while preparing 1.0.0](#behavior-while-preparing-100)

## Installation details

For a manual install, download `TunnelMac-<version>-arm64.dmg` (Apple Silicon) or
`TunnelMac-<version>-x86_64.dmg` (Intel) and `SHA256SUMS`
from [Releases](https://github.com/luizmz94/tunnelmac/releases), check the
checksum with `shasum -a 256 -c SHA256SUMS --ignore-missing`, open the disk image and
drag TunnelMac to Applications. The setup guide then installs the clients you need. The
`.zip` archives hold the same signed app; in-app updates and Homebrew use them.

Releases are built for **Apple Silicon (arm64)** and **Intel (x86_64)**, as separate
archives; the Homebrew cask picks the one for your Mac. The full local suite runs in CI
on Apple Silicon before a release; the Intel app is cross-compiled from the same code. The code targets macOS 13+
with standard material fallbacks before macOS 26; the new Liquid Glass APIs require
macOS 26+.

On Intel, Homebrew installs into `/usr/local` (Apple Silicon: `/opt/homebrew`) and
TunnelMac looks for the clients there. Homebrew no longer builds Intel bottles for
every formula, so installing OpenVPN in particular may compile it and its
dependencies from source. If a source build fails, run the same `brew install` again
before reporting it. Approve the clients only after they are installed.

Install the signed/notarized app in `/Applications/TunnelMac.app`. On first launch a
setup guide opens in five steps: **Escolher as VPNs** (installed and outdated clients
are detected, with the exact `brew install`/`brew upgrade` command and a **Verificar**
button), **Ativar o serviço**, **Permitir em segundo plano** (System Settings → General →
Login Items opens from the guide's button), **Aprovar os clientes** with an
administrator account, and **Pronto**. **Agora não** postpones it until the next launch;
everything stays available in Configurações… → Serviço privilegiado (also reachable
from the shield button or **Gerenciar…**). Each macOS user needs runtime approval.
Root is needed for openfortivpn/pppd to configure tunnels, routes and DNS; the GUI
always runs as a normal user. The runtime is copied to a protected root-owned
location, inventoried and integrity-checked before every connection.

## Usage

Use **+** → **Fortinet SSL VPN** to save a host, port, username and password or SAML authentication.
Each Fortinet connection chooses its **Cliente VPN**: **OpenConnect** (`--protocol=fortinet`,
preselected for new connections) or **openfortivpn**. Connections saved before this choice
existed keep openfortivpn until you change it. With OpenConnect, TunnelMac's network script
sets the address and the gateway's routes, and the DNS follows what the gateway sends:

- **Split DNS** (domains with their own servers): the helper publishes each group as a
  per-domain resolver. The Mac's default DNS is untouched.
- **Search domain only** (no split DNS): the script publishes the tunnel's DNS servers for
  those domains, also per domain, and keeps them as search domains for short names. When a
  zone comes both ways, the split-DNS group wins and the search domain stays for short names.
  This is redone whenever the script configures the network again; a normal reconnect keeps
  the tunnel and leaves the resolvers as they were.
- **Full tunnel** (the gateway routes everything): the script publishes the tunnel's DNS for
  every name while the VPN is up; the previous DNS returns when disconnecting.

Without DNS domains nothing is published and the log says so.

**Use the VPN DNS** (Fortinet, both clients; on for new connections, off for connections saved
before the option existed): while the tunnel is up, the tunnel's DNS servers answer every name,
as FortiClient does when the gateway announces no domains. With OpenConnect they are the
servers the network script configured in its last connect (what was really negotiated, each
one routed through the tunnel), read again whenever the script configures the network again in
the same session; with openfortivpn, those of its last address line, each one routed through
the ppp interface (a host route is added when the gateway's routes do not cover it, and a
server that still leaves another way is not used, neither for every name nor in the resolver of
the gateway's domains). The helper applies them with the
same mechanism as the internet DNS (journal first, restored when the connection ends, undone by
the next helper start after a crash) and they take precedence over the internet DNS chosen in
Settings; a session configured again keeps its place, so it never overtakes a newer one. What
the user saves in System Settings while the VPN is up (another server, automatic, or even the
VPN's own address) is what is in effect after disconnecting; without such a change, the DNS from
before the VPN returns. If there are no usable servers, the internet DNS (or the current one) stays.
Turning it off keeps the Mac's DNS (or the internet DNS) for names outside the gateway's
domains, which still use the VPN's DNS through per-domain resolvers. It does not change a
**full tunnel** through OpenConnect: there the network script already sends every name to the
VPN's DNS (see above), with or without the option.

Before any credential is sent, the app checks the gateway's certificate: it must match the
trusted SHA-256 saved in the profile, or, without one, macOS must trust it for that host. The
helper then pins that certificate's public key for OpenConnect, and the pin is its only source
of trust (system trust off, no CA file): the login is bound to the approved public key, and a
gateway presenting another key is refused before the password is used.
OpenConnect covers username and password (realm and port included) and SAML in the browser,
either one with or without a client certificate from the Keychain. A second factor typed as a
code or token still needs SAML (or openfortivpn).
With SAML, OpenConnect has no browser login of its own: TunnelMac performs it as openfortivpn
does, in the default browser. After the certificate check it opens `/remote/saml/start`, waits
for the gateway's return on `127.0.0.1:8020` (IPv4 loopback only, one return, then closed) and
exchanges that id for the gateway session (`/remote/saml/auth_id`), accepting only the key it
has just approved and presenting the client certificate if the gateway asks for one. The
session stays in memory and reaches OpenConnect on stdin only; no user name is sent. Each
connection opens a new browser login (the session is not saved).
Limitation (same as FortiClient's external browser and openfortivpn): the return carries only
the id, with no state, so it cannot be tied to the login that was opened; while a login waits,
another program on this Mac could deliver another session id of the same gateway. Fortinet
documents this flow as unsupported with SSL VPN realms.
The app never retries a failed login with the other client by itself.
Passwords are stored in Keychain. Each profile has its own session, timer and
in-memory log. Multiple sessions may coexist; overlapping routes and DNS are not
resolved automatically. Closing the window (X/⌘W) leaves menu bar and VPNs running.
**Sair/⌘Q** asks to disconnect active sessions and waits for cleanup.

SAML opens the HTTPS gateway URL in your browser. Logins queue on callback port
8020, with either client. With openfortivpn, cached cookies stay in Keychain for at most 30 minutes and remain valid only
as allowed by the gateway. The app does not inject a username into a signed SAML
URL. A rejected cookie permits one fresh browser login. Reconnect after a previously
established tunnel is limited to delays of 10, 20 and 40 seconds; rejected credentials,
TLS failures and initial connection failures do not loop automatically.

### Menu bar

Click the icon to open the menu; it opens without bringing TunnelMac to the front, and
the app you were using gets the keyboard back when it closes (click outside, ⌘Tab, Esc).
The search field at the top has the focus as soon as the menu opens. It matches name,
server and type (or its client: openconnect, snx-rs…), ignoring case and accents; the
order stays the list's. **↓/↑** move the highlight (they stop at the ends), **Enter**
connects or disconnects the highlighted connection (the menu stays open; Esc closes it),
**⌘Enter** opens it in the main window, **Esc** clears the text and, with no text, closes
the menu, and **⌘F** returns to the field after Tab. With text, the first result is
already highlighted; with no text and a single connection, that one is. What you type is
not logged.

Active connections and the ones you pin (the pin on the highlighted row, or **Fixar no
topo** in its context menu) stay at the top of the menu, above a separator. While the menu
is open, a connection that connects or disconnects keeps its place until the menu opens again.

While a connection starts, connects or fails, whatever started it (menu, window, search
or an automatic reconnect), a small panel in the top right corner of the screen shows its
progress: Iniciando,
Na fila do SAML, Aguardando SAML, Conectando, Reconectando (attempt N of 3), then
Conectada for 2.5 s, or the failure with its reason (credentials refused, untrusted
gateway certificate, or the last error line of the log) until you close it. **Cancelar**
disconnects (and cancels a reconnect or the SAML queue); **Ver logs** opens the window.
Up to four cards are shown, then "+N em andamento". The panel never takes the keyboard,
hides while the menu is open, and is off with **Mostrar o progresso das conexões** in
Configurações › Geral.

### Global shortcut

Configurações › Geral › **Atalho** records a shortcut that opens the menu with the search
ready, from any app, without bringing TunnelMac to the front (it also works with the menu
bar icon hidden: the menu opens in the top right corner). There is none by default. Click
**Gravar atalho** and press it; **Esc** cancels and **⌫** removes it. Three forms:

- **A combination** with ⌘ or ⌃ (⌃⌥⌘K, ⇧⌘F5…). No permission.
- **An F key alone** (F1–F20). No permission. On Apple keyboards F1–F12 control brightness
  and sound: press them with fn or turn on "Use F1, F2, etc. keys as standard function keys".
- **A double tap of ⌘, ⌥, ⌃ or ⇧** (either side by default, or the side you tapped). This one
  needs **Input Monitoring** (System Settings › Privacy & Security), asked only after an
  explanation; until it is allowed the shortcut stays saved but inactive. TunnelMac then
  listens to modifier changes only, never to the keys you type (see SECURITY.md). macOS may
  require reopening the app before it applies (**Reabrir agora**).

Refused, with a message: keys without ⌘ or ⌃ (Option and Shift type characters), letters or
Space alone, shortcuts macOS itself uses, and app shortcuts such as ⌘Q, ⌘W, ⌘C or ⌘Space.
macOS does not tell an app that another one registered the same shortcut; if one does, it may
get it instead. While you record, the current shortcut is suspended.

### OpenVPN

Install OpenVPN 2.7 or later (`brew install openvpn`), then use **Aprovar OpenVPN…**
in Configurações → Serviço privilegiado. The approval freezes the executable, its
libraries and the `dns-updown` script that configures the tunnel's DNS.
Profiles must verify the server identity: `remote-cert-tls server`,
`verify-x509-name`, `ns-cert-type server` or a server-auth `remote-cert-eku`.
Custom `tls-verify` and plugins are refused rather than removed. TLS below 1.2 and `tls-cert-profile insecure`
are refused. Ask the VPN administrator for a compatible profile; verification
policy is never silently weakened.

Use **+** (⌘N) → **OpenVPN** with a single `.ovpn`/`.conf` that carries its keys
inline, a Viscosity `.visc` folder whose profile references `ca.crt`, `cert.crt`,
`key.key` and `ta.key` (or a `.zip` of that folder, e.g. `Viscosity.visc.zip`), or the profile and those files selected (or dropped) together. Referenced files must sit inside the profile's
folder (no absolute paths, `..` or links leaving it); they are copied inline into a
private profile under `~/Library/Application Support/VPNGUI/OpenVPN` (0600). The
originals are not modified; a world-readable original key produces a warning. A `.zip`
is checked first (at most 64 entries and 4 MB uncompressed, no absolute or `..`
paths, no links), extracted with the system's `ditto` into a private temporary folder
that is removed after reading; the archive is the only original.
Profiles that use `auth-user-pass` ask for a username and password (Keychain).

Only tunnel directives are kept. Scripts, plugins, `setenv`, management interfaces,
log/status files, OpenSSL providers and Windows-only options are removed with a
warning; unknown directives, proxies, PKCS#12, static `secret` keys and
password-protected private keys refuse the import. The helper repeats the check
and adds its own `script-security`, `dns-updown`, `auth-retry none` and inline
credentials. `auth RSA-SHA256` is offered as `auth SHA256` only after confirmation.
OpenVPN reconnects internally; `AUTH_FAILED` blocks retries until the credentials
are reviewed.

### WireGuard

Install `wireguard-go` (`brew install wireguard-go`; `wireguard-tools` also installs it),
then approve **WireGuard** in Configurações → Serviço privilegiado. The approval freezes
the `wireguard-go` executable; `wg`, `wg-quick` and Homebrew's bash are not used.

Use **+** (⌘N) → **WireGuard** with the `.conf` exported by the server (wg-quick
format). The normalized profile, including the private key, is stored in
`~/Library/Application Support/VPNGUI/WireGuard` (0600); the original is not modified,
a world-readable original produces a warning, and after saving the app offers to move
it to the Trash. `PreUp`/`PostUp`/`PreDown`/`PostDown`, `SaveConfig` and `FwMark` are
removed with a warning; unknown keys refuse the import. `Table` accepts `auto`, `main`
or `off`.

On Conectar the helper runs `wireguard-go -f utun` under the supervisor, sends the keys
over its root-only UAPI socket and then does what wg-quick does on macOS: addresses and
MTU with `ifconfig`, `AllowedIPs` as routes (`0.0.0.0/1` + `128.0.0.0/1`, `::/1` +
`8000::/1` for a full tunnel), a host route to each endpoint through the current
gateway, and the profile's `DNS` on the primary network service (dynamic store, not
saved network preferences). Routes and DNS are recorded first and undone on disconnect,
when wireguard-go exits, or at the next helper start after a crash. Host-name endpoints
are resolved by the helper (IPv4 preferred). WireGuard has no connection to wait for:
the session is marked connected once the tunnel is configured, and the first handshake
is logged.

### GlobalProtect

Install OpenConnect (`brew install openconnect`), then approve **GlobalProtect
(OpenConnect)** in Configurações → Serviço privilegiado. Use **+** (⌘N) →
**GlobalProtect** with the gateway (`vpn.example.com` or `vpn.example.com:4443`). Only
direct gateway logins are supported (the portal's gateway list is not read).

With **SAML**, Conectar asks the gateway's `prelogin.esp`, opens the identity provider in
the default browser and waits up to five minutes for the gateway's
`globalprotectcallback:` return. Allow the browser to open TunnelMac at the end. While a
login waits, TunnelMac is the handler of that URL scheme and gives it back to the
previous app (such as the official GlobalProtect client) afterwards. If the browser
shows the link instead, **Colar retorno…** in the connection details takes it. The user
and cookie stay in memory and reach openconnect on stdin only; each connection logs in
again. **Senha** uses the user name and password saved in Keychain. HIP reports are not
sent; the log says so when the gateway asks for one.

**Rotas:** by default only the internal networks (`10.0.0.0/8, 172.16.0.0/12`, editable)
go through the tunnel and only the gateway's domains use its DNS; the rest of the
internet stays on your network, whatever the gateway asks. **Todo o tráfego pela VPN**
follows the gateway instead (often all traffic, where the company may inspect HTTPS).
The helper configures the tunnel with its own script, not Homebrew's vpnc-script:
address, routes, a host route to the gateway through the current router and the DNS as a
TunnelMac resolver. All of it is undone on disconnect, or by the helper if openconnect
was killed.

**Certificados da rede** (in the details while connected) connects to a few sites through
the tunnel and lists the authorities a network uses to inspect HTTPS. Each one can be
installed on its own after comparing its SHA-256: a root goes to the login keychain,
trusted for SSL only (macOS asks for your password; delete it in Keychain Access to
undo), an intermediate is only added.

After a SAML login (GlobalProtect or Fortinet) the app closes the page left in the
default browser (Safari, Chrome, Brave, Edge or Vivaldi); macOS asks once whether
TunnelMac may control it.

### Check Point

Install snx-rs (`brew install snx-rs`), then approve **Check Point (snx-rs)** in
Configurações → Serviço privilegiado. Never start it with `brew services`: the helper runs
its own protected copy in standalone mode, one session at a time. Neither the official
Check Point client nor a site name is used.

Use **+** (⌘N) → **Check Point** with the address the gateway's certificate covers (a host
name or IP, optionally `:port`), your user and password (saved in Keychain). **Consultar
gateway** reads the gateway's certificate and, when it is issued by the gateway's own
internal CA (ICA), shows that authority: subject, validity, SHA-256 and the gateway's
fingerprint words. Compare the SHA-256 or the words with the VPN administrator before
**Confiar nesta autoridade**. If the certificate is valid for another address (for example
another IP of the same gateway), the editor says which ones and **Usar …** switches to it.
The query also lists the gateway's login types (`snx-rs -m info`, run by the service as an
unprivileged user); only login types with user and password are supported for now: MFA
(OTP), SAML/identity provider and client certificates are listed but cannot be chosen.

snx-rs configures the tunnel itself: the gateway's routes (or all traffic with **Todo o
tráfego pela VPN**), a host route to the gateway and the VPN's DNS for its domains. The
connection shows Conectada once the service sees that DNS (or the tunnel interface). On
disconnect snx-rs removes its routes and DNS; if it is killed, the service removes the DNS
entry and the gateway route it left. Only one Check Point connection can be active at a
time (snx-rs replaces the DNS of any other one). A wrong password stops without retrying.
If the official Check Point client is connected, it competes for routes and DNS:
disconnect it first.

### Fortinet client certificates and gateway certificates

A Fortinet connection can use a client certificate from your Keychain (FortiClient's
"Certificado do Cliente"), with either client; macOS may ask to let TunnelMac use the key on
each connection. The username and password are still sent: many gateways ask for both. The
profile stores only a reference to the identity, so switching between OpenConnect and
openfortivpn keeps it, as well as the username, password, realm, port and trusted SHA-256.

For each attempt the app exports the certificate chain and an encrypted copy of the key under
a random passphrase made for that export only; it is neither the VPN password nor the `.p12`
import password. The service writes the two files into its own root-only directory for that
session and gives the client their paths and the passphrase through the protected
configuration (never the command line or the log); they are deleted when the client exits,
when the start fails, and by the next service start if the service stopped first. With
OpenConnect the app first checks that the exported key opens with its passphrase and belongs
to the certificate, and the chain only identifies you: the gateway is still trusted only by
its pinned public key. A key that cannot be read or exported, or a Keychain prompt that is
denied, stops the connection before any login. No OTP/PIN form is implemented. Gateway certificate failures require
explicit review and approval of the profile's trusted digest; TLS is not disabled.

The trusted digest is the SHA-256 of the whole certificate (openfortivpn's `trusted-cert`).
With OpenConnect, which pins the public key instead, the app first reads the certificate the
gateway presents (no credential is sent), the helper checks that its SHA-256 is the trusted
one and only then passes OpenConnect the `pin-sha256` of that certificate's key. A different
certificate stops the connection before the password leaves the Mac.

## Settings

**Configurações… (⌘,)** is in the app menu and in the menu bar window. Tabs:

- **Geral:** show the menu bar icon; hide from the Dock when the window is closed
  (always kept in the Dock while the menu bar icon is off, so the app never becomes
  invisible); show connection progress (on by default); open at login
  (`SMAppService.mainApp`, only in signed builds).
- **Atualizações:** update check options and how to update (see below).
- **Serviço privilegiado:** its state, runtime approval and **Remover serviço** on top;
  why the service exists below (formerly the Gerenciar… sheet).
- **Backup:** export every connection to one `.tunnelmacbackup` file, and import it
  on this or another Mac (see below).
- **Sobre:** version, build, repository, release notes, license and notices.

Preferences live in the app's own `UserDefaults` (`com.luiz.vpngui`); nothing
sensitive is stored there.

### Backup and moving to another Mac

**Exportar…** writes the connections, their Keychain passwords, the OpenVPN and
WireGuard profiles (private keys included) and, optionally, the app preferences
(menu bar, Dock, update check and DNS da internet) into one file, encrypted with
AES-256-GCM under a key derived from the password you choose (PBKDF2-HMAC-SHA256,
600,000 iterations, random salt and nonce; the header is authenticated too). The
password must be rated **Forte** by the strength meter (at least 12 characters; common
words, years, whole dictionary-like words, repeats and keyboard sequences count
little) and cannot be recovered.
**Gerar senha forte** fills in a random password shaped like the ones macOS suggests
(three groups of six letters and digits, about 105 bits) with a Copiar button.

**Importar…** asks for that password, validates every connection and profile with
the same rules as a manual save and shows what will change before writing anything:
connections from the backup are added, those with the same identifier (an earlier
import or a restore on the same Mac) are replaced, and all others are kept.

Not included: SAML sessions (temporary, bound to this Mac), the login item and update
bookkeeping. A Fortinet client certificate travels only as a reference: import the
identity into the other Mac's Keychain (Keychain Access → File → Import Items) and the
connection uses it as before; the import summary lists any that are missing.

## Update check

The check only looks for and announces new versions; it never calls `brew`. It sends
one anonymous `GET` to
`https://api.github.com/repos/luizmz94/tunnelmac/releases` (no token, cookies,
machine identifiers or connection data), at launch, on **Conectar** when the last
attempt is more than 4 hours old, from an hourly timer with the same interval, and
when you choose **Verificar atualizações…**. Checking never delays a connection.
Release candidates are offered by default only when the running version is one.
Turn off **Verificar automaticamente** in Configurações → Atualizações to stop
automatic checks; manual checks stay available.

When the check at launch, or a later automatic check (every 4 hours while the app is
open, or on Conectar), finds a new version, the update window opens once with its notes
and **Instalar atualização**, **Lembrar mais tarde** and **Pular esta versão**. The
version also shows a small card in the main window (**Atualizar**, **Depois**,
**Ver novidades**), a line in the menu bar and a dot on the Atualizações tab.

**Atualizar** (or **Atualizar agora** in Configurações → Atualizações) downloads that
release, checks its signatures, asks to disconnect active VPNs if there are any,
replaces the app and opens it again. Profiles, passwords, preferences and the
privileged service are kept. This works the same for Homebrew installations: the cask
is marked `auto_updates`, so ordinary bulk upgrades skip it. An explicit
`brew upgrade --cask luizmz94/tunnelmac/tunnelmac` still uses the version in the tap. Installing in the app needs a
version that already includes it; the first one is installed with brew.

To update with Homebrew instead, quit with **Sair** (this disconnects the VPNs),
then run:

```sh
brew upgrade --cask luizmz94/tunnelmac/tunnelmac
```

## Updates, migration and removal

After publication:

```sh
brew upgrade --cask luizmz94/tunnelmac/tunnelmac
brew uninstall --cask luizmz94/tunnelmac/tunnelmac
```

Upgrade/reinstall/uninstall first ask TunnelMac to quit, the same way as **Sair**:
without active VPNs it closes at once; with active VPNs it asks **Desconectar e sair?**
and disconnects them first. The installed app then waits (up to 2 minutes) until
TunnelMac, its supervisors and its VPN clients are gone; if you cancel, brew stops and
nothing is replaced. After `brew upgrade`, Homebrew reopens the app when it closed in
time. The service stays registered: the upgraded bundle lands at the same path with the
same identifiers and Team, so the registration stays valid. (Casks installed with 1.3.1
or earlier still ask you to quit with **Sair** before their first `brew upgrade`.)

Before `brew uninstall`, open the app and use **Configurações… → Serviço privilegiado
→ Remover serviço**: Homebrew's sandbox cannot remove the registration for you. Do not use
`--force` and do not reopen the app during maintenance. Outside the sandbox (for
example `./scripts/install.sh`), the same command requests normal quit, waits for
cleanup, has the authenticated helper prove global idle and unregisters the service.
This lifecycle still requires isolated VM validation before a stable release.

Moving from OpenFortiDesk (the name of this app up to 0.3.0): the bundle name changed,
so the old service registration cannot follow it. In OpenFortiDesk use **Configurações…
→ Serviço privilegiado → Remover serviço** and quit with **Sair**, then run
`brew uninstall --cask openfortidesk`, `brew untap luizmz94/openfortidesk` and
`brew install --cask luizmz94/tunnelmac/tunnelmac`, and activate the service again
from TunnelMac. Profiles, Keychain secrets and approvals of the protected runtime are
kept: the identifiers did not change.

When the cask finds `/Applications/OpenFortiDesk.app` or `/Applications/VPNGUI.app`,
it requires the old service to be removed first (checked with `launchctl print`): open
the old app, use **Remover serviço**, quit with **Sair** and run brew again. The old
bundle is moved to Application Support/VPNGUI/Backups. For manual migration, run `./scripts/install.sh`
after building/signing/notarizing. The script stages and verifies the new bundle,
backs up both possible installed names in Application Support/VPNGUI/Backups and
requires cleanup/unregister before replacing either bundle. If an old helper does
not support the maintenance contract, open the old app, use **Remover serviço…**
and quit normally, then retry. Enable the service from the new app afterward.
No installed personal app is modified by build/test commands.

Normal uninstall retains profiles, Keychain entries and the approved root runtime.
To remove the root-managed runtime, first use **Configurações… → Serviço privilegiado
→ Remover serviço… → Remover serviço e arquivos gerenciados** (administrator authorization). To delete profiles afterward,
remove the data directory listed below; delete individual Keychain entries only if
you intend to discard those credentials. There is no destructive zap stanza.

Compatibility deliberately preserves `com.luiz.vpngui`, the helper/supervisor
identifiers, Mach service, authorization right and plist name. The internal GUI
executable remains VPNGUI. Renaming these would require a separate data/service
migration.

| Data | Location |
| --- | --- |
| Profiles (0600) and backups | `~/Library/Application Support/VPNGUI/` |
| Preferences | `UserDefaults` domain `com.luiz.vpngui` |
| Passwords | Keychain service `com.luiz.vpngui.password` |
| SAML cookies | Keychain service `com.luiz.vpngui.saml-cookie` |
| Protected runtime | `/private/var/db/com.luiz.vpngui.helper` |
| Logs | Memory only; bounded to 1,500 lines per session |

## Behavior while preparing 1.0.0

Internet DNS defaults to **Do not change**. Existing explicit selections are
preserved. Public DNS is applied only after choosing a provider in Settings;
profile DNS takes precedence. A WireGuard profile requiring DNS fails visibly if
it cannot own/apply it. Only one WireGuard may own system DNS at a time.

Whatever the choice, the helper saves the primary service's DNS when the first VPN
starts (`dns-baseline.json`, root-only) and checks it when the last one has ended and
each client undid its own change. A VPN's servers left behind (a client that died,
a failed `dns-updown`) are replaced by the saved value and the log says so; a DNS
the user changed in System Settings meanwhile is kept. Connections that start while
others run share that first snapshot, so a VPN's DNS is never taken for the user's.
Runtime approval shows the actual source and warnings before administrator consent;
disconnect all sessions before replacing a runtime.

A stop allows ten seconds for the client, then forces that child to exit and runs
helper network cleanup. Cleanup failures retain recovery journals, report failure,
and block further starts/maintenance until recovery succeeds. Quitting times out
with the app still open if cleanup cannot be confirmed. This is **not a kill switch**:
traffic may resume over the physical connection after a tunnel fails.

OpenVPN/WireGuard private keys remain in 0600 profile files inside 0700 folders,
including a pending transaction journal during interrupted edits. These are readable
by the owning user and their backups. Passwords and SAML cookies remain in Keychain.
Interrupted saves/deletes are completed on the next launch; failed cleanup keeps a
recoverable operation and a visible error rather than silently forgetting secrets.
