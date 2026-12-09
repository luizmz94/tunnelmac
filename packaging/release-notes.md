TunnelMac 1.3.4: macOS 13+, Apple Silicon (arm64) and Intel (x86_64).

TunnelMac connects Fortinet SSL VPN (OpenConnect or openfortivpn), OpenVPN profiles,
WireGuard configurations, GlobalProtect gateways (OpenConnect) and Check Point gateways
(snx-rs) from one native Mac app.

Install: `brew install --cask luizmz94/tunnelmac/tunnelmac`, or download the disk image
for your Mac below (arm64 for Apple Silicon, x86_64 for Intel), open it and drag
TunnelMac to Applications. Then open the app and follow the setup guide.

Changes in 1.3.4:
- Fortinet: new Use the VPN DNS option when you edit a connection. On, the DNS servers the
  gateway sends answer every name while the VPN is connected, so internal names resolve
  even when the gateway announces no DNS domains (as FortiClient does). Your previous DNS
  returns when you disconnect. It starts on for new Fortinet connections; existing ones
  keep it off. Turn it off for a VPN whose DNS breaks your normal internet.
- After updating, TunnelMac asks once to update the privileged service (Settings ›
  Privileged service). Approve it before connecting.

Changes in 1.3.3:
- Fortinet: each connection now chooses its VPN client, OpenConnect or openfortivpn, under
  VPN client when you edit the connection. Your existing Fortinet connections keep
  openfortivpn and work as before; new connections start with OpenConnect, which needs
  `brew install openconnect` and approval in Settings › Privileged service.
- Both clients accept a client certificate from the Keychain and SAML login in the default
  browser. Switching the client keeps the certificate, user, realm, port and trusted
  fingerprint.
- Fortinet gateways given as an IPv6 address work with OpenConnect, and editing a
  connection with an IPv6 address no longer changes its port or realm.
- After updating, TunnelMac asks once to update the privileged service (Settings ›
  Privileged service). Approve it before connecting.

Changes in 1.3.2:
- brew upgrade closes TunnelMac by itself and reopens it afterwards. With VPNs connected
  it asks Disconnect and quit? first. This applies from the next upgrade after 1.3.2;
  for this one, quit TunnelMac with Quit before running brew upgrade.
- Shorter Homebrew install notes.
- Cleaner release notes in this update window.

Changes in 1.3.1:
- The update window now also opens when a new version is found while the app is already
  running (the check every 4 hours or on Connect), not only at launch. Once per version;
  never after Remind me later or Skip this version.
- The menu bar menu has no dark outline or square corners: on macOS 26 and later its
  Liquid Glass casts its own soft shadow, like the system's menu bar panels.
- About names every supported VPN: Fortinet, OpenVPN, WireGuard, GlobalProtect and Check Point.
- Disk image: the arrow no longer runs under the Applications icon, and the footer lists
  all five VPN types.

Changes in 1.3.0:
- Check Point (Remote Access) connections through snx-rs: `brew install snx-rs`, then
  approve it in Settings › Privileged service. No official client and no site name:
  gateway, user and password.
- Query gateway in the editor shows the gateway's own authority with its fingerprint to
  compare before trusting it, warns when the address is not the one the certificate
  covers, and lists the login types. User-and-password login types for now.
- One Check Point connection at a time; if snx-rs is killed, its DNS and gateway route
  are cleaned up and the connection reconnects. A tunnel not ready after 120 s fails
  instead of staying in Connecting.
- New connection shows the VPN types as a grid of tiles, with a panel that explains the
  type under the pointer or the keyboard focus, and what its client still needs.
- Search in the menu bar menu: focused when the menu opens; arrows move, Enter connects
  or disconnects, Esc clears and then closes. Pin connections to keep them on top.
- A floating progress panel shows a connection starting, connecting or failing, with
  Cancel and View logs. It never takes the keyboard; turn it off in Settings › General.
- Optional global shortcut to open the menu from any app: a combination, an F key or a
  double tap of a modifier (the double tap asks for Input Monitoring).
- Update the privileged service together with the app (helper protocol 10).

Changes in 1.1.0:
- GlobalProtect (Palo Alto) connections through OpenConnect: `brew install openconnect`,
  then approve it in Settings › Privileged service. SAML logs in through your default
  browser (allow it to open TunnelMac at the end); password login is available too.
- By default only the company's internal networks go through a GlobalProtect VPN; the rest
  of the internet stays on your network. Turn on All traffic through the VPN to follow
  the gateway instead.
- Network certificates: checks whether the network inspects HTTPS with its own authority
  and offers to install it, one certificate at a time, with its fingerprint to compare.
- After a SAML login (GlobalProtect or Fortinet) the leftover browser tab is closed.
- Update the privileged service together with the app (helper protocol 9).

Changes in 1.0.0:
- First stable release, with a notarized disk image (.dmg) for each architecture.
- A failed connection shows a View logs link in the menu bar window; Clear logs also
  dismisses the failure.
- The menu bar icon shows the connection count from the first connection.
- The small app icon no longer appears as noise in Dock window previews and Mission
  Control.
- Homebrew no longer installs openfortivpn with the app: the setup guide installs only
  the clients of the VPN types you choose.

Changes in 0.5.0-rc.8:
- TunnelMac in English, German, Spanish, French, Hindi and Portuguese: choose the
  language in Settings › General (or follow the system) and reopen the app.
- New Liquid Glass look on macOS 26: actions on the toolbar, protocol tiles in the
  sidebar and the menu bar window, a brand-colored menu bar icon with a connection
  count, redesigned Settings and sheets, and a Light/Dark/Automatic appearance picker.
- Update the privileged service together with the app (Settings › Privileged service).

Changes in 0.5.0-rc.5:
- First launch opens a setup guide in steps: choose the VPN types you use (installed
  and outdated clients are detected, with the exact brew command), activate the
  service, allow it in Login Items, approve the clients, done.
- Configurações › Backup: export every connection, password and OpenVPN/WireGuard
  profile into one password-encrypted .tunnelmacbackup file (AES-256-GCM) and import
  it on another Mac. The password must be strong; Gerar senha forte suggests one.
- A connection whose approved client is older than Homebrew's latest shows how to
  update it. The administrator prompt now says TunnelMac and names the client.
- OpenVPN import accepts a .zip of a Viscosity .visc folder.
- Your DNS is saved when the first VPN starts and checked after the last one ends.
- macOS 13–15: the sidebar keeps its minimum width, so its buttons no longer hide.

Changes in 0.5.0-rc.4:
- Intel Macs: this release ships TunnelMac-0.5.0-rc.4-x86_64.zip next to the arm64
  archive, and the Homebrew cask installs the right one. The arm64 build is unchanged.
- Intel: the protected OpenVPN copy now fits Homebrew's /usr/local library paths, and
  the default client paths point to /usr/local. Homebrew no longer has Intel bottles for
  every client: OpenVPN may build from source (re-run brew install if a build fails).
- The full suite runs on an Intel runner in CI as well as on Apple Silicon.

Changes in 0.5.0-rc.3:
- WireGuard: a re-resolved endpoint moves only after its route outside the tunnel exists.
- Releases are automatic from main, including the Homebrew tap.

Changes in 0.5.0-rc.2 (stabilization review):
- Helper protocol 7: after upgrading, use Atualizar serviço, then approve
  openfortivpn/OpenVPN/wireguard-go again with every VPN disconnected. The approval
  now shows where the program comes from and any inspection warning.
- OpenVPN profiles must verify the server identity (remote-cert-tls server or
  verify-x509-name, for example). Profiles relying on tls-verify or plugins, TLS below
  1.2 or tls-cert-profile insecure are refused with an explanation.
- WireGuard: profile DNS and the route that keeps the server outside the tunnel are
  required before showing Conectada; that route follows network changes and endpoint
  roaming, and the tunnel survives sleep and Wi-Fi roaming.
- Network recovery keeps its records until routes and DNS are really restored;
  pending cleanup blocks new connections instead of being forgotten.
- A client that ignores the stop request is ended after 10 s; Sair gives up after
  30 s instead of hanging.
- DNS da internet: without an explicit choice the system DNS is left unchanged
  (choices already saved are kept).
- Saving and deleting connections recover after an interruption; imports and
  Keychain work no longer block the window. Changing the Fortinet client certificate
  discards the saved SAML session; intermediate certificates are sent too.
- Homebrew version checks follow the automatic update setting.

Changes in 0.5.0-rc.1:
- WireGuard support: import the server's `.conf` (wg-quick format). PreUp/PostUp/
  PreDown/PostDown hooks are removed; the private key stays in a private profile.
- The privileged service approves and freezes `wireguard-go` and sets up the tunnel
  itself (keys over UAPI, addresses, routes, endpoint route and DNS), without wg-quick
  or bash; routes and DNS are undone on disconnect and after a crash.
- Fortinet client certificates: pick a certificate from the Keychain or import a
  `.p12`/`.pfx`. Each connection exports the key encrypted, only for that session.
- The Fortinet Servidor field takes the gateway like FortiClient: `vpn.example.com`,
  `vpn.example.com:10443` or `vpn.example.com:443/realm` (no separate port field).
- Fortinet DNS now works in apps (not only in nslookup): the gateway's DNS servers and
  domains become a per-domain resolver while the tunnel is up.
- DNS da internet (Configurações › Geral): Cloudflare (default), Google, AdGuard, your
  own entries or Não alterar. Applied while a VPN is connected, restored afterwards.
- Helper protocol 6: use Atualizar serviço after upgrading.

Changes in 0.4.0-rc.1:
- OpenVPN 2.7+ support next to Fortinet: import a single `.ovpn`/`.conf` or a
  Viscosity `.visc` folder (Importar perfil OpenVPN…, ⌘I). Profiles are reduced to an
  allowlist of tunnel directives; passwords stay in Keychain.
- The privileged service approves and freezes an OpenVPN installation the same way it
  does openfortivpn.
- New-connection chooser and a reorganized connection detail.
See CHANGELOG.md.

Coming from OpenFortiDesk (the bundle name changed, so the service registration
cannot be kept):
1. In OpenFortiDesk, use Configurações… > Serviço privilegiado > Remover serviço,
   then quit with Sair (this disconnects its VPNs).
2. brew uninstall --cask openfortidesk
3. brew untap luizmz94/openfortidesk
4. brew install --cask luizmz94/tunnelmac/tunnelmac
5. Open TunnelMac and activate the service again. Profiles and Keychain secrets are kept.

Developer ID signed, hardened, timestamped, notarized and stapled.
First launch requires macOS background-service approval and administrator approval
of the protected openfortivpn/OpenVPN/wireguard-go runtime. openfortivpn, OpenVPN and
wireguard-go are external Homebrew dependencies. Overlapping routes/DNS are not resolved; SAML logins queue on
port 8020 and cookie validity depends on the gateway. SIGKILL of a supervisor can
leave an orphaned client. Root registration and Homebrew lifecycle integration
require isolated VM validation; this candidate is not declared stable. Uninstall
preserves profiles and Keychain.
