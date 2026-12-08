<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="TunnelMac-Brand/01-Logo/PNG/TunnelMac-logo-horizontal-color-dark.png">
    <img src="TunnelMac-Brand/01-Logo/PNG/TunnelMac-logo-horizontal-color-light.png" alt="TunnelMac" width="360">
  </picture>
</p>

<p align="center">
  <b>One native Mac app for your Fortinet, OpenVPN, WireGuard, GlobalProtect and Check Point connections.</b><br>
  Connect from the menu bar. No admin password on every connect. Nothing bundled you didn't approve.
</p>

<p align="center">
  <a href="https://github.com/luizmz94/tunnelmac/releases"><img src="https://img.shields.io/github/v/release/luizmz94/tunnelmac?include_prereleases&label=release" alt="Release"></a>
  <img src="https://img.shields.io/badge/macOS-13%2B-black?logo=apple" alt="macOS 13+">
  <img src="https://img.shields.io/badge/Apple%20Silicon%20%7C%20Intel-arm64%20%7C%20x86__64-black" alt="Apple Silicon and Intel">
  <a href="https://github.com/luizmz94/tunnelmac/actions/workflows/checks.yml"><img src="https://github.com/luizmz94/tunnelmac/actions/workflows/checks.yml/badge.svg" alt="Checks"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT"></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/main-dark.png">
    <img src="docs/assets/main-light.png" alt="TunnelMac main window with three connected VPNs" width="880">
  </picture>
</p>

## Why TunnelMac

- **Five protocols, one list.** Fortinet SSL VPN (password, SAML in the browser or
  client certificate), OpenVPN 2.7+ profiles (`.ovpn` or Viscosity `.visc`), WireGuard
  `.conf` files, GlobalProtect gateways (SAML in your default browser or password) and
  Check Point Remote Access gateways (user and password, no site name or official client).
- **Only the company network through the VPN.** GlobalProtect connections route just the
  internal networks by default, so the rest of the internet stays on your own network;
  **All traffic through the VPN** is one switch away.
- **Several tunnels at once.** Each connection has its own session, timer and live log.
- **Lives in the menu bar.** Close the window and your VPNs keep running. A small panel
  in the corner of the screen follows each connection as it starts, connects or fails.
  Search the menu as you type, or open it from any app with a shortcut you record (a
  combination, an F key or a double tap of ⌥).
- **DNS that just works.** Internal names resolve through each VPN, everything else
  keeps your DNS (or Cloudflare, Google, AdGuard), and it is restored when you disconnect.
- **Secure by design.** Passwords and SAML sessions stay in Keychain. A small signed
  helper starts only the VPN clients you approved, and checks them before every connection.
- **Native.** SwiftUI and AppKit, Liquid Glass on macOS 26, light and dark mode.

<p align="center">
  <img src="docs/assets/connect.gif" alt="Connecting and disconnecting a Fortinet VPN" width="860">
</p>

## Install

```sh
brew install --cask luizmz94/tunnelmac/tunnelmac
```

Open TunnelMac and the setup guide takes it from there: pick the VPN types you use, run
the `brew` command it shows, allow the service in Login Items and approve each client
once with an administrator account. After that, connecting never asks for a password.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/onboarding-dark.png">
    <img src="docs/assets/onboarding-light.png" alt="Setup guide: choose the VPN types and install the clients" width="760">
  </picture>
</p>

> [!NOTE]
> TunnelMac runs on Apple Silicon and Intel Macs; Homebrew picks the right build. The
> interface is in English, German, Spanish, French, Hindi and Portuguese.

Prefer not to use Homebrew? Download the disk image for your Mac from
[Releases](https://github.com/luizmz94/tunnelmac/releases) (`arm64` for Apple Silicon,
`x86_64` for Intel), open it and drag TunnelMac to Applications.

<p align="center">
  <img src="docs/assets/install.gif" alt="Installing from the disk image: drag TunnelMac to Applications" width="660">
</p>

## Screenshots

<table>
  <tr>
    <td align="center" width="50%">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/new-connection-dark.png">
        <img src="docs/assets/new-connection-light.png" alt="New connection: Fortinet, OpenVPN, WireGuard, GlobalProtect or Check Point tiles, with details of the selected type">
      </picture>
      <br><sub>Add a Fortinet, GlobalProtect or Check Point gateway, or import an OpenVPN / WireGuard profile</sub>
    </td>
    <td align="center" width="50%">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wireguard-dark.png">
        <img src="docs/assets/wireguard-light.png" alt="WireGuard connection details">
      </picture>
      <br><sub>Routes, DNS and the public key of a WireGuard profile</sub>
    </td>
  </tr>
  <tr>
    <td align="center" colspan="2">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/globalprotect-dark.png">
        <img src="docs/assets/globalprotect-light.png" alt="GlobalProtect connection details" width="640">
      </picture>
      <br><sub>GlobalProtect with SAML: only internal networks through the VPN, and a check for the network's own certificates</sub>
    </td>
  </tr>
  <tr>
    <td align="center" colspan="2">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/checkpoint-dark.png">
        <img src="docs/assets/checkpoint-light.png" alt="Check Point connection details" width="640">
      </picture>
      <br><sub>Check Point through snx-rs: the gateway's routes, login type and the authority you trusted</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/menubar-dark.png">
        <img src="docs/assets/menubar-light.png" alt="Menu bar with all connections" width="300">
      </picture>
      <br><sub>Search, connect and disconnect anything from the menu bar</sub>
    </td>
    <td align="center" width="50%">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/backup-dark.png">
        <img src="docs/assets/backup-light.png" alt="Encrypted backup export and import">
      </picture>
      <br><sub>Move every connection to another Mac in one encrypted file</sub>
    </td>
  </tr>
  <tr>
    <td align="center" colspan="2">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/assets/progress-dark.png">
        <img src="docs/assets/progress-light.png" alt="Progress panel in the corner of the screen while a VPN connects" width="320">
      </picture>
      <br><sub>Progress in the corner of the screen while a VPN connects, with Cancel</sub>
    </td>
  </tr>
</table>

<sub>All screenshots use fictitious connections (`./scripts/showcase.sh`).</sub>

## Good to know

- **Not a kill switch.** If a tunnel drops, traffic may continue over your normal network.
- **Overlapping networks** between simultaneous VPNs are not resolved automatically.
- **Profiles are checked on import.** OpenVPN scripts, plugins and weak TLS settings, and
  WireGuard `PostUp`-style commands, are removed or refused, never silently weakened.
- **Updates in one click.** The app announces a new version and **Atualizar agora**
  downloads it, checks its signature and relaunches (Sparkle). `brew upgrade --cask
  luizmz94/tunnelmac/tunnelmac` also works: brew quits the app (asking first when VPNs are
  connected) and reopens it.
- **Before uninstalling,** use **Configurações… → Serviço privilegiado → Remover serviço**.

The [guide](docs/GUIDE.md) covers each protocol, where data is stored, backups, updates,
migration from OpenFortiDesk and removal.

## Built on

TunnelMac is the interface. The tunnels are made by these open-source clients, installed
from Homebrew. Thanks to their authors and contributors.

| Protocol | Client | License |
| --- | --- | --- |
| Fortinet SSL VPN | [**OpenConnect**](https://www.infradead.org/openconnect/) (default for new connections) or [**openfortivpn**](https://github.com/adrienverge/openfortivpn) by Adrien Vergé and contributors, chosen per connection | LGPL-2.1 / GPL-3.0 |
| OpenVPN | [**OpenVPN**](https://github.com/OpenVPN/openvpn) by OpenVPN Inc. and contributors | GPL-2.0 |
| WireGuard | [**wireguard-go**](https://git.zx2c4.com/wireguard-go) by Jason A. Donenfeld and the WireGuard contributors | MIT |
| GlobalProtect | [**OpenConnect**](https://www.infradead.org/openconnect/) by David Woodhouse and contributors | LGPL-2.1 |
| Check Point | [**snx-rs**](https://github.com/ancwrd1/snx-rs) by Dmitry Pankratov and contributors | AGPL-3.0 |

None of them is bundled: each user installs and approves their own copy.
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) has the details.

## Contributing

Bug reports, ideas and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) shows
how to set up the project, run it with demo data and run the tests in a few minutes.

Security issues: see [SECURITY.md](SECURITY.md).

---

<sub>MIT licensed. TunnelMac (formerly OpenFortiDesk) is independent of, and not affiliated
with, Fortinet, OpenVPN Inc., the WireGuard project, Palo Alto Networks, Check Point
Software Technologies, OpenConnect, snx-rs or openfortivpn. Fortinet, OpenVPN, WireGuard and
GlobalProtect are trademarks of their respective owners. Check Point is a trademark of Check
Point Software Technologies Ltd.</sub>
