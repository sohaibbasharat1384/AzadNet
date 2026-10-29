# AzadNet Desktop

Independent Persian desktop VPN/proxy client for Windows x64 and Ubuntu/Debian
amd64. Built with Electron and a pinned, patched Mihomo core. Current application
version: **0.3.8** (local Android public server import and fragment readiness update; published downloads below remain 0.2.1).

[راهنمای فارسی](README.fa.md) · [تاریخچهٔ مراحل](CHANGELOG.fa.md) ·
[Runtime resources](resources/README.md) · [Third-party notices](THIRD_PARTY_NOTICES.md)

This is a community reconstruction informed by the supplied InternetAzad369
Android application and public WhiteVPN sources. It is not an official product
or a complete reproduction of every Android feature.

## Downloads

Use [v0.2.1, the latest desktop release](https://github.com/sohaibbasharat1384/AzadNet/releases/tag/v0.2.1).

| Platform | Package |
| --- | --- |
| Windows x64 | [Portable ZIP](https://github.com/sohaibbasharat1384/AzadNet/releases/download/v0.2.1/AzadNet-0.2.1-windows-x64.zip) |
| Ubuntu/Debian amd64 | [DEB installer](https://github.com/sohaibbasharat1384/AzadNet/releases/download/v0.2.1/azadnet_0.2.1_amd64.deb) |
| Linux x64 | [Portable tar.gz](https://github.com/sohaibbasharat1384/AzadNet/releases/download/v0.2.1/AzadNet-0.2.1-linux-x64.tar.gz) |

Verify downloads against [SHA256SUMS.txt](https://github.com/sohaibbasharat1384/AzadNet/releases/download/v0.2.1/SHA256SUMS.txt).
The four older releases retain their tagged source and change descriptions;
ready-to-run packages are provided only for the latest version.

Public packages omit the APK-derived GeoIP dataset and Python bytecode caches.
Without an optional compatible GeoIP dataset, IP-based Iran bypass is omitted;
domain/private-network rules still apply. See [resources/README.md](resources/README.md).

## Features

- A separate Windscribe provider with WireGuard, OpenVPN UDP, OpenVPN TCP,
  IKEv2, Stealth and WStunnel. Import your own generated configuration files;
  this does not sign in to, purchase or generate a Windscribe subscription.
- Persian, right-to-left desktop interface; server selection, latency checks,
  traffic counters and a bounded HTTPS speed test through the local proxy.
- Clash YAML/JSON, Xray JSON, Base64 subscriptions and common connection URIs.
- HTTP/SOCKS5 local proxy, TUN routing, encrypted DNS and optional Iran bypass.
- Authenticated VPN proxy sharing on private IPv4 LAN interfaces.
- Fragment support using a hash-verified compatible custom core; manual IP
  fronting and Amnezia WireGuard options.
- Integration with an already activated official Windows installation. It calls
  the installed vendor checker; vendor license keys and server credentials are
  not distributed with this repository.
- Encrypted, installation-bound offline transfer to Ubuntu, retaining the
  original subscription expiry. This is local client interoperability, not a
  vendor-issued Linux license. Offline revocation before expiry cannot be checked.

## Development

Use Node.js 22, npm and Python 3.12 or newer. Desktop execution also needs Electron
and a staged core; unit tests do not require a core binary.

```sh
npm ci
npm test
npm start
```

On Electron installations without an automatically downloaded runtime, follow
the preparation instructions below before `npm start`.

The renderer is sandboxed with context isolation and uses a restricted IPC
bridge. Configuration import treats profiles as data rather than executable code.
Keep personal profiles and offline-transfer keys private: they contain the
credentials needed to use your own servers.

## Build Windows and Ubuntu packages

The packaging workflow currently runs on Windows/PowerShell. It creates a
Windows portable ZIP, a Linux tarball and an Ubuntu/Debian package. It verifies
downloaded Electron archives against their published SHA256 manifest.

```powershell
./scripts/prepare-build.ps1
git clone --no-checkout https://github.com/WhiteDNS/mihomo.git .tools/custom-core
git -C .tools/custom-core checkout --detach 05fb40f89637aa27d81b638bff765a6d57797cdb
./scripts/build-custom-core.ps1 -GoExecutable C:/path/to/compatible-go/bin/go.exe
./scripts/stage-custom-core.ps1
git clone https://github.com/Windscribe/wstunnel.git .tools/windscribe-wstunnel
git -C .tools/windscribe-wstunnel checkout --detach e6c325eed099e746ee98f80de7b827e942416d20
./scripts/build-windscribe-tunnel.ps1 -GoExecutable C:/path/to/compatible-go/bin/go.exe
```

The core build needs a compatible Go 1.26 toolchain. See
[the recorded build identity](resources/custom-core/BUILD.md) for the exact
compiler used for the local builds, source pin and standalone desktop patch.
Then prepare the optional/required platform assets described in
[resources/README.md](resources/README.md) and run:

```powershell
python scripts/package.py
```

The packager deliberately refuses to overwrite an existing version directory.
Use a fresh build output directory or move the previous generated output before
rebuilding the same version. No compiled runtime binaries are tracked in Git.
The matching upstream core source archive, patch, manifests and licenses are
included for provenance and rebuilds.

The tunnel build applies `scripts/windscribe-tunnel.patch` to the pinned source.
It keeps randomized TLS 1.3 hybrid groups consistent with their initial key
shares, avoiding uTLS 1.8.2 failures on HelloRetryRequest. A generated-spec test
covers both randomized ClientHello variants; the original source archive plus
this patch describe the shipped helper. The build restores its source checkout.

To run local real-core integration tests after staging the Windows core:

```powershell
$env:AZADNET_TEST_REAL_CORE = '1'
node --test --test-concurrency=1 tests/*.test.cjs
```

## Windscribe setup

After signing in, **Your account servers** loads the authenticated location and
server inventory. Filter by country/region or search for a city, choose one of
the six available protocols and its advertised compatible port, then click
**Connect** beside a location. No downloaded configuration file is required for
this account flow. Locations without nodes in the account's authenticated
inventory, offline locations and unavailable protocol backends cannot connect.
The account and inventory are checked again before each new connection.

WireGuard generates an installation key pair and registers it with the account
only when connecting. Existing key slots are never automatically deleted; if the
provider reports a full key quota, manage the account's old keys or select another
protocol. OpenVPN, IKEv2 and the wrapped transports obtain their connection
credentials from the API, separately from the account login password.

The active account profile stays in memory and is excluded from saved profile
JSON. The generated private core configuration is removed after disconnect,
shutdown and next startup. OpenVPN templates with a client rekey timer retain
their maximum session age through a disconnect deadline, because the core does
not expose a client-initiated rekey timer; server-initiated rekeys remain supported.
The user can connect again after that deadline. Manual file import remains an
independent option below the account server list.

Direct account login is on the Windscribe page. Enter your account
username/password in the **account** form, complete the provider's CAPTCHA
yourself if requested, and enter a six-digit 2FA code when required. Persian and
Arabic digits in the 2FA field are converted to ASCII. Login errors are not
automatically retried. The account summary shows plan, traffic and expiry when
the provider returns those fields.

Version 0.3.2 prefers the provider's image/puzzle CAPTCHA in a separate large
dialog. Move the handle yourself with the mouse, touch or arrow keys, then
confirm. Zoom controls and fit-to-width help with small screens. The app displays
the provider's original PNGs and forwards the user's chosen offset and actual
coordinate trail; it does not identify a target or generate a solution. Text
mode remains available with a monospace font, preserved spacing, scrolling and
zoom. **Fresh CAPTCHA** / the mode switch request another challenge only when
clicked. A rejected/expired CAPTCHA waits for that explicit action instead of
automatically retrying authentication. The original short-lived login challenge
deadline still applies.

Unknown provider errors now include a numeric code. Connection logs/export also
include bounded account diagnostics (operation, API code and HTTP status), without
usernames, passwords, session/security tokens, CAPTCHA content or raw response
messages. These diagnostics make further failures reviewable without credentials.

Version 0.3.3 separates AzadNet's version from the API compatibility reference
**2.25.5**, matching the
[pinned upstream integration configuration](https://github.com/Windscribe/Desktop-App/blob/c64bb6f46065a11a2bdbbfd880565e996ee57146/cmake/integrations/windscribe.cmake);
AzadNet's own version remains explicit in `User-Agent` and `X-AzadNet-Version`.
A negative request without a security token reached error708. This did **not**
validate the complete login path: the user subsequently reported1337 after a
manual CAPTCHA in 0.3.3. That incompatibility is addressed by 0.3.4 below.
Source diagnostics now record only allowlisted provider-reason identifiers and
the login phase, without raw error bodies or credentials. No controls are disabled.

Version 0.3.4 matches the released SDK's anonymous
`Authorization: Bearer 0` header and omit the old extension MD5/time fields.
The compatibility reference is pinned to released version 2.24.13; the SDK's
User-Agent syntax is accompanied by explicit `X-AzadNet-Client` and
`X-AzadNet-Version` headers identifying this independent client. Ubuntu metadata
uses `linux_deb_x64`. The anonymous header fixed preflight dispatch in a live
synthetic test, but the subsequent real-account attempt still returned 1337.
After the complete header/version alignment, the user confirmed successful
Windows account login; the subsequent authenticated Session GET returned 200.
That 0.3.4 check validated account login/refresh. Version 0.3.5 additionally verified
a live OpenVPN TCP connection and 16 KiB HTTPS transfer through its local proxy.
The new Ubuntu binary/account flow has not been executed on Ubuntu.

The account password is used only during login; it is not saved in settings or
logs. **Remember me** stores the session token, an account identifier and, when
created, that account's WireGuard device key pair,
encrypted by Electron safeStorage. On Windows this uses DPAPI. On Linux a
working system secret store is required; the app refuses the `basic_text`
fallback and offers memory-only login instead. A restored session is checked
with the API before the UI calls it logged in. Tokens and connection credentials
are never returned in renderer state.

For optional manual imports, **use connection credentials from the signed-in account** is
selected for OpenVPN UDP/TCP, IKEv2, Stealth and WStunnel. The main process fetches
the applicable OpenVPN/IKEv2 credentials when you import a configuration. You can
turn this off and enter configuration credentials manually. A manual WireGuard
file uses the keys in its `.conf` file. These manual imports are separate from
the account server selector above; access remains subject to Windscribe's
plan/location permissions. Imported VPN configuration credentials
remain in private profiles as before; they are separate from the account password.

**Log out** attempts to revoke the current API session and removes the locally
saved token and device keys, disconnects its active automatic connection and
removes the in-memory account profile. If remote revocation cannot be confirmed,
the UI says so. Manually
imported profiles and their active connection remain available after account
logout; remove/disconnect them separately when desired.

The account/server interoperability code follows the public request/response contracts
in [Windscribe/wsnet 1.5.43](https://github.com/Windscribe/wsnet/tree/544a5365cf5123a73b344c69e7a393c81c8fb622)
and [the released desktop SDK contract](https://github.com/Windscribe/Desktop-App/releases/tag/v2.24.13).
The published signature salt is a protocol constant, not a user's
credentials or a private developer API key. Requests identify this app as AzadNet,
use only HTTPS to `api.windscribe.com`, retain certificate validation, and refuse
redirects. This is not an official Windscribe client or a guaranteed stable API.

For manual file import, use the **Windscribe** page's Config Generator button. Manual
configurations require an eligible paid Windscribe plan and access to the chosen
location. Use the generated configuration credentials, not your account password.
See [Windscribe's configuration generators](https://windscribe.com/features/config-generators).

| Mode | Input | Connection backend |
| --- | --- | --- |
| WireGuard | One or more native `.conf` files | Mihomo WireGuard |
| OpenVPN UDP / TCP | Matching `.ovpn` files plus configuration username/password | Mihomo OpenVPN |
| IKEv2 | Generator hostname and IKEv2 credentials | Windows user VPN / Ubuntu NetworkManager strongSwan |
| Stealth | OpenVPN TCP file, credentials, outer hostname/port and optional SNI | Official Windscribe tunnel helper, TLS mode |
| WStunnel | OpenVPN TCP file, credentials, outer hostname/port and optional SNI | Official Windscribe tunnel helper, WebSocket mode |

The app accepts up to 32 files at once. Reimporting the same profile filename
updates that profile and preserves its selected server name. Use different
filenames to retain the same location under multiple protocols. Script directives
and external credential/key paths are rejected; unsupported settings fail with
their line number rather than executing profile code.

WireGuard and OpenVPN modes use the existing local proxy or TUN settings.
IKEv2 always establishes a system VPN; Mihomo TUN is disabled for that connection.
Its system traffic does not follow the app's domain/Iran split rules, and the
displayed counters only cover the local proxy. Ubuntu needs NetworkManager,
`network-manager-strongswan`, `libcharon-extra-plugins`, Python 3 and `python3-dbus`;
the DEB declares these dependencies. Run the Electron interface without sudo.
Both native backends validate the server through the system certificate trust
store and only create/remove their own randomly named profile.

Stealth and WStunnel must point to an endpoint supporting that transport; a TCP
OpenVPN server is not automatically a TLS/WebSocket endpoint. The official helper
does not authenticate the outer TLS certificate. Authentication remains in the
inner OpenVPN CA/server certificate checks; the importer preserves inline CA and
`verify-x509-name` constraints, and the patched core enforces the name constraint.
The resolved outer address is excluded from TUN routing to prevent a tunnel loop.

Bulk latency tests skip unselected IKEv2/Stealth/WStunnel profiles so a test does
not change system VPN routes. Select and connect each such profile individually;
connection succeeds only after an HTTPS response through that selected route.
Windscribe profiles are independent of InternetAzad license expiry.

Validation used synthetic configs for all six import modes, mocked native VPN
lifecycle tests, actual local TLS/WebSocket byte transfers through the packaged
helper, real Mihomo local proxy tests, and an isolated Electron UI smoke test.
The user confirmed real Windows account login. Read-only authenticated inventory,
port-map and template requests were verified, followed by a real Windows OpenVPN
TCP connection and 16 KiB of verified HTTPS through that isolated proxy. This test
used no system TUN/LAN sharing and removed its generated credentials/configuration.
Live WireGuard key registration, UDP, IKEv2 and wrapped provider connections were
not part of that live account test. The Linux executables were cross-compiled,
not executed on this Windows host.

Optional local helper integration test (no provider account):

```powershell
go build -o .tools/windscribe-echo.exe tests/fixtures/windscribe-echo.go
$env:AZADNET_TEST_REAL_TUNNEL = '1'
$env:AZADNET_ECHO_FIXTURE = "$PWD/.tools/windscribe-echo.exe"
node --test tests/windscribe-runtime.test.cjs
node_modules/electron/dist/electron.exe tests/ui/windscribe-smoke.cjs
```

## Runtime permissions

Local proxy mode listens on `127.0.0.1:2080` by default. Configure the browser or
application to use it; it does not automatically change the system proxy.

For Windows TUN, completely close the previous instance and run `AzadNet.exe`
with **Run as administrator**. An optional administrator launcher is generated
in Windows packages. The app verifies actual TUN startup and selected-server
HTTPS response before reporting a successful connection.

For Ubuntu TUN, install the generated `.deb`. Installation grants persistent
`cap_net_admin,cap_net_raw` capabilities only to the root-owned Mihomo binary.
The package restores these capabilities after every upgrade and loads the TUN
module at boot. Run the Electron interface as your normal user.

If initial setup was unavailable, the first TUN connection opens one system
administrator authentication dialog for the fixed `enable-tun.sh` helper.
Later connections check the actual file capabilities without prompting.
No administrator password is stored. A manual repair command remains available:

```sh
sudo /opt/azadnet/enable-tun.sh
```

Portable builds need the installed DEB for this persistent TUN setup. Hosts
without a usable `/dev/net/tun` or file-capability support show a setup error.

## Validation and limits

The 0.2.1 local suite had **59 passing tests**, including real-core local
HTTP/SOCKS5 forwarding, license integration mocks, offline transfer integrity,
expiry enforcement and TUN failure regressions. A live Windows local-proxy HTTPS
download was also verified. The user reported successful operation of both
desktop versions; an automated Ubuntu runtime test was not performed here.

Complete imported routing groups/providers, automatic clean-IP scanning,
per-application split tunneling, camera QR import and a kill switch remain
unimplemented. A successful health check does not guarantee every destination
is reachable. The repository intentionally excludes personal profiles,
activation records, transfer bundles, private keys, raw reverse-engineering
output, APKs, caches, runtime executables and generated packages.

## History and license

The version commits were reconstructed from the actual `source/` snapshots
inside locally produced packages. They were committed when this public Git
repository was prepared; they are not backdated original development commits.
See [CHANGELOG.fa.md](CHANGELOG.fa.md) for the stages.

GPL-3.0; third-party components retain their own licenses. See [LICENSE](LICENSE)
and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).


## Server diagnostics (0.3.6)

Server sweeps run a separate, temporary Mihomo process with five loopback-only
worker listeners. TUN, LAN sharing, the saved proxy/DNS ports and remote rule
providers are disabled for this process. Tests never establish a new system VPN
or switch an existing connection. Connect/select controls stay locked until the
sweep finishes. A responding fallback is selected only for a later explicit
connection when the app is disconnected.

The table shows HTTPS response latency (not ICMP), country, city and a local SVG
flag. Location is looked up from the actual exit IP using verified HTTPS to
`ipwho.is` through each tested server; it never falls back to locating the user's
direct connection. The service sees the server's exit IP, not VPN credentials.
City geolocation is approximate. Location failures or API quotas show unknown
location while preserving successful latency. IKEv2, Stealth and WStunnel are
skipped by bulk tests because they require their separate connection runtime.
Diagnostic configuration directories are private, removed after tests and
cleaned on the next launch after an interrupted run.


The 0.3.6 suite passed **128 tests**, with real local core/tunnel fixtures,
including concurrent per-server diagnostic routing. Synthetic Electron UI checks
verified country/city, bundled flags, search, compact layout and connection locks.
Ubuntu install/upgrade authorization still needs a real Ubuntu runtime check;
this build was produced and inspected on Windows. Android license/server
compatibility findings and the bounded next experiment are in
[docs/android-compatibility.md](docs/android-compatibility.md).


### Debian archive compatibility (0.3.7)

The 0.3.6 DEB failed during unpacking because Python's default PAX tar format
emitted `x` extension headers for two long dependency license paths. General tar
readers accepted the archive, so the earlier inventory audit missed dpkg's more
restricted format. Version 0.3.7 explicitly writes GNU tar and validates the raw
control/data header streams before emitting the DEB. Long license names and
executable/setuid modes remain intact. Four Python packaging regression tests
cover the original failure, long-name roundtrips, modes and truncation:

```sh
python3 -m unittest discover -s tests -p package_archive_test.py -v
```

This matches the [Debian binary package format](https://manpages.debian.org/unstable/dpkg-dev/deb.5.en.html).
Actual installation still requires an Ubuntu check; the build host is Windows.
Replace the failed package with `azadnet_0.3.7_amd64.deb` and run
`sudo apt install ./azadnet_0.3.7_amd64.deb`. Do not purge the application or remove
its profile directory to recover from this archive error.


### Android public server sources (0.3.8)

The Servers page can import the main/backup public sources verified in the
user's installed Android 1.0.1 APK. The main URL is a subscription index; the
loader resolves up to five bounded HTTPS GitHub sources instead of importing
those URLs as HTTP proxy endpoints. Per-source Fragment follows Android preset
1 by default and is retained on refresh, without changing global or Windscribe
settings. Fragment connection probes allow at least 15 seconds.

The 135-test suite passed, plus synthetic Electron import checks. Fourteen VLESS
profiles from the current public backup source independently passed verified
HTTPS downloads on Windows; a normal import/connect/download flow also passed
after removing USB forwarding. Fresh source snapshots are not identical to the
phone's older cache. Detailed target identity, REA evidence, test boundaries and
Ubuntu/runtime limits: [Android 1.0.1 interoperability](docs/android-servers-101.md).

Source retrieval requires access to GitHub. Where that is blocked, use file
import with a locally transferred YAML snapshot. User profile snapshots and
credentials are excluded from packages and public Git. This capability imports
public VPN profiles and does not transfer the Android activation/license.
