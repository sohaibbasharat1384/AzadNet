# Android 1.0.1 server interoperability

Investigation and Windows connection checks: 2026-10-29.

## Actual target and evidence boundary

The user's installed `com.whitedns.vpn` was version **1.0.1 / 101**, newer than
the previously supplied 1.0.0 APK. The installed base APK was copied over
authorized ADB, SHA256
`0b308b99c7a9a109e81353f9868971369c5cad08e47558a1199f5cdc21ecd7aa`.
Pull Evidence: `ev_7a39f5ef646242682f66058a2c61e9b14077cb310457627003fea05f2065bea4`.
No activation key, private app cache, hardware identity or license receipt was
read or transferred. The existing Android VPN was left running.

Fresh static REA evidence establishes the builtin sources and loader:

* Builtins: `ev_14e7b3ac353e512bad59f6d27aa88f301641e600941ad660bea3a7e082de9c21`.
* Main HTTPS loader: `ev_118f6a373d259aa9378a9a9783b710dafa69445e54a4711040916dec9f09b88b`.
* Nested source expansion: `ev_01ce05f23bb7543c58a220951f156e7b89b11fac990b5410515047e1c111289c`.
* Fragment enabled default: `ev_6408ea8a349c2e7a775984f47ff52a7858bb2644ecb78f7f665d39e94e1cd4a0`.

The running phone's connection settings also showed Fragment enabled with
preset 1; screenshot Evidence
`ev_6d683beef764fdfeb559c79ad21ffc78685d73c02299f1830e3c46c536daf325`.
That observed setting, rather than the static default alone, was used for
the desktop comparison.

## What was fixed

The main builtin source returns an index of HTTPS subscription URLs. The old
desktop parser incorrectly treated that response as eight HTTP proxy endpoints.
Version 0.3.8 resolves direct/Base64 profiles and up to five nested sources,
combines their parsed profiles and retains useful results when a nested source
fails. Explicitly entered HTTP proxy endpoints remain supported.

Nested fetching is limited to approved HTTPS `raw.githubusercontent.com`
sources, 512 KiB per response, at most four seconds per source and a ten-second
expansion budget. Redirects retain the host restriction. Arbitrary hosts,
plaintext nested fetches, embedded credentials and further nesting are rejected.
This is a deliberately narrower supported boundary than arbitrary user-defined
subscription indexes. Failed source bodies and credential-bearing URLs are not
included in warnings.

The new Android source controls import main/backup sources separately and retain
the per-source Fragment choice on refresh. Fragment preset 1 is applied only to
those imported profiles, without changing Windscribe profiles or global settings.
The compatible custom core is required when enabling it. Fragment profiles get
at least 15 seconds for connection checks, preserving longer protocol limits.

## Runtime results and limits

The phone UI initially displayed 49 cached main and 177 cached backup profiles.
The freshly fetched public snapshots yielded **48 supported main profiles** and
**288 supported backup profiles**, with warnings for rejected input entries.
The original phone cache and its exact active profile were not exported. These
counts must not be presented as an exact copy of that older cache.

Direct GitHub retrieval timed out on the development Windows network. The
public catalog snapshots were initially fetched with verified HTTPS through a
temporary USB forward to the phone app's existing loopback proxy. The forward
was then removed. Only catalog download used that phone route.

* Main sample: none of nine sampled profiles passed the initial short probe.
  This is a bounded negative result, not a claim that all main profiles fail.
* Backup sample: 16 of 25 profiles responded with a longer probe window.
  **14 VLESS profiles each passed a 16,384-byte verified HTTPS download**
  through their respective isolated desktop proxy routes (229,376 bytes total).
  Profiles are not a count of distinct physical servers or exit IPs.
* After removing the USB forward, two verified profiles were tested again;
  both passed another 16,384-byte HTTPS download.
* The ordinary desktop file-import/start flow then passed with a reported
  latency of **888 ms** and another 16,384-byte verified HTTPS transfer.
* All 48 main and 288 backup profiles passed actual bundled-core configuration
  validation after the importer's normal unique-name assignment.

Tests used a separate profile directory, local listeners, TUN off and LAN
sharing off. Existing Windows system routing was not changed. The temporary
test runtime directories were removed. Full local results remain ignored;
server credentials and downloaded profile snapshots are not in public Git or
runtime packages. No license activation or revocation logic was changed.

These observations establish independent Windows interoperability for those
tested public profiles. They do not transfer an Android license, guarantee
future public-server availability, reproduce all phone routing preferences,
or establish Ubuntu runtime connectivity. The 0.3.8 suite passed **135 Node
tests**, including real local core/tunnel fixtures and a slow fragment-response
regression. Synthetic Electron tests also passed the Android import controls.

## Use

Open Servers, then import the Android main or backup public source. Test the
servers, select a responding profile and connect explicitly. A source refresh
replaces that source rather than duplicating it. If GitHub is unavailable, use
the normal file import with a locally transferred YAML snapshot. The private
14-profile verified snapshot prepared for the user contains the compatible
fragment settings and can also be imported by the preceding desktop version.
The Android phone is not required after importing those profile files.
