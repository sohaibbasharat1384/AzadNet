# Android license and server compatibility

Static investigation, 2026-10-29. Target: the supplied
`InternetAzad369_Android_v1.0.0.apk`, package `com.whitedns.vpn`, version
1.0.0 / 100, SHA256
`6701aa3d9a9ea6c5e2026c8e73f199a9d6abe06257d9364e2bbf0874d5ccaa3f`.

The Android license and the portability of VPN server profiles are separate
questions. This investigation did not read a user's license, contact the
activation endpoint, fetch subscriptions or observe a live phone connection.
It does not establish the behavior of a newer Android release.

## Observed in the supplied APK

* Activation (`t2.n1.l`) accepts the Android `AN` prefix and rejects the
  Windows `AZ` prefix. It submits `key` and `hwid` to `/activate`, handles
  `OK`, `INVALID_KEY`, `ALREADY_USED`, and stores plan, expiry and token.
  This method does not retrieve a server catalog from that response.
* Local validity checks (`t2.o1.a`) compare the stored hardware identity with
  the current phone, check expiry and reject substantial clock rollback.
  Identity generation (`t2.o1.c`) hashes Android secure ID and device build
  properties. A phone-bound activation receipt does not establish an
  independent Windows/Ubuntu entitlement.
* Built-in subscription declarations (`t2.q4.<clinit>`) reference public
  Mahsa and 4n0nymou3 GitHub configuration lists. These declarations do not
  prove that the user's current phone uses those defaults or that every
  advertised server remains available.

Fresh REA Evidence record IDs, respectively:

```
ev_0a164b95c49312211fa40c19d0f4d64c5980fdd321ae5452d5ec7b7d4b8a516c
ev_f9d9ffe1f6184afc449ca710d280ad10d310a75c7d913054acc9270cc3f567e3
ev_f2b4c4d441dba82ddfda16ece482b8c0088fc1d12ecaedc464212d84aa7a0b8a
ev_14b2e8bc14dae3af7652ba0295eda6879f32df47e4204790f9bbd9fbd13b691d
```

Activation and subscription initializers required complete smali fallback;
their Java decompilation failed. Raw investigation output stays local and is
excluded from the public source tree. These are static observations, not
successful desktop activations or connections.

## Smallest meaningful compatibility experiment

1. Export/share one server or a permitted subscription using the licensed
   Android app's own interface. Keep account keys, URL tokens and proxy
   credentials out of chat, logs and public Git history.
2. Import it into an isolated desktop profile. Validate with the actual bundled
   core, then test HTTPS through that profile with TUN and LAN disabled.
3. Compare the same profile on Android and desktop. Record only protocol,
   response outcome, timing and non-secret location metadata. A successful
   result establishes that profile's interoperability, not license transfer.
4. If independent license activation is needed, establish the provider's
   supported transfer/multidevice mechanism. An adapter must retain expiry,
   revocation and device-count checks. Do not probe portability by repeatedly
   activating an existing key with a fabricated or new phone identity.

Compatible standard server profiles may work on desktop. A blanket claim that
Android servers cannot work is unsupported. Direct reuse of the phone's
activation remains unverified and constrained by the observed device binding.
