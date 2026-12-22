# Unreleased

The Bluetooth layer is one module, so a `webbluetooth` version is one file.

## Changed

- **Breaking for `default-features = false`: the `webbluetooth` version is a
  feature, `wb-006`** (on by default). Library-only builds add it:
  `awear = { version = "…", default-features = false, features = ["wb-006"] }`.
  Without any `wb-*` feature the build stops and says which to enable. With
  several, the newest wins, as Cargo's features have to add up.
- **`src/ble/`**: every `webbluetooth` call now goes through it, and
  `awear_client` names no `webbluetooth` type. `ble/mod.rs` states the contract
  and picks the implementation; `ble/wb006.rs` is 0.0.6. A new version is a
  `wb-*` feature, renamed dependencies, and one new file, with the compiler
  checking it against the client.
- **`platform` no longer reaches into `webbluetooth-wasm`'s host ABI.** The
  page's executor and `setTimeout` are the selected version's (in
  `ble/wb006.rs`), and the wasm `timeout` is a plain two-future race rather
  than `webbluetooth::future::select`.

## Added

- **`awear::webbluetooth`**, and in a browser **`awear::webbluetooth_wasm`**:
  the crates this one is built against, re-exported. Use them rather than a
  dependency of your own, so there is only ever one copy and one BLE session.

# v0.3.0 — 2026-10-15

**The BLE layer is now `webbluetooth`, the library runs in a browser, and the
protocol handling follows the device's actual message framing.** This release
breaks the public API; the changes are listed below.

## Changed

- **`btleplug` → `webbluetooth` 0.0.4.** Scanning, connecting and GATT go
  through the Web Bluetooth API, with one shared adapter session
  (`Bluetooth::shared()`). The `btleplug` git patch is gone. Requires Rust
  1.94, as `webbluetooth` does.
- **LUCA framing.** Every message is a 36-byte header followed by the number
  of parts it announces; `parse::LucaAssembler` reassembles them. The header
  layout is now fully decoded (`parse::LucaHeader`): format, message counter,
  device ID, battery mV, RSSI, EEPROM flag, timestamp, part sizes.
- **EEG decoding.** All three formats: hex text (1), raw little-endian int16
  (7, previously decoded as big-endian), and delta-compressed (8, new). The
  device's DC offset (`protocol::EEG_DC_OFFSET`, 7350) is removed from every
  sample. Each `EegReading` is one second: 256 samples at 256 Hz.
- **Handshake.** The ready packet is parsed (`parse::ReadyInfo`: board type,
  firmware and bootloader versions, part size), and a ready packet that does
  not echo the challenge reply is refused.
- **Battery and signal** are also read from live message headers, reported
  when they change.
- **Examples start streaming on `AwearEvent::Ready`** and set the device clock
  first; sending `START` before authentication is not accepted.
- `license` is now the SPDX id `GPL-3.0-only` (the same licence;
  `GPL-3.0` is a deprecated id).

## Added

- **Browser support.** The library builds for `wasm32-unknown-unknown` with no
  feature flags; there `AwearClient::connect` opens the browser's device
  chooser. Spawning and timers are routed per target (tokio natively, the
  page's event loop in a browser).
- **`examples/web`**: a page that streams EEG, battery and signal over the
  browser's Web Bluetooth. `examples/web/build.sh` produces the directory to
  serve.
- `AwearClient::request` — one device through the platform's device request.
- `AwearHandle`: `set_time`, `sync_eeprom`, `stop_eeprom_sync`,
  `erase_eeprom`, `set_quantized_eeg`, `set_sync_on_connect`,
  `generate_test_eeg`, `is_connected`.
- `protocol::command` — the exact text of each device command.
- `AwearEvent::DeviceInfo(ReadyInfo)`, sent just before `AwearEvent::Ready`.
- A disconnect watcher, so `AwearEvent::Disconnected` arrives as soon as the
  link drops.
- Tests that run the client against a scripted mock device: handshake, ready
  gating, every EEG format across parts, packet loss, EEPROM replay, battery
  and signal, malformed framing, disconnection.

## Breaking changes

- `AwearEvent` has a new variant, `DeviceInfo`.
- `EegReading` has new fields `timestamp` and `from_eeprom`.
- `parse::parse_luca_header` returns `Option<LucaHeader>` instead of a tuple,
  and only accepts exactly 36 bytes.
- `AwearDevice` holds a `webbluetooth::BluetoothDevice`; it is now
  `Clone + Debug`.
- The binaries' code moved to `src/cli.rs` and `src/tui.rs`; the entry points
  are unchanged.

# v0.2.0

Previous release.
