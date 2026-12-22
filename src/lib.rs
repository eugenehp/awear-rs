//! # awear
//!
//! Rust client library for [AWEAR](https://www.awear.us) EEG devices over Bluetooth Low Energy.
//!
//! Handles BLE scanning, connection, HMAC-SHA256 challenge-response authentication,
//! LUCA protocol parsing, and real-time EEG data streaming via an async event channel.
//!
//! ## Quick Start
//!
//! ```no_run
//! use awear::prelude::*;
//!
//! #[tokio::main]
//! async fn main() -> anyhow::Result<()> {
//!     let client = AwearClient::new(AwearClientConfig::default());
//!     let (mut rx, handle) = client.connect().await?;
//!     while let Some(event) = rx.recv().await {
//!         match event {
//!             // Streaming is accepted once the handshake has completed.
//!             AwearEvent::Ready => {
//!                 handle.set_time().await?;
//!                 handle.start().await?;
//!             }
//!             AwearEvent::Eeg(r) => println!("EEG: {} samples", r.samples.len()),
//!             AwearEvent::Battery(b) => println!("Battery: {}%", b),
//!             AwearEvent::Disconnected => break,
//!             _ => {}
//!         }
//!     }
//!     Ok(())
//! }
//! ```

pub mod awear_client;
pub mod parse;
pub mod protocol;
pub mod types;

// Spawning and timers differ between a native runtime and a browser event
// loop. Internal: which one is in use is not something a caller chooses.
mod platform;

// The Bluetooth layer: the one module that names a `webbluetooth` version,
// chosen by a `wb-*` feature. Internal; see its docs for the contract.
mod ble;

// ── The Bluetooth crates, re-exported ────────────────────────────────────────

/// The `webbluetooth` this crate is built against, for what a caller needs of
/// it directly (e.g. `Bluetooth::set_shared` before anything opens Bluetooth).
///
/// Use it from here rather than depending on `webbluetooth` yourself. Cargo
/// treats each 0.0.x release as incompatible with the next, so a caller pinned
/// to a different one than this crate resolves to *two* copies — and its
/// `Bluetooth::shared()` memoises into a `OnceLock`, so two copies are two BLE
/// sessions, and devices found through one will not connect through the other.
/// Through this path there is only ever the one.
///
/// Which version it is follows the `wb-*` feature (`wb-006`: 0.0.6), so a
/// change of version is a change of this crate's minor version.
#[cfg(feature = "wb-006")]
pub use webbluetooth;

/// The `webbluetooth-wasm` this crate is built against (browser only): spawn
/// your top-level task with its `exec::spawn`, and ship its `SHIM_JS`.
///
/// From here for the same reason as [`webbluetooth`](mod@webbluetooth),
/// more sharply: `exec` and `host` keep their task table and pending requests
/// in module-level state, so a second copy is an executor nothing drives.
#[cfg(all(feature = "wb-006", target_arch = "wasm32"))]
pub use webbluetooth_wasm;

pub mod prelude {
    pub use crate::awear_client::{AwearClient, AwearDevice, AwearHandle};
    pub use crate::parse::{BoardType, FirmwareVersion, ReadyInfo};
    pub use crate::protocol::{compute_challenge_reply, AWEAR_SERVICE_UUID, EEG_FREQUENCY};
    pub use crate::types::{
        AwearClientConfig, AwearEvent, DataPacketType, DeviceInfo, DeviceStatus, DiscoveredDevice,
        EegReading, PacketStats,
    };
}
