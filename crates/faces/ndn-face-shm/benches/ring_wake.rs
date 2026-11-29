//! `ring_wake`: the broadcast ring's wake and lanes against SHAPES-RING §3.7's gates. The bench is
//! in `ring_wake/linux.rs`: the ring is Linux only, so on any other target this bench is an empty
//! `main` that says so.
//!
//! `cargo bench -p ndn-face-shm --bench ring_wake`

#[cfg(target_os = "linux")]
#[path = "ring_wake/linux.rs"]
mod linux;

#[cfg(target_os = "linux")]
use linux::main;

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("ring_wake: the broadcast ring is Linux only; nothing to measure on this target");
}
