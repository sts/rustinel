//! Ring buffer sizes shared by the eBPF object and the loader.
//!
//! The eBPF object declares each ring with the `*_MIN_BYTES` size, the smallest
//! the loader will ever use. At load time the agent scales a ring with the
//! number of possible CPUs, see `src/sensor/linux/ring_sizing.rs`, because
//! every CPU can submit to a ring at once and a size that suits a laptop
//! overflows on a large server. Each size is a power of two, as the kernel
//! requires.

/// Process ring: the 1464-byte event leaves room for more than 2,800 queued
/// events, including the measured 1,600-event burst that sized this buffer.
pub const PROCESS_RING_MIN_BYTES: u32 = 4 * 1024 * 1024;
/// File ring: roughly a thousand `FileEvent`s, the same burst headroom the
/// 96-byte-path layout had at 256 KiB.
pub const FILE_RING_MIN_BYTES: u32 = 1024 * 1024;
/// Network ring.
pub const NETWORK_RING_MIN_BYTES: u32 = 256 * 1024;
/// DNS ring.
pub const DNS_RING_MIN_BYTES: u32 = 256 * 1024;

const _: () = {
    assert!(PROCESS_RING_MIN_BYTES.is_power_of_two());
    assert!(FILE_RING_MIN_BYTES.is_power_of_two());
    assert!(NETWORK_RING_MIN_BYTES.is_power_of_two());
    assert!(DNS_RING_MIN_BYTES.is_power_of_two());
};
