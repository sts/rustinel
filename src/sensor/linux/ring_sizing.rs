//! Kernel ring buffer sizes, scaled to the number of possible CPUs.
//!
//! Every CPU can submit to a ring at the same time, so the sizes compiled into
//! the eBPF object, which suit a laptop, overflow on a large server. Each ring
//! keeps its compiled size up to 8 CPUs and doubles with the CPU count above
//! that, up to 16 times its compiled size. Possible CPUs, not online ones, are
//! counted so that CPUs brought online later are covered.

use rustinel_ebpf_common::rings::{
    DNS_RING_MIN_BYTES, FILE_RING_MIN_BYTES, NETWORK_RING_MIN_BYTES, PROCESS_RING_MIN_BYTES,
};

/// Each ring by map name, with the size compiled into the eBPF object.
pub(super) const RINGS: [(&str, u32); 4] = [
    ("PROCESS_RING", PROCESS_RING_MIN_BYTES),
    ("FILE_RING", FILE_RING_MIN_BYTES),
    ("NETWORK_RING", NETWORK_RING_MIN_BYTES),
    ("DNS_RING", DNS_RING_MIN_BYTES),
];

/// The size of a ring compiled at `min` bytes on a host with `cpus` possible
/// CPUs: `min` times `cpus / 8` rounded up to a power of two, between 1 and 16.
/// `min` is a power of two of at least 256 KiB, so the result is one too, and
/// a multiple of every page size.
pub(super) fn scaled(min: u32, cpus: u32) -> u32 {
    min * cpus.div_ceil(8).clamp(1, 16).next_power_of_two()
}

/// Possible CPUs, or `None` when the kernel does not say.
pub(super) fn possible_cpus() -> Option<u32> {
    aya::util::nr_cpus().ok().map(|cpus| cpus.get())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rings_grow_above_8_cpus_up_to_16_times() {
        // Possible CPUs, then PROCESS, FILE, NETWORK and DNS in KiB.
        let table = [
            (0, [4096, 1024, 256, 256]),
            (1, [4096, 1024, 256, 256]),
            (8, [4096, 1024, 256, 256]),
            (9, [8192, 2048, 512, 512]),
            (12, [8192, 2048, 512, 512]),
            (24, [16384, 4096, 1024, 1024]),
            (64, [32768, 8192, 2048, 2048]),
            (128, [65536, 16384, 4096, 4096]),
            (u32::MAX, [65536, 16384, 4096, 4096]),
        ];
        for (cpus, kib) in table {
            let sizes = RINGS.map(|(_, min)| scaled(min, cpus) / 1024);
            assert_eq!(sizes, kib, "{cpus} CPUs");
        }
    }

    #[test]
    fn compiled_sizes_are_powers_of_two_above_any_page_size() {
        for (name, min) in RINGS {
            assert!(min.is_power_of_two(), "{name}");
            assert!(min >= 256 * 1024, "{name}");
        }
    }
}
