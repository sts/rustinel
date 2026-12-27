# Bounded process ancestry for Sigma

Process creation rules need to identify a process by its ancestors even when an intermediate process changes the immediate parent.

## Decision

Expose `GrandparentImage`, `GrandparentCommandLine`, and `AncestorImages` as conditional, derived fields in the Sysmon-compatible process creation view on Windows, Linux, and macOS.
The two scalar fields come from the second ancestor.
The array contains known images from the nearest eight ancestors in order, including the parent and excluding the event's own image.
Eight levels cover multiple intermediates while keeping the work and output bounded.
The process creation event records the values for replay.

Each cached process holds its ancestors as they were when it started.
On a fork or a process start, the exact parent is looked up by PID and start key.
The new list is that parent, followed by the first seven entries of the parent's own list.
The list therefore stays complete after the ancestors exit, however long the process runs.
A process whose parent was never seen has an empty list, and its descendants' lists end there.
A replacement with the same PID cannot fill the gap.
Captured values retain any known fidelity limitations from their source fields.

A process can start another program long after its parent left the cache.
It then keeps the list it already had, as long as the sensor still reports the same parent.
`ParentImage` and `ParentCommandLine` come from that list too.

An earlier version followed the parent links in the cache for each event.
Exited processes stay there for 60 seconds, so a background process lost its grandparent and everything above it a minute after they exited.

An inventory entry for a pre-agent process can contribute its cached image or command line when the sensor resolves the entry's stable identity.
Its PID-only parent relationship ends the list.
A process missing from inventory or telemetry contributes no value.
Inventory describes the process as seen at startup, and subsequent observations can update metadata for the same identity.
Where a native identity survives an exec, the list holds the image the ancestor had when the child started.
This is a bounded view of observed host state.

## Cost

The entries above the parent are shared between a process and its descendants, so a process adds one entry for its parent and a list of up to eight references.
On arm64 that is 16 bytes in the cached process, up to 80 bytes for the list, and 136 bytes for the entry plus the parent's image and command line.
With 130 bytes of image and command line this comes to about 360 bytes per process, or 0.2 MB for 500 processes.
With both the live and the retired table at their cap of 65,536 entries it would be about 47 MB, before allocator overhead.
An exited ancestor's entry is freed when the last process that lists it leaves the cache.

Building the list needs no lookup beyond the one for the parent, and it issues no OS process queries.
Attaching the process context to a file event, all fields included, took 0.7 µs for a process without ancestors and 1.5 µs with eight (`cargo bench --bench process_context`, arm64).

## Sigma selectors

In rsigma-eval 0.27.0, scalar string matchers apply to each array member.
For example, `AncestorImages|endswith: '\w3wp.exe'` matches when any cached ancestor image has that suffix.
A YAML list under the same field ORs the rule values by default.
Adding `|all` requires every rule value to match somewhere in the array, potentially on different members.
For same-member predicates, `sigma-version: 3` supports an `AncestorImages[any]` block with `.` referring to each image.
These forms are covered by evaluation tests.
See the [Sigma array matching proposal](https://github.com/SigmaHQ/sigma-specification/issues/212) and the [pinned evaluator](https://docs.rs/crate/rsigma-eval/0.27.0).
