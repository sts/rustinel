//! Cost of giving a file, network, or DNS event its process context.
//!
//! Attaching copies the cached metadata of the acting process. The benchmark
//! fills the process cache first, so lookups do not run on a warm, tiny table.
//!
//! ```sh
//! cargo bench --bench process_context
//! ```

use std::hint::black_box;
use std::sync::Arc;
use std::time::SystemTime;

use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use rustinel::models::{EventCategory, EventFields, FileEventFields, NormalizedEvent};
use rustinel::normalizer::Normalizer;
use rustinel::sensor::{
    Platform, RawEvent, RawLinuxProcess, RawPayload, RawProcessEvent, RawProcessPlatform,
    SensorAction, SensorNormalization,
};
use rustinel::state::HostState;
use rustinel::vocab::ProcessStartKey;

const PROCESSES: u32 = 10_000;

fn state() -> Arc<HostState> {
    let state = Arc::new(HostState::new(Default::default()));
    for pid in 1..=PROCESSES {
        state.processes.add(
            pid,
            u64::from(pid) * 1_000,
            "/usr/lib/node_modules/npm/bin/node".into(),
            Some(
                "node /usr/lib/node_modules/npm/bin/npm-cli.js install --prefix /home/dev/src/app"
                    .into(),
            ),
            Some("dev".into()),
            Some(pid / 2 + 1),
            Some("/usr/bin/bash".into()),
            Some("bash -c npm install --prefix /home/dev/src/app".into()),
            None,
            None,
            None,
            None,
            None,
            Some("/home/dev/src/app".into()),
            None,
        );
    }
    state
}

fn fork_event(key: ProcessStartKey, parent: ProcessStartKey) -> RawEvent {
    RawEvent {
        process_name: None,
        provenance: Default::default(),
        platform: Platform::Linux,
        provider: "ebpf",
        action: SensorAction::Fork,
        normalization: SensorNormalization {
            event_id: 0,
            action_code: 3,
        },
        pid: Some(key.pid),
        timestamp: SystemTime::UNIX_EPOCH,
        source_seq: None,
        process_start_key: Some(key),
        parent_process_start_key: Some(parent),
        payload: RawPayload::Process(RawProcessEvent {
            process_id: key.pid,
            parent_process_id: Some(parent.pid),
            process_start_time: None,
            image: None,
            command_line: None,
            parent_image: None,
            parent_command_line: None,
            current_directory: None,
            integrity_level: None,
            logon_id: None,
            user: None,
            original_file_name: None,
            product: None,
            description: None,
            company: None,
            file_version: None,
            target_image: None,
            platform: Box::new(RawProcessPlatform::Linux(RawLinuxProcess {
                real_user_id: None,
                identity: Default::default(),
                cgroup_id: None,
                parent_process_id_derived: false,
                argv: Vec::new(),
                exec_syscall: None,
                image_source: None,
                image_truncated: None,
                exec_path: None,
                exec_file: None,
            })),
        }),
    }
}

/// Give `pid` eight known ancestors, the most an event can carry.
fn add_chain(state: &HostState) -> ProcessStartKey {
    let key = |pid: u32| ProcessStartKey {
        pid,
        start_time: u64::from(pid) * 1_000,
    };
    for pid in 20_001..=20_008 {
        let parent = if pid == 20_001 { 5_000 } else { pid - 1 };
        state.canonicalize(fork_event(key(pid), key(parent)));
    }
    key(20_008)
}

fn event() -> NormalizedEvent {
    NormalizedEvent {
        timestamp: "2026-01-01T00:00:00Z".into(),
        source_seq: None,
        ingest_seq: 0,
        platform: Platform::Linux,
        provider: "ebpf".into(),
        category: EventCategory::File,
        event_id: 11,
        event_id_string: "11".into(),
        opcode: 64,
        fields: EventFields::FileEvent(FileEventFields {
            target_filename: Some("/home/dev/src/app/node_modules/.bin/tsc".into()),
            process_id: Some("5000".into()),
            image: Some("/usr/lib/node_modules/npm/bin/node".into()),
            user: Some("dev".into()),
            source_filename: None,
            creation_utc_time: None,
            previous_creation_utc_time: None,
            file_identity: None,
            path_truncated: None,
        }),
        process_name: None,
        provenance: Default::default(),
        process_context: None,
    }
}

fn bench_attach(c: &mut Criterion) {
    let state = state();
    let deep = add_chain(&state);
    let normalizer = Normalizer::new(state);
    let mut group = c.benchmark_group("process_context");
    let known = ProcessStartKey {
        pid: 5_000,
        start_time: 5_000_000,
    };
    let unknown = ProcessStartKey {
        pid: 5_000,
        start_time: 1,
    };
    for (name, key) in [
        ("attach_known", known),
        ("attach_eight_ancestors", deep),
        ("attach_unknown", unknown),
    ] {
        group.bench_function(name, |b| {
            b.iter_batched_ref(
                event,
                |event| normalizer.enrich_process_context(event, Some(black_box(key))),
                BatchSize::SmallInput,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, bench_attach);
criterion_main!(benches);
