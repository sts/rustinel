//! Which events need the context of the process behind them.
//!
//! File, network, and DNS events name their process but do not describe it.
//! Copying its command line, parent, ancestors, and login user out of the
//! process cache costs under a microsecond, but file events can arrive by the
//! ten thousand per second, so it is done only for logsources with a loaded
//! rule that reads one of those fields.
//!
//! Classification happens once at load time, like the deferred pass.

use rsigma_parser::{
    CorrelationCondition, CorrelationRule, Detection, DetectionItem, Detections, Modifier,
    SigmaCollection, SigmaString, SigmaValue,
};

use super::deferred::filter_applies;
use super::logsource::logsource_key;
use super::{Engine, LogSourceKey};
use crate::models::{is_process_context_field_name, NormalizedEvent};

/// Rules of the loaded collections that read process context.
#[derive(Debug, Default)]
pub(crate) struct ProcessContextRules {
    logsources: Vec<LogSourceKey>,
    /// A correlation groups by or counts a context field. Its rules need not
    /// name the field themselves, so every event gets its context.
    correlated: bool,
}

impl ProcessContextRules {
    pub(crate) fn classify(collection: &SigmaCollection) -> Self {
        let filters: Vec<_> = collection
            .filters
            .iter()
            .filter(|filter| reads_context(&filter.detection))
            .collect();
        let mut logsources = Vec::new();
        for rule in &collection.rules {
            let needed = reads_context(&rule.detection)
                || filters.iter().any(|filter| filter_applies(filter, rule));
            let key = logsource_key(&rule.logsource);
            if needed && !logsources.contains(&key) {
                logsources.push(key);
            }
        }
        Self {
            logsources,
            correlated: collection
                .correlations
                .iter()
                .any(correlation_reads_context),
        }
    }

    pub(crate) fn extend(&mut self, other: Self) {
        for key in other.logsources {
            if !self.logsources.contains(&key) {
                self.logsources.push(key);
            }
        }
        self.correlated |= other.correlated;
    }

    /// Whether a rule that could evaluate `event` reads its process context.
    pub(crate) fn needed_for(&self, event: &NormalizedEvent) -> bool {
        if !event.takes_process_context() {
            return false;
        }
        if self.correlated {
            return true;
        }
        !self.logsources.is_empty()
            && Engine::concrete_logsource_routes_for_event(event)
                .iter()
                .any(|route| {
                    self.logsources
                        .iter()
                        .any(|logsource| logsource.matches_tuple(&route.key))
                })
    }
}

fn reads_context(detections: &Detections) -> bool {
    detections.named.values().any(detection_reads_context)
}

fn detection_reads_context(detection: &Detection) -> bool {
    match detection {
        Detection::AllOf(items) => items.iter().any(item_reads_context),
        Detection::AnyOf(detections) | Detection::And(detections) => {
            detections.iter().any(detection_reads_context)
        }
        Detection::ArrayMatch { field, body, .. } => {
            is_process_context_field_name(field) || detection_reads_context(body)
        }
        Detection::Conditional { named, .. } => named.values().any(detection_reads_context),
        Detection::Keywords(_) => false,
    }
}

fn item_reads_context(item: &DetectionItem) -> bool {
    let names_field = item
        .field
        .name
        .as_deref()
        .is_some_and(is_process_context_field_name);
    names_field
        || (item.field.modifiers.contains(&Modifier::FieldRef)
            && item
                .values
                .iter()
                .any(|value| matches!(value, SigmaValue::String(text) if refers_to_context(text))))
}

fn refers_to_context(field: &SigmaString) -> bool {
    is_process_context_field_name(&field.original)
}

fn correlation_reads_context(correlation: &CorrelationRule) -> bool {
    let counted = match &correlation.condition {
        CorrelationCondition::Threshold { field, .. } => field.as_deref().unwrap_or_default(),
        CorrelationCondition::Extended(_) => &[],
    };
    correlation
        .group_by
        .iter()
        .chain(counted)
        .chain(
            correlation
                .aliases
                .iter()
                .flat_map(|alias| alias.mapping.values()),
        )
        .any(|field| is_process_context_field_name(field))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        EventCategory, EventFields, FileEventFields, ProcessAncestry, ProcessContext,
    };
    use crate::vocab::Platform;

    fn classify(documents: &str) -> ProcessContextRules {
        let parsed = rsigma_parser::parse_sigma_yaml(documents).expect("rules parse");
        ProcessContextRules::classify(&parsed)
    }

    fn rule(category: &str, detection: &str) -> String {
        format!(
            "title: {category} rule\nid: 11111111-1111-4111-8111-111111111111\n\
             logsource:\n  product: linux\n  category: {category}\n\
             detection:\n{detection}\n  condition: selection\nlevel: high\n"
        )
    }

    fn file_event(context: Option<ProcessContext>) -> NormalizedEvent {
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
                source_filename: None,
                target_filename: Some("/home/dev/app/creds".into()),
                process_id: Some("42".into()),
                image: Some("/usr/bin/ln".into()),
                creation_utc_time: None,
                previous_creation_utc_time: None,
                user: Some("dev".into()),
                file_identity: None,
                path_truncated: None,
            }),
            process_name: None,
            provenance: Default::default(),
            process_context: context,
        }
    }

    fn context() -> ProcessContext {
        serde_json::from_value(serde_json::json!({
            "CommandLine": "ln -s /home/dev/.ssh creds",
            "ParentProcessId": "41",
            "ParentImage": "/usr/bin/bash",
            "ParentCommandLine": "bash -c postinstall",
            "LogonId": "1000",
            "GrandparentImage": "/usr/bin/node",
            "AncestorImages": ["/usr/bin/bash", "/usr/bin/node"],
        }))
        .unwrap()
    }

    #[test]
    fn only_logsources_with_a_reading_rule_need_context() {
        let event = file_event(None);
        for detection in [
            "  selection:\n    CommandLine|contains: npm",
            "  selection:\n    AncestorImages|endswith: /node",
            "  selection:\n    - Image|endswith: /ln\n    - LogonId: 1000",
            "  selection:\n    Image|fieldref: ParentImage",
        ] {
            assert!(
                classify(&rule("file_event", detection)).needed_for(&event),
                "{detection}"
            );
            // Another category's rule costs file events nothing.
            assert!(!classify(&rule("process_creation", detection)).needed_for(&event));
        }
        assert!(!classify(&rule(
            "file_event",
            "  selection:\n    TargetFilename|endswith: /creds"
        ))
        .needed_for(&event));
    }

    #[test]
    fn a_process_event_never_needs_context() {
        let mut event = file_event(None);
        event.category = EventCategory::Process;
        event.fields = EventFields::Generic(Default::default());
        let rules = classify(&rule(
            "process_creation",
            "  selection:\n    CommandLine|contains: npm",
        ));
        assert!(!rules.needed_for(&event));
    }

    #[test]
    fn filters_and_correlations_can_need_context() {
        let target = rule(
            "file_event",
            "  selection:\n    TargetFilename|endswith: /creds",
        );
        let filter = "---\ntitle: Known installers\nlogsource:\n  product: linux\n  \
                      category: file_event\nfilter:\n  rules:\n    \
                      - 11111111-1111-4111-8111-111111111111\n  selection:\n    \
                      ParentImage|endswith: /dpkg\n  condition: not selection\n";
        let correlation = "---\ntitle: Many files per login\ncorrelation:\n  type: event_count\n  \
                           rules:\n    - 11111111-1111-4111-8111-111111111111\n  \
                           group-by:\n    - LogonId\n  timespan: 1m\n  condition:\n    gte: 5\n";
        let event = file_event(None);
        assert!(!classify(&target).needed_for(&event));
        assert!(classify(&format!("{target}{filter}")).needed_for(&event));
        assert!(classify(&format!("{target}{correlation}")).needed_for(&event));
    }

    #[test]
    fn rules_match_the_process_behind_a_file_event() {
        let mut engine = Engine::new_for_platform(Platform::Linux);
        let dir = tempfile::tempdir().unwrap();
        for (index, selection) in [
            "CommandLine|contains: .ssh",
            "ParentImage|endswith: /bash",
            "GrandparentImage|endswith: /node",
            "AncestorImages|endswith: /node",
            "LogonId: 1000",
        ]
        .into_iter()
        .enumerate()
        {
            let text = rule("file_event", &format!("  selection:\n    {selection}"))
                .replace(
                    "11111111-1111-4111-8111-11111111111",
                    &format!("11111111-1111-4111-8111-11111111{index}11"),
                )
                .replace("title: file_event rule", &format!("title: rule {index}"));
            std::fs::write(dir.path().join(format!("{index}.yml")), text).unwrap();
        }
        engine.load_rules(dir.path()).unwrap();
        let engine = engine.with_sigma_match_mode(crate::engine::SigmaMatchMode::All);

        assert_eq!(engine.evaluate_event(&file_event(Some(context()))).len(), 5);
        assert!(engine.evaluate_event(&file_event(None)).is_empty());
    }

    /// The values are attached only when some rule names them, so a keyword
    /// match on them would depend on which other rules are loaded.
    #[test]
    fn keywords_do_not_see_process_context() {
        use rsigma_eval::Event;

        let event = file_event(Some(context()));
        let view = crate::engine::event::RsigmaEvent::new(&event);
        assert!(view.get_field("CommandLine").is_some());
        assert!(view.any_string_value(&|text| text.contains("creds")));
        assert!(!view.any_string_value(&|text| text.contains("postinstall")));
        assert!(!view
            .all_string_values()
            .iter()
            .any(|text| text.contains("node")));
        let mut seen = false;
        view.visit_string_values(&mut |text| seen |= text.contains("node"));
        assert!(!seen);
    }

    #[test]
    fn a_recording_keeps_the_ancestors() {
        let recorded = serde_json::to_string(&file_event(Some(context()))).unwrap();
        let event: NormalizedEvent = serde_json::from_str(&recorded).unwrap();
        let ancestry: &ProcessAncestry = event
            .process_context
            .as_ref()
            .unwrap()
            .ancestry
            .as_deref()
            .unwrap();
        assert_eq!(ancestry.images, ["/usr/bin/bash", "/usr/bin/node"]);
    }
}
