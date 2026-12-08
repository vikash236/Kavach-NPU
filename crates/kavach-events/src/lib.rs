//! Security event intelligence and sequence correlation engine per ADR 003 and ADR 010.

pub mod events;

pub use events::{
    CorrelationPattern, CoverageDegradedEvent, CoverageDegradedReason, CriticalEventId,
    EVENT_FEATURES_PER_ROW, EVENT_SEQUENCE_WINDOW_SIZE, EventAnomalyAlert, EventProvenance,
    EventSequenceTracker, EventSource, LinuxSecurityEventRecord, NormalizedSecurityEvent,
    SecurityEventKind, SecurityEventRecord,
};

/// Event subscriber orchestrating cross-platform event ingestion and sequence analysis.
#[derive(Debug, Default)]
pub struct EventSubscriber {
    tracker: EventSequenceTracker,
}

impl EventSubscriber {
    /// Constructs a new EventSubscriber with an empty sequence window.
    pub fn new() -> Self {
        Self {
            tracker: EventSequenceTracker::new(),
        }
    }

    /// Ingests a captured Windows event into the rolling sequence and checks for multi-event correlations.
    pub fn ingest_event(&mut self, record: SecurityEventRecord) -> Option<EventAnomalyAlert> {
        self.tracker.record_event(record)
    }

    /// Ingests a Linux event into the rolling sequence while preserving native kind and provenance.
    pub fn ingest_linux_event(
        &mut self,
        record: LinuxSecurityEventRecord,
    ) -> Option<EventAnomalyAlert> {
        self.tracker.record_linux_event(record)
    }

    /// Ingests a canonical normalized event into the rolling sequence.
    pub fn ingest_normalized_event(
        &mut self,
        event: NormalizedSecurityEvent,
    ) -> Option<EventAnomalyAlert> {
        self.tracker.record_normalized_event(event)
    }

    /// Extracts the rolling 16x4 feature matrix for NPU Head 3 evaluation.
    pub fn build_tensor_matrix(
        &self,
    ) -> [[f32; EVENT_FEATURES_PER_ROW]; EVENT_SEQUENCE_WINDOW_SIZE] {
        self.tracker.build_tensor_matrix()
    }

    /// Returns a read-only view of the rolling normalized events.
    pub fn recent_events(&self) -> &std::collections::VecDeque<NormalizedSecurityEvent> {
        self.tracker.recent_events()
    }

    /// Returns the number of events currently held in the window.
    pub fn event_count(&self) -> usize {
        self.tracker.len()
    }
}
