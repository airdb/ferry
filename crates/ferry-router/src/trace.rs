use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchOutcome {
    Matched,
    Skipped,
    Denied,
}

#[derive(Debug, Clone, Serialize)]
pub struct TraceStep {
    pub rule: String,
    pub priority: i32,
    pub outcome: MatchOutcome,
    pub reason: String,
}
