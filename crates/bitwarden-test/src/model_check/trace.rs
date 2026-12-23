use std::collections::BTreeMap;

use serde::Serialize;

use super::{CheckReport, Model, Outcome, Path, RuleKind};

/// A file of traces, for tools that show paths step by step. It is one JSON file. Each trace in the
/// file has an id, a title, some labelled facts, and numbered step texts.
///
/// ```json
/// {"traces": [{
///   "id": "no_lost_message",
///   "title": "no_lost_message fails",
///   "fields": {"decision": "...", "projection": "...", "rule": "`no_lost_message`",
///              "tool": "bitwarden-test model check"},
///   "steps": [{"n": "1", "text": "send message 1"}, {"n": "2", "text": "drop the frame"}]
/// }]}
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TraceFile {
    /// The traces in order.
    pub traces: Vec<Trace>,
}

/// One path as a trace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Trace {
    /// A short unique id.
    pub id: String,
    /// A readable title.
    pub title: String,
    /// Labelled facts about the trace, such as the rule it settles and the projection at its end.
    pub fields: BTreeMap<String, String>,
    /// The steps, numbered from 1.
    pub steps: Vec<TraceStep>,
}

/// One step of a [`Trace`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TraceStep {
    /// The step number as text.
    pub n: String,
    /// The step's readable text (see [`Model::describe`]).
    pub text: String,
}

/// The value of the `tool` field in every exported trace.
const TOOL: &str = "bitwarden-test model check";

impl Trace {
    /// A trace of `path` with its step texts and a `tool` field. You can add more facts to
    /// [`fields`](Trace::fields).
    pub fn from_path<M: Model>(
        id: impl Into<String>,
        title: impl Into<String>,
        path: &Path<M>,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            fields: BTreeMap::from([("tool".to_owned(), TOOL.to_owned())]),
            steps: path
                .steps
                .iter()
                .enumerate()
                .map(|(index, step)| TraceStep {
                    n: (index + 1).to_string(),
                    text: step.description.clone(),
                })
                .collect(),
        }
    }
}

impl TraceFile {
    /// The file as pretty-printed JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("traces contain only strings and lists")
    }

    /// Writes the file as pretty-printed JSON.
    pub fn write(&self, file: impl AsRef<std::path::Path>) -> std::io::Result<()> {
        std::fs::write(file, self.to_json())
    }
}

impl<M: Model> CheckReport<M> {
    /// One trace for each failing `always`, `never`, or `at_end` rule and for each reached
    /// `sometimes` rule, in the order of the rules. The id of each trace is the name of its rule.
    pub fn traces(&self) -> TraceFile {
        let traces = self
            .rules
            .iter()
            .filter_map(|rule| {
                let shortest = rule.outcome.shortest_path()?;
                let title = match (&rule.outcome, rule.kind) {
                    (Outcome::Fails(_), _) => format!("{} fails", rule.name),
                    (_, RuleKind::Sometimes) => format!("{} is reached", rule.name),
                    (_, RuleKind::Always | RuleKind::AtEnd) => rule.name.clone(),
                };
                let mut trace = Trace::from_path(rule.name.clone(), title, &shortest.path);
                trace
                    .fields
                    .insert("rule".to_owned(), format!("`{}`", rule.name));
                trace
                    .fields
                    .insert("decision".to_owned(), rule.decision.clone());
                trace
                    .fields
                    .insert("projection".to_owned(), shortest.projection.clone());
                Some(trace)
            })
            .collect();
        TraceFile { traces }
    }
}
