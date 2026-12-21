use std::collections::BTreeMap;

use serde::Serialize;

use super::{Model, Outcome, Path, Report, RuleKind};

/// A file of traces in the step-text form of the audit page's trace input: one `traces.json`
/// with an id, a title, a few labelled facts, and numbered step texts per trace.
///
/// ```json
/// {"traces": [{
///   "id": "no_lost_message",
///   "title": "no_lost_message fails",
///   "fields": {"decision": "...", "end state": "...", "invariant": "`no_lost_message`",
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
    /// Labelled facts about the trace, such as the rule it settles and its end state.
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
    /// A trace of `path` with its step descriptions and a `tool` field. Add more facts to
    /// [`fields`](Trace::fields) as needed.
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

impl<M: Model> Report<M> {
    /// One trace per failing `always` rule and per reached `sometimes` rule, in rule order.
    /// Each trace's id is the rule's name.
    pub fn traces(&self) -> TraceFile {
        let traces = self
            .rules
            .iter()
            .filter_map(|rule| {
                let example = rule.outcome.example()?;
                let title = match (&rule.outcome, rule.kind) {
                    (Outcome::Fails(_), _) => format!("{} fails", rule.name),
                    (_, RuleKind::Sometimes) => format!("{} is reached", rule.name),
                    (_, RuleKind::Always) => rule.name.clone(),
                };
                let mut trace = Trace::from_path(rule.name.clone(), title, &example.path);
                trace
                    .fields
                    .insert("invariant".to_owned(), format!("`{}`", rule.name));
                trace
                    .fields
                    .insert("decision".to_owned(), rule.decision.clone());
                trace
                    .fields
                    .insert("end state".to_owned(), example.snapshot.clone());
                Some(trace)
            })
            .collect();
        TraceFile { traces }
    }
}
