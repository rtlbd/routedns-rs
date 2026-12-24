//! Answers that are made up here.

use async_trait::async_trait;
use hickory_proto::op::{Edns, Message, ResponseCode};
use hickory_proto::rr::Record;
use hickory_proto::rr::rdata::opt::EdnsOption;
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, policy_reply};
use tracing::warn;

use crate::lists::Found;
use crate::records;
use crate::template::{Input, Template};

pub(crate) const EXTENDED_ERROR: u16 = 15;

/// Tells the client why there is no answer (RFC 8914).
#[derive(Debug, Clone)]
pub struct ExtendedError {
    pub code: u16,
    pub text: Template,
}

impl ExtendedError {
    /// Adds it to a response. Clients without EDNS won't get it.
    pub(crate) fn add_to(&self, response: &mut Message, query: &Message, found: Option<&Found>) {
        let text = match self.text.render(&Input::new(query, found)) {
            Ok(text) => text,
            Err(error) => {
                warn!(%error, "can't make the text of an extended error");
                return;
            }
        };
        let mut data = self.code.to_be_bytes().to_vec();
        data.extend(text.as_bytes());
        let edns = response.edns.get_or_insert_with(|| {
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            edns
        });
        edns.options_mut()
            .insert(EdnsOption::Unknown(EXTENDED_ERROR, data));
    }
}

/// The response to a query that isn't allowed.
pub(crate) fn blocked(
    query: &Message,
    code: ResponseCode,
    error: Option<&ExtendedError>,
    found: Option<&Found>,
) -> Answer {
    let mut message = policy_reply(query, code);
    if let Some(error) = error {
        error.add_to(&mut message, query, found);
    }
    Answer::Policy(message)
}

/// The records of one section.
#[derive(Debug)]
enum Section {
    Fixed(Vec<Record>),
    Templates(Vec<Template>),
}

impl Section {
    fn records(&self, query: &Message, input: &Input) -> Vec<Record> {
        match self {
            Self::Fixed(records) => records.clone(),
            Self::Templates(templates) => templates
                .iter()
                .filter_map(|template| {
                    let record = template
                        .render(input)
                        .and_then(|text| records::parse(&text));
                    record
                        .inspect_err(|error| {
                            let name = query.queries.first().map(|q| q.name().to_ascii());
                            warn!(name, "can't make a record: {error:#}");
                        })
                        .ok()
                })
                .collect(),
        }
    }
}

/// The records in the format of zone files.
#[derive(Debug)]
pub struct StaticOptions {
    pub code: ResponseCode,
    pub answer: Vec<String>,
    pub ns: Vec<String>,
    pub extra: Vec<String>,
    /// Tell clients to ask again over TCP.
    pub truncate: bool,
    pub error: Option<ExtendedError>,
}

impl Default for StaticOptions {
    fn default() -> Self {
        Self {
            code: ResponseCode::NoError,
            answer: Vec::new(),
            ns: Vec::new(),
            extra: Vec::new(),
            truncate: false,
            error: None,
        }
    }
}

/// Answers every query in the same way.
pub struct StaticResponder {
    id: String,
    code: ResponseCode,
    sections: [Section; 3],
    truncate: bool,
    error: Option<ExtendedError>,
}

impl StaticResponder {
    /// The records of the answer get the name that was asked for.
    pub fn new(id: impl Into<String>, options: StaticOptions) -> anyhow::Result<Self> {
        Self::with(id, options, |texts| {
            let records = texts.iter().map(|text| records::parse(text));
            Ok(Section::Fixed(records.collect::<anyhow::Result<_>>()?))
        })
    }

    /// The records can refer to the query.
    pub fn from_templates(id: impl Into<String>, options: StaticOptions) -> anyhow::Result<Self> {
        Self::with(id, options, |texts| {
            let templates = texts.iter().map(|text| Template::parse(text));
            Ok(Section::Templates(
                templates.collect::<anyhow::Result<_>>()?,
            ))
        })
    }

    fn with(
        id: impl Into<String>,
        options: StaticOptions,
        section: impl Fn(&[String]) -> anyhow::Result<Section>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            id: id.into(),
            code: options.code,
            sections: [
                section(&options.answer)?,
                section(&options.ns)?,
                section(&options.extra)?,
            ],
            truncate: options.truncate,
            error: options.error,
        })
    }
}

#[async_trait]
impl Resolver for StaticResponder {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, _: &ClientInfo) -> Result<Answer, ResolveError> {
        let mut message = policy_reply(query, self.code);
        let input = Input::new(query, None);
        let [answer, ns, extra] = &self.sections;
        message.answers = answer.records(query, &input);
        if let (Section::Fixed(_), Some(question)) = (answer, query.queries.first()) {
            for record in &mut message.answers {
                record.name = question.name().clone();
            }
        }
        message.authorities = ns.records(query, &input);
        message.additionals = extra.records(query, &input);
        message.metadata.truncation = self.truncate;
        if let Some(error) = &self.error {
            error.add_to(&mut message, query, None);
        }
        Ok(Answer::Policy(message))
    }
}

/// Never answers. Listeners close the connection or ignore the query.
pub struct DropAll {
    id: String,
}

impl DropAll {
    pub fn new(id: impl Into<String>) -> Self {
        Self { id: id.into() }
    }
}

#[async_trait]
impl Resolver for DropAll {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, _: &Message, _: &ClientInfo) -> Result<Answer, ResolveError> {
        Ok(Answer::Drop)
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::RecordType;
    use hickory_proto::rr::rdata::opt::EdnsCode;

    use super::*;
    use crate::testing::{a, client, query};

    fn strings(texts: &[&str]) -> Vec<String> {
        texts.iter().map(|t| t.to_string()).collect()
    }

    fn options() -> StaticOptions {
        StaticOptions {
            code: ResponseCode::NoError,
            answer: vec![],
            ns: vec![],
            extra: vec![],
            truncate: true,
            error: Some(ExtendedError {
                code: 15,
                text: Template::parse("no {{ .Question }}").unwrap(),
            }),
        }
    }

    #[tokio::test]
    async fn fixed_records_and_templates() {
        let fixed = StaticResponder::new(
            "s",
            StaticOptions {
                answer: strings(&["IN A 192.0.2.1"]),
                ns: strings(&["example. 5 IN NS ns.example."]),
                extra: strings(&["ns.example. IN A 192.0.2.2"]),
                ..options()
            },
        );
        let client = client("192.0.2.1", "");
        let answer = fixed.unwrap().resolve(&a("B.test."), &client).await;
        let message = answer.unwrap().into_message().unwrap();
        // As it looks on the wire.
        let message = Message::from_vec(&message.to_vec().unwrap()).unwrap();
        assert!(message.metadata.truncation);
        assert_eq!(message.answers[0].name.to_ascii(), "B.test.");
        assert_eq!(message.authorities[0].name.to_ascii(), "example.");
        assert_eq!(message.additionals.len(), 1);
        let edns = message.edns.unwrap();
        let error = edns.option(EdnsCode::from(EXTENDED_ERROR)).unwrap();
        let expected = b"\0\x0fno B.test.".to_vec();
        assert_eq!(*error, EdnsOption::Unknown(EXTENDED_ERROR, expected));

        let templates = StaticResponder::from_templates(
            "t",
            StaticOptions {
                answer: strings(&[
                    "{{ .Question }} IN {{ .QuestionType }} {{ trimSuffix .Question \".rebind.\" }}",
                    "invalid",
                ]),
                ..options()
            },
        );
        let question = query("192.0.2.7.rebind.", RecordType::A);
        let answer = templates.unwrap().resolve(&question, &client).await;
        let message = answer.unwrap().into_message().unwrap();
        assert_eq!(message.answers.len(), 1);
        assert_eq!(
            message.answers[0].to_string(),
            "192.0.2.7.rebind. 3600 IN A 192.0.2.7"
        );
    }

    #[test]
    fn rejects_invalid_records() {
        let broken = |answer| StaticOptions {
            answer: strings(&[answer]),
            ..options()
        };
        assert!(StaticResponder::new("s", broken("IN A 1.2.3")).is_err());
        assert!(StaticResponder::from_templates("s", broken("{{ .No }}")).is_err());
    }
}
