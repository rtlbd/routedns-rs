//! A resolver to put behind the stage being tested.

use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, TenantId, UpstreamAnswer, reply};

type Respond = Box<dyn Fn(&Message) -> Result<Message, ResolveError> + Send + Sync>;

pub struct Fake {
    id: String,
    respond: Mutex<Respond>,
    queries: Mutex<Vec<Message>>,
    delay: Mutex<Duration>,
}

impl Fake {
    pub fn new(id: &str) -> Arc<Self> {
        Arc::new(Self {
            id: id.into(),
            respond: Mutex::new(Box::new(|query| Ok(reply(query, ResponseCode::NoError)))),
            queries: Mutex::default(),
            delay: Mutex::default(),
        })
    }

    pub fn respond(
        &self,
        respond: impl Fn(&Message) -> Result<Message, ResolveError> + Send + Sync + 'static,
    ) {
        *self.respond.lock().unwrap() = Box::new(respond);
    }

    pub fn code(&self, code: ResponseCode) {
        self.respond(move |query| Ok(reply(query, code)));
    }

    pub fn fail(&self) {
        self.respond(|_| Err(ResolveError("down".into())));
    }

    pub fn delay(&self, delay: Duration) {
        *self.delay.lock().unwrap() = delay;
    }

    /// The queries received since the last call.
    pub fn take(&self) -> Vec<Message> {
        std::mem::take(&mut self.queries.lock().unwrap())
    }
}

#[async_trait]
impl Resolver for Fake {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, _: &ClientInfo) -> Result<Answer, ResolveError> {
        self.queries.lock().unwrap().push(query.clone());
        let delay = *self.delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let message = self.respond.lock().unwrap()(query)?;
        Ok(Answer::Upstream(UpstreamAnswer::new(message)))
    }
}

pub fn query(name: &str, record_type: RecordType) -> Message {
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), record_type));
    message
}

pub fn a(name: &str) -> Message {
    query(name, RecordType::A)
}

pub fn client(ip: &str, tenant: &str) -> ClientInfo {
    ClientInfo {
        source_ip: FromStr::from_str(ip).unwrap(),
        tenant: TenantId::new(tenant),
        listener: "local-tcp".into(),
        server_name: None,
        http_path: None,
        trace: Default::default(),
    }
}

pub async fn code(resolver: &dyn Resolver, query: &Message, client: &ClientInfo) -> ResponseCode {
    let answer = resolver.resolve(query, client).await.unwrap();
    answer.message().unwrap().metadata.response_code
}
