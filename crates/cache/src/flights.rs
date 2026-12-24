//! Equal queries that are asked at the same time.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use hickory_proto::op::Message;
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, UpstreamAnswer};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::entry::adapt;
use crate::key::Key;

/// What everyone who waits for the same query gets. `None` if the answer was
/// meant for one client only.
type Shared = Option<Result<Arc<UpstreamAnswer>, String>>;

/// Tells everyone who waits when there is an answer.
type Waiting = Arc<watch::Sender<Option<Shared>>>;

/// Queries that wait for an answer.
#[derive(Clone, Default)]
pub(crate) struct Flights(Arc<Mutex<HashMap<Key, Waiting>>>);

/// Lets others ask again when a query is finished, also if it panicked.
struct Landing {
    flights: Flights,
    key: Key,
}

impl Drop for Landing {
    fn drop(&mut self) {
        self.flights.0.lock().unwrap().remove(&self.key);
    }
}

pub(crate) enum Flight {
    Started(JoinHandle<Result<Answer, ResolveError>>),
    Joined(watch::Receiver<Option<Shared>>),
}

impl Flights {
    /// Starts what `work` returns, unless it is already running for an equal
    /// query. It goes on when the client leaves, since others may wait for the
    /// same answer.
    pub(crate) fn join<F>(&self, key: Key, work: impl FnOnce() -> F) -> Flight
    where
        F: Future<Output = Result<Answer, ResolveError>> + Send + 'static,
    {
        let result = {
            let mut flights = self.0.lock().unwrap();
            if let Some(result) = flights.get(&key) {
                return Flight::Joined(result.subscribe());
            }
            let result = Arc::new(watch::Sender::new(None));
            flights.insert(key.clone(), result.clone());
            result
        };
        let landing = Landing {
            flights: self.clone(),
            key,
        };
        let work = work();
        Flight::Started(tokio::spawn(async move {
            let answer = work.await;
            drop(landing);
            if result.receiver_count() > 0 {
                result.send_replace(Some(match &answer {
                    Ok(Answer::Upstream(answer)) => Some(Ok(Arc::new(answer.clone()))),
                    Ok(Answer::Policy(_) | Answer::Drop) => None,
                    Err(error) => Some(Err(error.0.clone())),
                }));
            }
            answer
        }))
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.0.lock().unwrap().is_empty()
    }
}

impl Flight {
    /// The answer to `query`, or `None` if it was meant for another client
    /// only, so that it has to be asked again.
    pub(crate) async fn answer(
        self,
        id: &str,
        query: &Message,
    ) -> Option<Result<Answer, ResolveError>> {
        let mut result = match self {
            Self::Started(task) => {
                let failed = |e| Err(ResolveError(format!("{id}: {e}")));
                return Some(task.await.unwrap_or_else(failed));
            }
            Self::Joined(result) => result,
        };
        let shared = result.wait_for(Option::is_some).await.ok()?.clone();
        Some(match shared.flatten()? {
            Ok(answer) => {
                let mut message = answer.message().clone();
                adapt(&mut message, query);
                Ok(Answer::Upstream(UpstreamAnswer::new(message)))
            }
            Err(error) => Err(ResolveError(error)),
        })
    }
}

/// Asks only once for equal queries that arrive while the first one waits.
/// A cache does this anyway.
pub struct RequestDedup {
    id: String,
    next: Arc<dyn Resolver>,
    flights: Flights,
}

impl RequestDedup {
    pub fn new(id: impl Into<String>, next: Arc<dyn Resolver>) -> Self {
        Self {
            id: id.into(),
            next,
            flights: Flights::default(),
        }
    }
}

#[async_trait]
impl Resolver for RequestDedup {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let Some(key) = Key::new(query) else {
            return self.next.resolve(query, client).await;
        };
        let flight = self.flights.join(key, || {
            let (next, query, client) = (self.next.clone(), query.clone(), client.clone());
            async move { next.resolve(&query, &client).await }
        });
        match flight.answer(&self.id, query).await {
            Some(result) => result,
            None => self.next.resolve(query, client).await,
        }
    }
}
