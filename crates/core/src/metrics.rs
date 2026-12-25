//! Counters under the names that RouteDNS publishes, so that the existing
//! exporter, dashboards and alerts keep working.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use serde_json::{Map, Value};

#[derive(Debug, Clone, Default)]
pub struct Counter(Arc<AtomicI64>);

impl Counter {
    pub fn inc(&self) {
        self.add(1);
    }

    pub fn add(&self, count: u64) {
        self.0.fetch_add(count as _, Ordering::Relaxed);
    }

    pub fn set(&self, value: i64) {
        self.0.store(value, Ordering::Relaxed);
    }

    pub fn raise_to(&self, value: i64) {
        self.0.fetch_max(value, Ordering::Relaxed);
    }

    pub fn get(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Counters that differ in one label, such as the response code.
#[derive(Debug, Clone, Default)]
pub struct CounterMap(Arc<RwLock<HashMap<String, Counter>>>);

impl CounterMap {
    pub fn inc(&self, label: &str) {
        if let Some(counter) = self.0.read().unwrap().get(label) {
            counter.inc();
            return;
        }
        let mut counters = self.0.write().unwrap();
        counters.entry(label.to_owned()).or_default().inc();
    }

    pub fn set(&self, label: &str, value: i64) {
        let mut counters = self.0.write().unwrap();
        counters.entry(label.to_owned()).or_default().set(value);
    }

    pub fn get(&self, label: &str) -> i64 {
        self.0.read().unwrap().get(label).map_or(0, Counter::get)
    }
}

#[derive(Debug, Clone)]
enum Var {
    Counter(Counter),
    Map(CounterMap),
}

/// All metrics of one server. Asking for the same name twice gives the same
/// counter.
#[derive(Debug, Default)]
pub struct Metrics(Mutex<BTreeMap<String, Var>>);

impl Metrics {
    /// The counter `routedns.<name>`.
    pub fn counter(&self, name: &str) -> Counter {
        let mut vars = self.0.lock().unwrap();
        let var = vars
            .entry(format!("routedns.{name}"))
            .or_insert_with(|| Var::Counter(Counter::default()));
        match var {
            Var::Counter(counter) => counter.clone(),
            Var::Map(_) => panic!("metric {name} is a map"),
        }
    }

    /// The labelled counters `routedns.<name>`.
    pub fn map(&self, name: &str) -> CounterMap {
        let mut vars = self.0.lock().unwrap();
        let var = vars
            .entry(format!("routedns.{name}"))
            .or_insert_with(|| Var::Map(CounterMap::default()));
        match var {
            Var::Map(map) => map.clone(),
            Var::Counter(_) => panic!("metric {name} is not a map"),
        }
    }

    /// The format of Go's `expvar`, which the exporter reads.
    pub fn to_json(&self) -> Value {
        let vars = self.0.lock().unwrap();
        let entries = vars.iter().map(|(name, var)| {
            let value = match var {
                Var::Counter(counter) => counter.get().into(),
                Var::Map(map) => {
                    let counters = map.0.read().unwrap();
                    let counters = counters.iter().map(|(k, v)| (k.clone(), v.get().into()));
                    Value::Object(counters.collect())
                }
            };
            (name.clone(), value)
        });
        Value::Object(entries.collect::<Map<_, _>>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publishes_expvar_format() {
        let metrics = Metrics::default();
        metrics.counter("cache.a.hit").inc();
        metrics.counter("cache.a.hit").inc();
        metrics.map("listener.l.response").inc("NOERROR");
        assert_eq!(
            metrics.to_json().to_string(),
            r#"{"routedns.cache.a.hit":2,"routedns.listener.l.response":{"NOERROR":1}}"#
        );
    }
}
