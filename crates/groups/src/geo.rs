//! Databases that tell where an address is, in the format of MaxMind.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::SystemTime;

use anyhow::{Context, bail};
use maxminddb::Reader;
use serde::Deserialize;
use tracing::debug;

/// How many networks to look at to find out what a database is about.
const SAMPLE: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// GeoName IDs of the continent, country, city and subdivisions.
    Location,
    /// The number of the autonomous system.
    Asn,
}

type Database = Reader<Vec<u8>>;

/// A version of a file. They can have more than 100 MB, so lists share them.
struct Open {
    path: PathBuf,
    modified: SystemTime,
    size: u64,
    database: Weak<Database>,
}

static OPEN: Mutex<Vec<Open>> = Mutex::new(Vec::new());

#[derive(Deserialize)]
struct Location {
    continent: Option<Place>,
    country: Option<Place>,
    city: Option<Place>,
    #[serde(default)]
    subdivisions: Vec<Place>,
}

#[derive(Deserialize)]
struct Place {
    geoname_id: Option<u32>,
}

#[derive(Deserialize)]
struct System {
    autonomous_system_number: Option<u32>,
}

#[derive(Debug)]
pub struct Geo {
    kind: Kind,
    database: Arc<Database>,
}

impl Geo {
    pub fn open(kind: Kind, path: &Path) -> anyhow::Result<Self> {
        let context = || format!("database {}", path.display());
        let database = open(path).with_context(context)?;
        let geo = Self { kind, database };
        if !geo.is_suitable().with_context(context)? {
            let missing = match kind {
                Kind::Location => "locations",
                Kind::Asn => "numbers of autonomous systems",
            };
            bail!("{} has no {missing}", context());
        }
        Ok(geo)
    }

    /// Otherwise no rule would ever match.
    fn is_suitable(&self) -> anyhow::Result<bool> {
        for result in self.database.networks(Default::default())?.take(SAMPLE) {
            if !self.decode(&result?)?.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// What this address belongs to, from the largest to the smallest.
    pub fn ids(&self, address: IpAddr) -> Vec<u32> {
        let result = self.database.lookup(address);
        let ids = result.and_then(|result| self.decode(&result));
        ids.unwrap_or_else(|error| {
            // Such as an IPv6 address with a database for IPv4.
            debug!(%address, "no location: {error}");
            Vec::new()
        })
    }

    fn decode(
        &self,
        result: &maxminddb::LookupResult<'_, Vec<u8>>,
    ) -> Result<Vec<u32>, maxminddb::MaxMindDbError> {
        Ok(match self.kind {
            Kind::Location => {
                let Some(location) = result.decode::<Location>()? else {
                    return Ok(Vec::new());
                };
                let places = [location.continent, location.country];
                let places = places.into_iter().flatten().chain(location.subdivisions);
                let places = places.chain(location.city);
                places.filter_map(|place| place.geoname_id).collect()
            }
            Kind::Asn => {
                let system = result.decode::<System>()?;
                let number = system.and_then(|system| system.autonomous_system_number);
                number.into_iter().collect()
            }
        })
    }
}

fn open(path: &Path) -> anyhow::Result<Arc<Database>> {
    let metadata = std::fs::metadata(path)?;
    let (modified, size) = (metadata.modified()?, metadata.len());
    // Also keeps others from reading the same file meanwhile.
    let mut open = OPEN.lock().unwrap();
    open.retain(|open| open.database.strong_count() > 0);
    let same = open
        .iter()
        .find(|open| open.path == path && open.modified == modified && open.size == size);
    if let Some(database) = same.and_then(|open| open.database.upgrade()) {
        return Ok(database);
    }
    let database = Arc::new(Reader::from_source(std::fs::read(path)?)?);
    open.push(Open {
        path: path.to_owned(),
        modified,
        size,
        database: Arc::downgrade(&database),
    });
    Ok(database)
}

#[cfg(test)]
pub(crate) fn test_database(kind: Kind) -> PathBuf {
    let name = match kind {
        Kind::Location => "GeoLite2-City-Test.mmdb",
        Kind::Asn => "GeoLite2-ASN-Test.mmdb",
    };
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_only_suitable_databases() {
        let location = test_database(Kind::Location);
        let asn = test_database(Kind::Asn);
        let error = |kind, path: &Path| format!("{:#}", Geo::open(kind, path).unwrap_err());
        assert!(error(Kind::Asn, &location).ends_with("has no numbers of autonomous systems"));
        assert!(error(Kind::Location, &asn).ends_with("has no locations"));
        assert!(error(Kind::Asn, Path::new("/missing")).contains("/missing"));
        let no_database = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        assert!(Geo::open(Kind::Asn, &no_database).is_err());

        let first = Geo::open(Kind::Asn, &asn).unwrap();
        let second = Geo::open(Kind::Asn, &asn).unwrap();
        assert!(Arc::ptr_eq(&first.database, &second.database));
    }
}
