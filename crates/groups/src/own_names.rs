//! Names that someone has blocked or allowed by hand.

use std::collections::HashMap;
use std::sync::RwLock;

use crate::rules::lookup_form;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Block,
    Allow,
}

/// Each name stands for all below it as well. They come before all lists.
#[derive(Default)]
pub struct OwnNames(RwLock<HashMap<Box<str>, Action>>);

impl OwnNames {
    /// The names are in lower case, without a dot at the end.
    pub fn replace(&self, names: impl IntoIterator<Item = (Box<str>, Action)>) {
        *self.0.write().unwrap() = names.into_iter().collect();
    }

    /// The entry for this name. The one furthest up counts, so that none below
    /// it can make an exception.
    pub fn find(&self, name: &str) -> Option<(String, Action)> {
        let names = self.0.read().unwrap();
        if names.is_empty() {
            return None;
        }
        let name = lookup_form(name);
        let below_dots = name.rmatch_indices('.').map(|(dot, _)| &name[dot + 1..]);
        let mut parents = below_dots.chain([name.as_str()]);
        parents.find_map(|parent| Some((parent.to_owned(), *names.get(parent)?)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_below_makes_an_exception() {
        let names = OwnNames::default();
        assert_eq!(names.find("a.example."), None);
        let entries = [
            ("example.com", Action::Block),
            ("hell.example.com", Action::Allow),
            ("deep.hell.example.org", Action::Allow),
        ];
        names.replace(entries.map(|(name, action)| (name.into(), action)));
        for (name, expected) in [
            ("example.com.", Some(("example.com", Action::Block))),
            ("a.b.EXAMPLE.Com.", Some(("example.com", Action::Block))),
            ("hell.example.com", Some(("example.com", Action::Block))),
            ("x.hell.example.com.", Some(("example.com", Action::Block))),
            (
                "x.y.deep.hell.example.org.",
                Some(("deep.hell.example.org", Action::Allow)),
            ),
            ("hell.example.org.", None),
            ("notexample.com.", None),
            ("example.com.evil.test.", None),
            ("com.", None),
            (".", None),
        ] {
            let found = names.find(name);
            let found = found
                .as_ref()
                .map(|(name, action)| (name.as_str(), *action));
            assert_eq!(found, expected, "{name}");
        }
    }
}
