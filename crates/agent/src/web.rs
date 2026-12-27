//! Puts visits to websites through the web rules, and remembers what kind of site
//! each one is.

use std::{collections::BTreeMap, net::IpAddr, path::Path};

use anyhow::Result;
use chrono::{DateTime, TimeDelta, Utc};
use proto::{
    policy::Mode,
    web::{self, Category, Verdict, Visit},
    wire::{MAX_SITES, SiteVisits, SortedSite, WebEvent},
};
use serde::{Deserialize, Serialize};

use crate::{
    dangers::Dangers,
    judge::Judge,
    notice::Notice,
    state::{read_json, write_json},
};

pub const FILE: &str = "sites.json";
/// The server forgets sites after as long.
const KEEP: TimeDelta = TimeDelta::days(30);
/// More than anybody visits, but not enough to fill a disk.
const MAX_KNOWN: usize = 20_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Known {
    category: Option<Category>,
    asked: Option<DateTime<Utc>>,
    /// How many answers in a row had no category.
    tries: u32,
    seen: DateTime<Utc>,
}

impl Known {
    fn is_due(&self, now: DateTime<Utc>) -> bool {
        let Some(asked) = self.asked else {
            return true;
        };
        let day = TimeDelta::days(1);
        let wait = match self.category {
            Some(_) => day,
            // Sorting takes a few minutes, or for ever if nobody can tell.
            None => day.min(TimeDelta::minutes(5) * (1 << self.tries.min(10))),
        };
        // The clock may have been set back.
        asked > now || now - asked >= wait
    }
}

/// What this computer knows about the sites it visits.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Sites(BTreeMap<String, Known>);

impl Sites {
    pub fn load(dir: &Path) -> Result<Self> {
        Ok(read_json(&dir.join(FILE))?.unwrap_or_default())
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        write_json(&dir.join(FILE), self)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn category(&self, site: &str) -> Option<Category> {
        self.0.get(site)?.category
    }

    /// Takes in what was visited, and leaves out what nobody visits any more.
    /// Nothing inside the network gets in, so the server is never asked about it.
    pub fn note(&mut self, visited: &[SiteVisits], now: DateTime<Utc>) {
        self.0.retain(|_, known| now - known.seen < KEEP);
        for visits in visited.iter().filter(|visits| !visits.internal) {
            // An address cannot be sorted.
            if web::site(&visits.site) != Some(&visits.site) {
                continue;
            }
            if let Some(known) = self.0.get_mut(&visits.site) {
                known.seen = now;
            } else if self.0.len() < MAX_KNOWN {
                let known = Known {
                    category: None,
                    asked: None,
                    tries: 0,
                    seen: now,
                };
                self.0.insert(visits.site.clone(), known);
            }
        }
    }

    /// The sites to ask the server about now. New ones come first.
    pub fn due(&self, now: DateTime<Utc>) -> Vec<String> {
        let due = self.0.iter().filter(|(_, known)| known.is_due(now));
        let mut due: Vec<_> = due.map(|(site, known)| (known.asked, site)).collect();
        due.sort();
        let due = due.into_iter().take(MAX_SITES);
        due.map(|(_, site)| site.clone()).collect()
    }

    pub fn learn(&mut self, asked: &[String], answers: &[SortedSite], now: DateTime<Utc>) {
        let answers: BTreeMap<_, _> = answers
            .iter()
            .map(|answer| (&answer.site, answer.category))
            .collect();
        for site in asked {
            if let Some(known) = self.0.get_mut(site) {
                known.category = answers.get(site).copied();
                known.asked = Some(now);
                known.tries = match known.category {
                    Some(_) => 0,
                    None => known.tries.saturating_add(1),
                };
            }
        }
    }
}

/// Somebody who asks for a website, through some program.
pub struct Visitor {
    pub program: String,
    /// The user's name, or the SID again if there is no name.
    pub person: String,
    pub sid: String,
}

/// Where a visit goes.
pub struct Place {
    /// As `web::host` writes it.
    pub host: String,
    pub port: u16,
    /// Where the host's name leads, if that is known.
    pub address: Option<IpAddr>,
}

/// What comes of a visit.
pub struct Outcome {
    pub open: bool,
    /// What to tell the person, if the site is blocked.
    pub notice: Option<Notice>,
    visits: SiteVisits,
    event: Option<WebEvent>,
}

impl Outcome {
    /// What to report. The visitor only counts if a rule was against the visit.
    pub fn by(self, visitor: impl FnOnce() -> Visitor) -> (SiteVisits, Option<WebEvent>) {
        let event = self.event.map(|event| {
            let Visitor {
                program,
                person,
                sid,
            } = visitor();
            WebEvent {
                program,
                person,
                sid,
                ..event
            }
        });
        (self.visits, event)
    }
}

impl Judge {
    /// Decides about a visit. `None` without web rules, because then nobody's visits
    /// are looked at, and for the server that the rules come from, so that a bad rule
    /// can always be put right. Nothing is refused unless rules `may_refuse` now.
    pub fn visit(
        &self,
        sites: &Sites,
        dangers: &Dangers,
        place: &Place,
        may_refuse: bool,
        is: impl Fn(&str) -> Option<bool>,
    ) -> Option<Outcome> {
        let rules = &self.policy.as_ref()?.web;
        let host = place.host.as_str();
        let own = self.server.as_ref();
        if rules.is_empty() || own.is_some_and(|own| (host, place.port) == (&own.0, own.1)) {
            return None;
        }
        let internal = web::is_internal(host) || place.address.is_some_and(web::is_private);
        let site = web::site(host).filter(|_| !internal);
        let category = site.and_then(|site| sites.category(site));
        let visit = Visit {
            host,
            category,
            dangerous: dangers.has(host),
            internal,
        };
        let now = Utc::now();
        let (open, rule) = match web::judge(rules, &visit, is) {
            Verdict::Open => (true, None),
            Verdict::Watched(rule) => (true, Some(rule)),
            Verdict::Refused(rule) => {
                let refused = may_refuse && self.mode == Mode::Enforce;
                (!refused, Some(rule))
            }
        };
        let notice = rule
            .filter(|_| !open)
            .and_then(|rule| Notice::new(rule, &visit));
        let event = rule.map(|rule| WebEvent {
            rule_id: rule.id.clone(),
            outcome: if open {
                self.mode.min(Mode::Audit).into()
            } else {
                Mode::Enforce.into()
            },
            host: host.into(),
            category: rule.category_of(&visit),
            program: String::new(),
            person: String::new(),
            sid: String::new(),
            count: 1,
            first_seen: now,
            last_seen: now,
        });
        Some(Outcome {
            open,
            notice,
            visits: SiteVisits {
                site: site.unwrap_or(host).into(),
                internal,
                count: 1,
                first_seen: now,
                last_seen: now,
            },
            event,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn visits(site: &str, internal: bool) -> SiteVisits {
        SiteVisits {
            site: site.into(),
            internal,
            count: 1,
            first_seen: Utc::now(),
            last_seen: Utc::now(),
        }
    }

    #[test]
    fn asks_only_about_public_sites() {
        let now = Utc::now();
        let mut sites = Sites::default();
        sites.note(
            &[
                visits("b.com", false),
                visits("a.com", false),
                visits("files.north.com", true),
                visits("intranet", false),
                visits("8.8.8.8", false),
            ],
            now,
        );
        assert_eq!(sites.due(now), ["a.com", "b.com"]);
    }

    #[test]
    fn asks_again_after_a_while() {
        let start = Utc::now();
        let after = |minutes| start + TimeDelta::minutes(minutes);
        let mut sites = Sites::default();
        sites.note(&[visits("a.com", false), visits("b.com", false)], start);
        let asked = sites.due(start);
        let sorted = SortedSite {
            site: "a.com".into(),
            category: Category::News,
        };
        sites.learn(&asked, std::slice::from_ref(&sorted), start);
        assert_eq!(sites.category("a.com"), Some(Category::News));
        assert_eq!(sites.category("b.com"), None);
        assert!(sites.due(after(9)).is_empty());
        assert_eq!(sites.due(after(10)), ["b.com"]);
        // Each time it waits longer, up to a day.
        for _ in 0..40 {
            sites.learn(&["b.com".into()], &[], after(10));
        }
        assert!(sites.due(after(60)).is_empty());
        assert_eq!(sites.due(after(10 + 24 * 60)), ["a.com", "b.com"]);
        assert_eq!(sites.due(after(-1)), ["a.com", "b.com"], "clock set back");
        sites.note(&[visits("b.com", false)], after(29 * 24 * 60));
        sites.note(&[], after(30 * 24 * 60));
        assert_eq!(sites.0.keys().collect::<Vec<_>>(), ["b.com"]);
    }
}
