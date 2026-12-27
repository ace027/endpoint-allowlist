//! Tells people why a website does not open. Their browser only says that the
//! connection was reset.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use proto::web::{self, Category, Visit, WebRule};

/// How long to stay silent about a site after a message. Browsers try again and again,
/// and one page can ask for the same site many times.
const SILENCE: Duration = Duration::from_secs(600);

/// What to tell about a blocked site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub host: String,
    /// What the site counts as, if that is why.
    category: Option<Category>,
    note: String,
}

impl Notice {
    /// `None` if this rule blocks without a word.
    pub fn new(rule: &WebRule, visit: &Visit) -> Option<Self> {
        let category = rule
            .category_of(visit)
            .filter(|_| rule.goes_by_category(visit));
        // Nobody opens these. Other pages bring them along.
        let unasked = matches!(
            category,
            Some(Category::Advertising | Category::Infrastructure)
        );
        (!rule.quiet && !unasked).then(|| Self {
            host: visit.host.into(),
            category,
            note: rule.note.clone(),
        })
    }

    pub fn title(&self) -> String {
        format!("Website blocked: {}", self.host)
    }

    pub fn text(&self, program: &str) -> String {
        let why = match self.category {
            Some(Category::Dangerous) => " It is on a list of dangerous sites, such as fake \
                 sign-in pages. If you typed a password there, tell your IT support now."
                .into(),
            Some(category) => format!(" It counts as: {}.", category.as_str().replace('_', " ")),
            None => String::new(),
        };
        let program = program.rsplit('\\').next().unwrap_or(program);
        let note = match self.note.trim() {
            "" => "If you need it for your work, ask your IT support.",
            note => note,
        };
        format!(
            "Your organization does not allow {} on this computer.{why}\n\n{note}\n\n\
             Asked for by: {program}",
            self.host
        )
    }
}

/// Which messages people have seen, so that they do not get too many. Each session is
/// one person at a screen.
#[derive(Default)]
pub struct Seen {
    /// When each site was last the subject.
    sites: HashMap<(u32, String), Instant>,
    /// Sessions with a message on the screen now.
    showing: Vec<u32>,
}

impl Seen {
    /// Whether to show a message now. After a yes, `closed` has to follow.
    pub fn may_show(&mut self, session: u32, host: &str, now: Instant) -> bool {
        self.sites
            .retain(|_, shown| now.duration_since(*shown) < SILENCE);
        // Pages use many names under one site.
        let key = (session, web::site(host).unwrap_or(host).to_owned());
        if self.showing.contains(&session) || self.sites.contains_key(&key) {
            return false;
        }
        self.sites.insert(key, now);
        self.showing.push(session);
        true
    }

    pub fn closed(&mut self, session: u32) {
        self.showing.retain(|showing| *showing != session);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn notice(rule: serde_json::Value, category: Option<Category>) -> Option<Notice> {
        let mut all = json!({"name": "Secret name", "action": "deny"});
        all.as_object_mut()
            .unwrap()
            .extend(rule.as_object().unwrap().clone());
        let visit = Visit {
            host: "www.a.com",
            category,
            dangerous: false,
            internal: false,
        };
        Notice::new(&serde_json::from_value(all).unwrap(), &visit)
    }

    #[test]
    fn says_why() {
        let sharing = Some(Category::FileSharing);
        let by_category = notice(json!({"categories": ["file_sharing"]}), sharing).unwrap();
        assert_eq!(by_category.title(), "Website blocked: www.a.com");
        assert_eq!(
            by_category.text(r"C:\Program Files\b.exe"),
            "Your organization does not allow www.a.com on this computer. It counts as: \
             file sharing.\n\nIf you need it for your work, ask your IT support.\n\n\
             Asked for by: b.exe"
        );
        // The category is not why, so it is not mentioned.
        let by_name = json!({"sites": ["a.com"], "categories": ["file_sharing"], "note": "Use B."});
        let text = notice(by_name, sharing).unwrap().text("b.exe");
        assert!(text.contains("\n\nUse B.\n\n") && !text.contains("sharing"));
        assert!(!text.contains("Secret"));
        assert_eq!(notice(json!({"sites": ["*"], "quiet": true}), None), None);
        let ads = Some(Category::Advertising);
        assert_eq!(notice(json!({"categories": ["advertising"]}), ads), None);
        assert!(notice(json!({"sites": ["a.com"]}), ads).is_some());
    }

    #[test]
    fn not_too_many() {
        let mut seen = Seen::default();
        let start = Instant::now();
        assert!(seen.may_show(1, "www.a.com", start));
        assert!(!seen.may_show(1, "b.com", start), "one at a time");
        assert!(seen.may_show(2, "a.com", start), "somebody else");
        seen.closed(1);
        assert!(!seen.may_show(1, "img.a.com", start), "the same site");
        assert!(seen.may_show(1, "b.com", start));
        seen.closed(1);
        assert!(seen.may_show(1, "a.com", start + SILENCE));
        assert_eq!(seen.sites.len(), 1);
    }
}
