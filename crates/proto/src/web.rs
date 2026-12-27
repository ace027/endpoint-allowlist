//! Which websites people may visit, by the site's name or by what kind of site it
//! is.
//!
//! The most exact rule decides: a rule for `shop.example.com` counts before one for
//! `example.com`, any name counts before a category, and `*` counts last. Between
//! equals, blocking wins.

use std::net::{IpAddr, Ipv6Addr};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Deserializer, Serialize, de::Error};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::policy::Action;

/// For one group.
pub const MAX_RULES: usize = 200;
const MAX_SITES: usize = 2_000;
const MAX_PEOPLE: usize = 500;
const MAX_NOTE: usize = 300;

macro_rules! categories {
    ($($name:ident $text:literal $about:literal,)*) => {
        /// What kind of site it is. Nothing outside this list is ever accepted.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        pub enum Category { $(#[serde(rename = $text)] $name,)* }

        impl Category {
            pub const ALL: &[Self] = &[$(Self::$name,)*];

            pub fn as_str(self) -> &'static str {
                match self { $(Self::$name => $text,)* }
            }

            /// What belongs in it, for people and for whatever does the sorting.
            pub fn about(self) -> &'static str {
                match self { $(Self::$name => $about,)* }
            }
        }
    };
}

categories! {
    Adult "adult" "Nudity, pornography and sexual services",
    Advertising "advertising" "Advertising networks, visitor counting and tracking",
    Ai "ai" "Chatbots and other services built around AI",
    Anonymizers "anonymizers" "VPNs, proxies and other ways around filters",
    Business "business" "Companies, their products and their business services",
    Chat "chat" "Messaging, calls and online meetings",
    Dangerous "dangerous" "Fake sign-in pages and other traps. From downloaded lists, never from AI",
    Dating "dating" "Dating and meeting partners",
    Developer "developer" "Code, packages and documentation for software developers",
    Drugs "drugs" "Alcohol, tobacco, cannabis and other drugs",
    Education "education" "Schools, courses, reference works and research",
    Email "email" "Reading and sending email",
    Entertainment "entertainment" "Celebrities, humor, hobbies and leisure",
    FileSharing "file_sharing" "Cloud storage, file transfer and downloads",
    Finance "finance" "Banks, payments, insurance and investing",
    Gambling "gambling" "Betting, casinos and lotteries",
    Games "games" "Video games and online games",
    Government "government" "Public authorities, courts and the military",
    Health "health" "Medicine, care and wellbeing",
    Infrastructure "infrastructure" "What other sites and programs run on: hosting, delivery networks, updates",
    Jobs "jobs" "Job offers and careers",
    News "news" "News, magazines and weather",
    Politics "politics" "Parties, campaigns, religion and advocacy",
    RemoteAccess "remote_access" "Controlling another computer from afar",
    Search "search" "Search engines and portals",
    Shopping "shopping" "Online shops, auctions and classified ads",
    Social "social" "Social networks, forums and blogs",
    Sports "sports" "Teams, matches and results",
    Travel "travel" "Transport, hotels, maps and restaurants",
    Video "video" "Video, music and live streams",
    Weapons "weapons" "Guns, knives, explosives and violence",
}

impl Category {
    /// Those that sorting can give a site. Whether one is dangerous is not something to
    /// guess from its name.
    pub fn sortable() -> impl Iterator<Item = Self> {
        let all = Self::ALL.iter().copied();
        all.filter(|category| *category != Self::Dangerous)
    }
}

impl std::str::FromStr for Category {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let mut all = Self::ALL.iter().copied();
        all.find(|category| category.as_str() == text)
            .with_context(|| format!("there is no category {text}"))
    }
}

/// Writes a host the one way that everything here uses, or `None` if it is none.
/// Names in other scripts have to come as browsers send them, starting `xn--`.
pub fn host(text: &str) -> Option<String> {
    let bare = text
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'));
    if let Ok(address) = bare.unwrap_or(text).parse::<IpAddr>() {
        return Some(address.to_canonical().to_string());
    }
    let name = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
    let good = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
    };
    // An address in some unusual form would end in a number.
    let last = name.rsplit('.').next()?;
    let numeric = last.starts_with(|first: char| first.is_ascii_digit());
    (name.len() <= 253 && !numeric && name.split('.').all(good)).then_some(name)
}

/// The part of a host that somebody registered, such as `example.co.uk` for
/// `www.example.co.uk`. This is all that is ever sent out for sorting.
///
/// `None` for an address and for names that only work inside a network. What
/// customers of a hosting company picked, as in `name.github.io`, is left out as
/// well, since it can say a lot about who they are.
pub fn site(host: &str) -> Option<&str> {
    if host.parse::<IpAddr>().is_ok() || host.ends_with(".arpa") {
        return None;
    }
    let is_public = |tail: &str| {
        psl::suffix(tail.as_bytes()).is_some_and(|suffix| {
            suffix.typ() == Some(psl::Type::Icann) && suffix.as_bytes() == tail.as_bytes()
        })
    };
    // From long to short: the host, and then what follows each dot.
    let mut longer = None;
    let mut tail = host;
    loop {
        if is_public(tail) {
            return longer;
        }
        longer = Some(tail);
        tail = tail.split_once('.')?.1;
    }
}

/// How a host is written on the list of dangerous ones: the start of its SHA-256. That
/// keeps the list small on every computer.
pub fn mark(host: &str) -> i64 {
    let digest = Sha256::digest(host);
    i64::from_le_bytes(digest[..8].try_into().expect("a SHA-256 has 32 bytes"))
}

/// The names that have to be on the list of dangerous ones for this host to be
/// dangerous: its own, and all those above it down to the registered one.
pub fn covered_by(host: &str) -> impl Iterator<Item = &str> {
    let last = site(host);
    let first = last.map(|_| host);
    std::iter::successors(first, move |name| {
        let above = name.split_once('.')?.1;
        (Some(*name) != last).then_some(above)
    })
}

/// Whether other people's sites are under this name, as with `github.io`. A list that
/// has it by mistake would block them all.
pub fn is_shared(host: &str) -> bool {
    psl::suffix(host.as_bytes()).is_some_and(|suffix| suffix.as_bytes() == host.as_bytes())
}

/// Whether an address belongs to a private network, or to the computer itself.
pub fn is_private(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(v4) => {
            let [first, second, ..] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                // Shared between a provider and its customers.
                || first == 100 && (64..128).contains(&second)
        }
        IpAddr::V6(v6) => {
            v6 == Ipv6Addr::UNSPECIFIED
                || v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

/// Whether a host is one inside a network, going by its name alone.
pub fn is_internal(host: &str) -> bool {
    match host.parse() {
        Ok(address) => is_private(address),
        Err(_) => site(host).is_none(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebRule {
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub action: Action,
    /// Such as `example.com`, which stands for everything under it too, or an
    /// address. `*` stands for all.
    #[serde(default)]
    pub sites: Vec<String>,
    #[serde(default)]
    pub categories: Vec<Category>,
    /// Also sites that have not been sorted into a category. Those inside the
    /// network never count as such.
    #[serde(default)]
    pub unsorted: bool,
    /// The users and groups it is for. Everyone when there are none.
    #[serde(default)]
    pub people: Vec<String>,
    /// Records what it would refuse, and refuses nothing.
    #[serde(default)]
    pub watch: bool,
    /// Blocks without a message to the person. Agents from before there were messages
    /// refuse rules with this or the next one, so both are left out when not used.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quiet: bool,
    /// What the message says about what to do now, instead of the usual text.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// Categories that only a newer version knows. See [`from_newer`].
    #[serde(skip)]
    pub unknown: Vec<String>,
}

/// Reads the web rules of a policy, whose server may know more categories than this
/// computer. To refuse the policy for that would hold back everything else in it as
/// well. So the rule stays without them, and a site in such a category counts as not
/// sorted until this computer is updated.
pub fn from_newer<'de, D: Deserializer<'de>>(input: D) -> Result<Vec<WebRule>, D::Error> {
    let read = |mut rule: Value| {
        let mut unknown = vec![];
        if let Some(Value::Array(categories)) = rule.get_mut("categories") {
            categories.retain(|category| {
                let new = category
                    .as_str()
                    .filter(|text| text.parse::<Category>().is_err());
                unknown.extend(new.map(String::from));
                new.is_none()
            });
        }
        let rule: WebRule = serde_json::from_value(rule).map_err(D::Error::custom)?;
        Ok(WebRule { unknown, ..rule })
    };
    Vec::deserialize(input)?.into_iter().map(read).collect()
}

/// How exact a rule for a category is. `*` comes before it and names come after.
const BY_CATEGORY: usize = 1;

/// What is known about a visit.
#[derive(Clone, Copy, Debug)]
pub struct Visit<'a> {
    /// As [`host`] writes it.
    pub host: &'a str,
    pub category: Option<Category>,
    /// Whether it is on the list of dangerous sites. It has its other category as well,
    /// so that being on the list never opens a site that is blocked anyway.
    pub dangerous: bool,
    /// Whether it is inside the network.
    pub internal: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Verdict<'a> {
    Open,
    /// This rule would refuse it, but only watches.
    Watched(&'a WebRule),
    Refused(&'a WebRule),
}

impl WebRule {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.name.trim().is_empty()
                && self.name.len() <= 100
                && !self.name.chars().any(char::is_control),
            "a web rule needs a name of 1 to 100 characters"
        );
        ensure!(
            self.sites.len() <= MAX_SITES
                && self.people.len() <= MAX_PEOPLE
                && self.categories.len() <= Category::ALL.len(),
            "a list is too long"
        );
        ensure!(
            !self.sites.is_empty()
                || !self.categories.is_empty()
                || !self.unknown.is_empty()
                || self.unsorted,
            "a web rule needs a site or a category"
        );
        for text in &self.sites {
            ensure!(
                text == "*" || host(text).as_ref() == Some(text),
                "{text}: write a site such as example.com, in small letters and without https://"
            );
        }
        for person in &self.people {
            ensure!(
                !person.trim().is_empty()
                    && person.len() <= 500
                    && !person.chars().any(char::is_control),
                "a user or group is empty or too long"
            );
        }
        ensure!(
            self.action == Action::Deny || !self.watch,
            "a rule that allows sites has nothing to watch for"
        );
        ensure!(
            self.action == Action::Deny || !self.quiet && self.note.is_empty(),
            "a rule that allows sites has nothing to tell"
        );
        ensure!(
            self.note.chars().count() <= MAX_NOTE && !self.note.chars().any(char::is_control),
            "the text for people is longer than {MAX_NOTE} characters or has a line break"
        );
        Ok(())
    }

    /// How exactly this rule describes the visit, or `None` if it does not.
    fn fits(&self, visit: &Visit) -> Option<usize> {
        let by_site = self.sites.iter().filter_map(|site| {
            if site == "*" {
                return Some(0);
            }
            let rest = visit.host.strip_suffix(site.as_str())?;
            // An address has nothing under it. Its end never looks like a name.
            (rest.is_empty() || rest.ends_with('.') && site.parse::<IpAddr>().is_err())
                .then(|| 2 + site.len())
        });
        let by_category = match visit.category {
            _ if visit.internal => false,
            _ if self.goes_by_danger(visit) => true,
            Some(category) => self.categories.contains(&category),
            None => self.unsorted,
        };
        by_site.chain(by_category.then_some(BY_CATEGORY)).max()
    }

    fn goes_by_danger(&self, visit: &Visit) -> bool {
        visit.dangerous && self.categories.contains(&Category::Dangerous)
    }

    /// The site's category as far as this rule is concerned.
    pub fn category_of(&self, visit: &Visit) -> Option<Category> {
        if self.goes_by_danger(visit) {
            return Some(Category::Dangerous);
        }
        visit.category
    }

    /// Whether the site's category is why this rule is about the visit.
    pub fn goes_by_category(&self, visit: &Visit) -> bool {
        self.fits(visit) == Some(BY_CATEGORY)
    }

    /// Whether the rule says anything about such a visit, whoever makes it.
    pub fn is_about(&self, visit: &Visit) -> bool {
        self.fits(visit).is_some()
    }

    /// `is` tells whether the visitor is a certain person or in a certain group,
    /// with `None` for no telling. What cannot be told never opens a site.
    fn is_for(&self, is: &impl Fn(&str) -> Option<bool>) -> bool {
        let unsure = self.action == Action::Deny;
        self.people.is_empty() || self.people.iter().any(|who| is(who).unwrap_or(unsure))
    }
}

/// What the rules say about a visit.
pub fn judge<'a>(
    rules: &'a [WebRule],
    visit: &Visit,
    is: impl Fn(&str) -> Option<bool>,
) -> Verdict<'a> {
    let decides = |watching: bool| {
        rules
            .iter()
            .filter(|rule| watching || !rule.watch)
            .filter(|rule| rule.is_for(&is))
            .filter_map(|rule| Some((rule.fits(visit)?, rule.action == Action::Deny, rule)))
            .max_by_key(|(exact, denies, _)| (*exact, *denies))
            .filter(|(_, denies, _)| *denies)
            .map(|(_, _, rule)| rule)
    };
    // A rule that only watches must not keep another from refusing.
    match (decides(false), decides(true)) {
        (Some(rule), _) => Verdict::Refused(rule),
        (None, Some(rule)) => Verdict::Watched(rule),
        (None, None) => Verdict::Open,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rule(id: &str, value: serde_json::Value) -> WebRule {
        let mut whole = json!({"id": id, "name": "r", "action": "deny"});
        whole
            .as_object_mut()
            .unwrap()
            .extend(value.as_object().unwrap().clone());
        serde_json::from_value(whole).unwrap()
    }

    fn visit(host: &str, category: Option<Category>) -> Visit<'_> {
        Visit {
            host,
            category,
            dangerous: false,
            internal: is_internal(host),
        }
    }

    #[test]
    fn hosts_have_one_form() {
        for (text, wanted) in [
            ("WWW.Example.com.", Some("www.example.com")),
            ("intranet", Some("intranet")),
            ("xn--bcher-kva.example", Some("xn--bcher-kva.example")),
            ("[2001:DB8::1]", Some("2001:db8::1")),
            ("::ffff:10.1.2.3", Some("10.1.2.3")),
            ("10.1", None),
            ("0x7f.0x1", None),
            ("bücher.example", None),
            ("a..b", None),
            ("a b.com", None),
            ("https://a.com", None),
            ("a.com:443", None),
            ("", None),
        ] {
            assert_eq!(host(text).as_deref(), wanted, "{text}");
        }
    }

    #[test]
    fn dangerous_sites() {
        let names = |host| covered_by(host).collect::<Vec<_>>();
        assert_eq!(names("a.b.co.uk"), ["a.b.co.uk", "b.co.uk"]);
        assert_eq!(names("b.co.uk"), ["b.co.uk"]);
        assert_eq!(names("x.github.io"), ["x.github.io", "github.io"]);
        assert!(names("intranet").is_empty() && names("8.8.8.8").is_empty());
        assert!(is_shared("github.io") && is_shared("com") && !is_shared("x.github.io"));

        let on_list = |host| Visit {
            dangerous: true,
            ..visit(host, Some(Category::Games))
        };
        let refused = |rules: &[WebRule], visit: &Visit| {
            matches!(judge(rules, visit, |_| None), Verdict::Refused(_))
        };
        let dangerous = rule("d", json!({"categories": ["dangerous"]}));
        let games = rule("g", json!({"categories": ["games"]}));
        let play = rule("p", json!({"categories": ["games"], "action": "allow"}));
        let site = rule("s", json!({"sites": ["a.com"], "action": "allow"}));
        let rules = [dangerous.clone()];
        assert!(refused(&rules, &on_list("a.com")));
        assert!(!refused(&rules, &visit("a.com", Some(Category::Games))));
        assert!(!refused(&rules, &on_list("intranet")));
        assert_eq!(
            dangerous.category_of(&on_list("a.com")),
            Some(Category::Dangerous)
        );
        // Being on the list takes nothing away from the other category.
        assert!(refused(std::slice::from_ref(&games), &on_list("a.com")));
        assert_eq!(games.category_of(&on_list("a.com")), Some(Category::Games));
        // A category that is allowed does not open it, but an admin's word does.
        assert!(refused(&[dangerous.clone(), play], &on_list("a.com")));
        assert!(!refused(&[dangerous, site], &on_list("a.com")));
        assert!(!Category::sortable().any(|one| one == Category::Dangerous));
    }

    #[test]
    fn only_registered_names_are_sites() {
        for (host, wanted) in [
            ("www.example.co.uk", Some("example.co.uk")),
            ("example.com", Some("example.com")),
            ("payroll.north.github.io", Some("github.io")),
            ("north-backup.s3.amazonaws.com", Some("amazonaws.com")),
            ("com", None),
            ("intranet", None),
            ("mail.north.local", None),
            ("mail.north.lan", None),
            ("mail.north.corp", None),
            ("mail.north.internal", None),
            ("mail.north.test", None),
            ("router.home.arpa", None),
            ("1.0.10.in-addr.arpa", None),
            ("8.8.8.8", None),
            ("2001:db8::1", None),
        ] {
            assert_eq!(site(host), wanted, "{host}");
        }
        assert!(is_internal("mail.north.local") && is_internal("10.1.2.3"));
        assert!(is_internal("100.64.0.1") && is_internal("fd00::1") && is_internal("fe80::1"));
        assert!(!is_internal("8.8.8.8") && !is_internal("a.example.com"));
    }

    #[test]
    fn categories_are_a_fixed_list() {
        for category in Category::ALL {
            assert_eq!(category.as_str().parse::<Category>().unwrap(), *category);
            assert_eq!(json!(category), category.as_str());
        }
        assert!("Adult".parse::<Category>().is_err());
        assert!("harmless".parse::<Category>().is_err());
    }

    #[test]
    fn rules_that_make_no_sense() {
        for (value, good) in [
            (json!({}), false),
            (json!({"unsorted": true}), true),
            (json!({"categories": ["games"]}), true),
            (json!({"sites": ["example.com", "*", "8.8.8.8"]}), true),
            (json!({"sites": ["Example.com"]}), false),
            (json!({"sites": ["*.example.com"]}), false),
            (json!({"sites": ["example.com/a"]}), false),
            (json!({"sites": ["a.com"], "people": [" "]}), false),
            (json!({"sites": ["a.com"], "action": "allow"}), true),
            (
                json!({"sites": ["a.com"], "action": "allow", "watch": true}),
                false,
            ),
        ] {
            assert_eq!(rule("r", value.clone()).validate().is_ok(), good, "{value}");
        }
    }

    #[test]
    fn the_most_exact_rule_decides() {
        let rules = [
            rule("games", json!({"categories": ["games", "gambling"]})),
            rule(
                "chess",
                json!({"action": "allow", "sites": ["chess.example.com"]}),
            ),
            rule("example", json!({"sites": ["example.com"]})),
            rule("work", json!({"action": "allow", "categories": ["games"]})),
        ];
        let refused = |host, category| match judge(&rules, &visit(host, category), |_| None) {
            Verdict::Refused(rule) => Some(rule.id.as_str()),
            _ => None,
        };
        assert_eq!(refused("a.com", Some(Category::Games)), Some("games"));
        assert_eq!(refused("a.com", Some(Category::News)), None);
        assert_eq!(refused("a.com", None), None, "unsorted sites stay open");
        assert_eq!(refused("example.com", None), Some("example"));
        assert_eq!(refused("www.example.com", None), Some("example"));
        assert_eq!(refused("badexample.com", None), None);
        // What an admin wrote about a site wins over any category.
        let games = Some(Category::Games);
        assert_eq!(refused("chess.example.com", games), None);
        assert_eq!(refused("a.chess.example.com", games), None);
    }

    #[test]
    fn all_but_a_few() {
        let rules = [
            rule("all", json!({"sites": ["*"]})),
            rule(
                "some",
                json!({"action": "allow", "sites": ["a.com", "10.1.2.3"], "categories": ["health"]}),
            ),
        ];
        let open =
            |host, category| judge(&rules, &visit(host, category), |_| None) == Verdict::Open;
        assert!(open("www.a.com", None) && open("10.1.2.3", None));
        assert!(open("b.com", Some(Category::Health)));
        assert!(!open("b.com", None) && !open("110.1.2.3", None) && !open("intranet", None));
    }

    #[test]
    fn unsorted_is_never_the_own_network() {
        let rules = [rule("new", json!({"unsorted": true}))];
        let open = |host| judge(&rules, &visit(host, None), |_| None) == Verdict::Open;
        assert!(!open("new.example.com") && !open("8.8.8.8"));
        assert!(open("intranet") && open("files.north.local") && open("10.1.2.3"));
        // A public name for something inside.
        let mut inside = visit("files.example.com", None);
        inside.internal = true;
        assert_eq!(judge(&rules, &inside, |_| None), Verdict::Open);
    }

    #[test]
    fn who_it_is_for() {
        let who = |name: &str| match name {
            "Ann" => Some(true),
            "Unknown" => None,
            _ => Some(false),
        };
        let refused = |rules: &[WebRule]| {
            matches!(
                judge(rules, &visit("a.com", None), who),
                Verdict::Refused(_)
            )
        };
        let deny = |person: &str| rule("d", json!({"sites": ["a.com"], "people": [person]}));
        assert!(refused(&[deny("Ann")]) && refused(&[deny("Unknown")]));
        assert!(!refused(&[deny("Bob")]));
        let allow = |person: &str| {
            let some = json!({"action": "allow", "sites": ["www.a.com"], "people": [person]});
            [rule("a", some), rule("d", json!({"sites": ["a.com"]}))]
        };
        let open = |person| judge(&allow(person), &visit("www.a.com", None), who) == Verdict::Open;
        assert!(open("Ann") && !open("Unknown") && !open("Bob"));
    }

    #[test]
    fn a_watching_rule_hides_nothing() {
        let watching = rule("watching", json!({"sites": ["www.a.com"], "watch": true}));
        let refusing = rule("refusing", json!({"sites": ["a.com"]}));
        let visit = visit("www.a.com", None);
        let both = [watching.clone(), refusing.clone()];
        assert_eq!(judge(&both, &visit, |_| None), Verdict::Refused(&refusing));
        let one = [watching.clone()];
        assert_eq!(judge(&one, &visit, |_| None), Verdict::Watched(&watching));
    }

    #[test]
    fn a_newer_server_knows_more_categories() {
        #[derive(Deserialize)]
        struct Policy {
            #[serde(deserialize_with = "from_newer")]
            web: Vec<WebRule>,
        }
        let read = |rules: Value| serde_json::from_value::<Policy>(json!({ "web": rules }));
        let rules = json!([
            {"name": "both", "action": "deny", "categories": ["quantum", "games"]},
            {"name": "new", "action": "deny", "categories": ["quantum"]},
            {"name": "open", "action": "allow", "categories": ["quantum"]},
            {"name": "old", "action": "deny", "categories": ["news"]},
        ]);
        let rules = read(rules).unwrap().web;
        assert_eq!(rules.len(), 4);
        assert!(rules.iter().all(|rule| rule.validate().is_ok()));
        assert_eq!(rules[0].categories, [Category::Games]);
        assert_eq!(rules[0].unknown, ["quantum"]);
        assert!(rules[3].unknown.is_empty());
        let refused = |category| {
            matches!(
                judge(&rules, &visit("a.com", category), |_| None),
                Verdict::Refused(_)
            )
        };
        assert!(refused(Some(Category::Games)) && refused(Some(Category::News)));
        assert!(!refused(None) && !refused(Some(Category::Video)));
        // Anything else that is wrong still counts.
        for wrong in [
            json!([{"name": "a", "action": "maybe", "categories": ["quantum"]}]),
            json!([{"name": "a", "action": "deny", "categories": [1]}]),
            json!([{"name": "a", "action": "deny", "unknown": ["quantum"]}]),
        ] {
            assert!(read(wrong).is_err());
        }
        // An admin cannot write such a rule.
        let rule = json!({"name": "a", "action": "deny", "categories": ["quantum"]});
        assert!(serde_json::from_value::<WebRule>(rule).is_err());
    }
}
