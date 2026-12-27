//! Judges visits to websites, which the driver holds back until then.

use std::sync::{Arc, Mutex, PoisonError, RwLock};

use driver_abi::{FLAG_LAST, FLAG_PACKETS, MAX_VISIT_BYTES, VISIT_MORE};
use proto::web::WebRule;

use super::{
    driver::{About, Driver, Question},
    notice,
    people::{self, Accounts},
};
use crate::{
    dangers::Dangers,
    first::{self, First},
    judge::Judge,
    notice::Seen,
    quic,
    run::{Shared, lock, log},
    web::{Place, Sites, Visitor},
};

fn rules(judge: &Judge) -> &[WebRule] {
    judge.policy.as_ref().map_or(&[], |policy| &policy.web)
}

#[derive(Default)]
pub struct Web {
    /// As of the last check-in.
    sites: RwLock<Arc<Sites>>,
    dangers: RwLock<Arc<Dangers>>,
    accounts: Accounts,
    /// The messages that people got.
    seen: Arc<Mutex<Seen>>,
}

impl Web {
    pub fn learn(&self, sites: Sites) {
        *self.sites.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(sites);
    }

    pub fn learn_dangers(&self, dangers: Dangers) {
        *self.dangers.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(dangers);
    }

    /// Finds out who the people are that the rules name.
    pub fn look_up_people(&self, shared: &Shared, judge: &Judge) {
        let names = rules(judge).iter().flat_map(|rule| &rule.people);
        self.accounts.look_up(shared, names);
    }

    /// Answers whether a connection may go on, and reports the visit.
    pub fn visit(&self, shared: &Shared, driver: &Driver, question: &Question) {
        let request = &question.request;
        let (address, port) = question.address();
        let sent = question.sent();
        let last = request.flags & FLAG_LAST != 0 || sent.len() >= MAX_VISIT_BYTES;
        // HTTP/3. While rules refuse websites, the driver stops it without asking.
        let packets = request.flags & FLAG_PACKETS != 0;
        let found = if packets {
            quic::read(&sent, last)
        } else {
            first::read(&sent, last)
        };
        let place = match found {
            First::More => {
                let about = About {
                    host: VISIT_MORE,
                    ..About::default()
                };
                return driver.answer(question, false, about);
            }
            // Where a proxy's name leads is not known here.
            First::Host { name, proxied } => Place {
                host: name,
                port,
                address: (!proxied).then_some(address),
            },
            First::Other if !matches!(port, 80 | 443) => {
                return driver.answer(question, true, About::default());
            }
            First::Unnamed | First::Other => Place {
                host: address.to_string(),
                port,
                address: Some(address),
            },
        };
        let judge = shared.judge();
        // Before the answer, because the program may end right after it.
        let person = people::of_process(request.process_id);
        let session = notice::session_of(request.process_id);
        let sites = self.sites.read().unwrap_or_else(PoisonError::into_inner);
        let sites = sites.clone();
        let dangers = self.dangers.read().unwrap_or_else(PoisonError::into_inner);
        let dangers = dangers.clone();
        let may_refuse = !packets && shared.network.trial().refusing;
        let outcome = judge.visit(&sites, &dangers, &place, may_refuse, |name| {
            self.accounts.is(person.as_ref(), name)
        });
        let open = outcome.as_ref().is_none_or(|outcome| outcome.open);
        driver.answer(question, open, About::default());
        let Some(outcome) = outcome else { return };
        let notice = outcome.notice.clone();
        let (visits, event) = outcome.by(|| {
            let sid = person.map(|person| person.sid).unwrap_or_default();
            Visitor {
                program: shared.fences.program(shared, request.process_id, false).0,
                person: self.accounts.name(&sid),
                sid,
            }
        });
        if let Some(event) = event.as_ref().filter(|_| !open) {
            log(format!(
                "a web rule refused {}: {}",
                event.program, event.host
            ));
            if let (Some(session), Some(notice)) = (session, notice) {
                notice::show(&self.seen, session, &notice, &event.program);
            }
        }
        lock(&shared.events).see_visit(visits, event);
    }
}
