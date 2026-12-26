//! How much one visitor can do, so that nobody can fill the registry, or use it to send email to strangers.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

/// Things done from one address (each button that shows a code, each form) in `WINDOW`.
const MOST: u32 = 60;
const WINDOW: Duration = Duration::from_secs(10 * 60);
/// For one sender, each day.
pub const REQUESTS_A_DAY: i64 = 30;
pub const EMAILS_A_DAY: i64 = 60;

#[derive(Default)]
pub struct Visitors(Mutex<HashMap<String, (u32, Instant)>>);

impl Visitors {
    /// Whether `visitor` may do one more thing.
    pub fn allow(&self, visitor: &str) -> bool {
        let mut all = self.0.lock().unwrap();
        all.retain(|_, (_, since)| since.elapsed() < WINDOW);
        let (count, _) = all.entry(visitor.to_string()).or_insert((0, Instant::now()));
        *count += 1;
        *count <= MOST
    }
}

/// Who a request is from, by the `X-Forwarded-For` it came with. Cloud Run adds the address it sees at the end; what is
/// before that, the visitor can make up. None: it came straight to us, as in a local run.
pub fn visitor(forwarded_for: &str) -> Option<String> {
    let last = forwarded_for.rsplit(',').next()?.trim();
    Some(match last.parse::<IpAddr>().ok()? {
        IpAddr::V4(ip) => ip.to_string(),
        // One home or phone has a whole /64
        IpAddr::V6(ip) => ip.segments()[..4].iter().map(|s| format!("{s:x}:")).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_visitor_is_the_address_that_was_seen() {
        assert_eq!(visitor("1.1.1.1, 203.0.113.9").as_deref(), Some("203.0.113.9"));
        assert_eq!(visitor("2001:db8:1:2:aaaa::1"), visitor("2001:db8:1:2:bbbb::2"));
        assert_ne!(visitor("2001:db8:1:2::1"), visitor("2001:db8:1:3::1"));
        assert_eq!(visitor("made up"), None);
    }

    #[test]
    fn one_visitor_does_not_use_up_anothers() {
        let visitors = Visitors::default();
        assert!((0..MOST).all(|_| visitors.allow("a")));
        assert!(!visitors.allow("a") && visitors.allow("b"));
    }
}
