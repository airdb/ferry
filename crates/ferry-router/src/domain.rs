use std::collections::HashMap;

/// Reversed-label suffix Trie for exact, wildcard (`*.example.com`), and catch-all (`*`) domains.
///
/// Lookup complexity is `O(number of labels)` — independent of total rules (scales to 100k+ domains).
/// Precedence: exact match > longest wildcard suffix > catch-all `*`.
#[derive(Debug, Clone)]
pub struct DomainMatcher<T> {
    root: DomainNode<T>,
    wildcard_matches_apex: bool,
}

#[derive(Debug, Clone)]
struct DomainNode<T> {
    children: HashMap<String, DomainNode<T>>,
    exact: Vec<T>,
    wildcard: Vec<T>,
}

impl<T> Default for DomainNode<T> {
    fn default() -> Self {
        Self {
            children: HashMap::new(),
            exact: Vec::new(),
            wildcard: Vec::new(),
        }
    }
}

impl<T> Default for DomainMatcher<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> DomainMatcher<T> {
    /// Create a matcher where `*.example.com` matches subdomains only (RFC/TLS SNI semantics).
    pub fn new() -> Self {
        Self {
            root: DomainNode::default(),
            wildcard_matches_apex: false,
        }
    }

    /// Create a matcher where `*.example.com` also matches apex `example.com` (useful for Egress ACLs).
    pub fn with_wildcard_apex() -> Self {
        Self {
            root: DomainNode::default(),
            wildcard_matches_apex: true,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.root.children.is_empty()
            && self.root.exact.is_empty()
            && self.root.wildcard.is_empty()
    }

    /// Insert a domain pattern:
    /// - `"*"` -> catch-all wildcard at root
    /// - `"*.example.com"` -> wildcard under `com -> example`
    /// - `"api.example.com"` -> exact under `com -> example -> api`
    pub fn insert(&mut self, pattern: &str, value: T) {
        let norm = normalize_host(pattern);
        if norm == "*" {
            self.root.wildcard.push(value);
            return;
        }
        let (is_wild, body) = if let Some(rest) = norm.strip_prefix("*.") {
            (true, rest)
        } else if let Some(rest) = norm.strip_prefix('*') {
            (true, rest.trim_start_matches('.'))
        } else {
            (false, norm.as_str())
        };

        let mut node = &mut self.root;
        for label in body.rsplit('.').filter(|s| !s.is_empty()) {
            node = node.children.entry(label.to_string()).or_default();
        }
        if is_wild {
            node.wildcard.push(value);
        } else {
            node.exact.push(value);
        }
    }

    /// Return the single highest-specificity match (exact > longest wildcard > `*`).
    pub fn lookup(&self, host: &str) -> Option<&T> {
        self.lookup_all(host).into_iter().next()
    }

    /// Return whether any pattern matches `host`.
    pub fn matches(&self, host: &str) -> bool {
        self.lookup(host).is_some()
    }

    /// Return all matching values ordered from most-specific to least-specific.
    pub fn lookup_all(&self, host: &str) -> Vec<&T> {
        let norm = normalize_host(host);
        let labels: Vec<&str> = norm.rsplit('.').filter(|s| !s.is_empty()).collect();

        // Walk down collecting wildcard hits along the path (deepest = most specific)
        let mut wild_stack: Vec<&[T]> = Vec::new();
        if !self.root.wildcard.is_empty() {
            wild_stack.push(&self.root.wildcard);
        }

        let mut node = &self.root;
        let mut reached_end = true;
        for (idx, label) in labels.iter().enumerate() {
            match node.children.get(*label) {
                Some(child) => {
                    node = child;
                    let is_last = idx + 1 == labels.len();
                    if !node.wildcard.is_empty() && (!is_last || self.wildcard_matches_apex) {
                        wild_stack.push(&node.wildcard);
                    }
                }
                None => {
                    reached_end = false;
                    break;
                }
            }
        }

        let mut out = Vec::new();
        if reached_end {
            out.extend(node.exact.iter());
        }
        for slice in wild_stack.into_iter().rev() {
            out.extend(slice.iter());
        }
        out
    }
}

pub fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let without_port = if let Some(rest) = trimmed.strip_prefix('[') {
        // Bracketed IPv6 literal, e.g. `[2606:4700:4700::1111]:443` or `[::1]`
        rest.split(']').next().unwrap_or(rest)
    } else if trimmed.matches(':').count() > 1 {
        // Unbracketed IPv6 literal, e.g. `2606:4700:4700::1111` or `::1`
        trimmed
    } else {
        // Domain or IPv4 with optional `:port`
        trimmed.split(':').next().unwrap_or(trimmed)
    };
    without_port.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_trie_precedence() {
        let mut m = DomainMatcher::new();
        m.insert("*", "catch_all");
        m.insert("*.example.com", "wild_example");
        m.insert("*.v2.example.com", "wild_v2");
        m.insert("api.v2.example.com", "exact_api");

        assert_eq!(m.lookup("api.v2.example.com:443"), Some(&"exact_api"));
        assert_eq!(m.lookup("foo.v2.example.com"), Some(&"wild_v2"));
        assert_eq!(m.lookup("shop.example.com"), Some(&"wild_example"));
        // Strict wildcard does NOT match apex when wildcard_matches_apex == false
        assert_eq!(m.lookup("example.com"), Some(&"catch_all"));
        assert_eq!(m.lookup("other.org"), Some(&"catch_all"));

        let all = m.lookup_all("api.v2.example.com");
        assert_eq!(all, vec![&"exact_api", &"wild_v2", &"wild_example", &"catch_all"]);
    }

    #[test]
    fn test_domain_trie_with_apex() {
        let mut m = DomainMatcher::with_wildcard_apex();
        m.insert("*.openai.com", ());
        assert!(m.matches("api.openai.com"));
        assert!(m.matches("openai.com"));
        assert!(!m.matches("notopenai.com"));
    }

    #[test]
    fn test_domain_trie_scale_10k() {
        let mut m = DomainMatcher::new();
        for i in 0..10_000 {
            m.insert(&format!("svc-{i}.prod.internal"), i);
        }
        assert_eq!(m.lookup("svc-9876.prod.internal"), Some(&9876));
        assert_eq!(m.lookup("missing.prod.internal"), None);
    }

    #[test]
    fn test_domain_trie_allows_any_ipv4_ipv6_and_domain() {
        let mut m = DomainMatcher::with_wildcard_apex();
        m.insert("*", ());
        assert!(m.matches("ifconfig.io"));
        assert!(m.matches("1.1.1.1"));
        assert!(m.matches("1.1.1.1:80"));
        assert!(m.matches("2606:4700:4700::1111"));
        assert!(m.matches("[2606:4700:4700::1111]:443"));

        let mut exact_v6 = DomainMatcher::with_wildcard_apex();
        exact_v6.insert("2606:4700:4700::1111", ());
        assert!(exact_v6.matches("[2606:4700:4700::1111]:443"));
        assert!(exact_v6.matches("2606:4700:4700::1111"));
        assert!(!exact_v6.matches("2606:4700:4700::1001"));
    }
}
