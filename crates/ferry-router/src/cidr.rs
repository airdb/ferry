use ipnet::IpNet;
use std::net::IpAddr;

/// Binary Radix Trie for IPv4 (`O(32)`) and IPv6 (`O(128)`) Longest Prefix Match (LPM).
///
/// Scales cleanly to 100k+ CIDRs for `ip_acl`, `trusted_proxies`, VIP routing, and WAF blacklists.
#[derive(Debug, Clone)]
pub struct CidrMatcher<T> {
    v4: Option<Box<TrieNode<T>>>,
    v6: Option<Box<TrieNode<T>>>,
    len: usize,
}

#[derive(Debug, Clone)]
struct TrieNode<T> {
    children: [Option<Box<TrieNode<T>>>; 2],
    value: Option<T>,
}

impl<T> Default for TrieNode<T> {
    fn default() -> Self {
        Self {
            children: [None, None],
            value: None,
        }
    }
}

impl<T> Default for CidrMatcher<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> CidrMatcher<T> {
    pub fn new() -> Self {
        Self {
            v4: None,
            v6: None,
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn insert(&mut self, net: IpNet, value: T) {
        self.len += 1;
        match net {
            IpNet::V4(v4net) => {
                let bits = u32::from(v4net.network());
                let prefix_len = v4net.prefix_len();
                let root = self.v4.get_or_insert_with(|| Box::new(TrieNode::default()));
                insert_bits(root, bits as u128, 32, prefix_len, value);
            }
            IpNet::V6(v6net) => {
                let bits = u128::from(v6net.network());
                let prefix_len = v6net.prefix_len();
                let root = self.v6.get_or_insert_with(|| Box::new(TrieNode::default()));
                insert_bits(root, bits, 128, prefix_len, value);
            }
        }
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<&T> {
        match ip {
            IpAddr::V4(v4) => {
                let root = self.v4.as_deref()?;
                lookup_bits(root, u32::from(v4) as u128, 32)
            }
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    if let Some(hit) = self.v4.as_deref().and_then(|r| lookup_bits(r, u32::from(mapped) as u128, 32)) {
                        return Some(hit);
                    }
                }
                let root = self.v6.as_deref()?;
                lookup_bits(root, u128::from(v6), 128)
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.lookup(ip).is_some()
    }
}

fn insert_bits<T>(
    mut node: &mut TrieNode<T>,
    bits: u128,
    width: u8,
    prefix_len: u8,
    value: T,
) {
    for i in 0..prefix_len {
        let shift = width - 1 - i;
        let bit = ((bits >> shift) & 1) as usize;
        node = node.children[bit].get_or_insert_with(|| Box::new(TrieNode::default()));
    }
    node.value = Some(value);
}

fn lookup_bits<T>(mut node: &TrieNode<T>, bits: u128, width: u8) -> Option<&T> {
    let mut best = node.value.as_ref();
    for i in 0..width {
        let shift = width - 1 - i;
        let bit = ((bits >> shift) & 1) as usize;
        match node.children[bit].as_deref() {
            Some(next) => {
                node = next;
                if node.value.is_some() {
                    best = node.value.as_ref();
                }
            }
            None => break,
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_cidr_lpm_v4_and_v6() {
        let mut m = CidrMatcher::new();
        m.insert(IpNet::from_str("0.0.0.0/0").unwrap(), "default");
        m.insert(IpNet::from_str("10.0.0.0/8").unwrap(), "corp");
        m.insert(IpNet::from_str("10.20.0.0/16").unwrap(), "prod");
        m.insert(IpNet::from_str("2001:db8::/32").unwrap(), "v6_doc");

        assert_eq!(m.lookup("10.20.3.4".parse().unwrap()), Some(&"prod"));
        assert_eq!(m.lookup("10.99.1.1".parse().unwrap()), Some(&"corp"));
        assert_eq!(m.lookup("1.1.1.1".parse().unwrap()), Some(&"default"));
        assert_eq!(m.lookup("2001:db8::42".parse().unwrap()), Some(&"v6_doc"));
        assert_eq!(m.lookup("::ffff:10.20.3.4".parse().unwrap()), Some(&"prod"));
    }
}
