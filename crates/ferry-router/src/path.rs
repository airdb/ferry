use std::collections::HashMap;

/// Segment-indexed path router supporting `O(segments)` exact and longest-prefix matching.
#[derive(Debug, Clone)]
pub struct PathRouter<T> {
    exact: HashMap<String, Vec<T>>,
    root: PathNode<T>,
}

#[derive(Debug, Clone)]
struct PathNode<T> {
    children: HashMap<String, PathNode<T>>,
    prefix_values: Vec<T>,
}

impl<T> Default for PathNode<T> {
    fn default() -> Self {
        Self {
            children: HashMap::new(),
            prefix_values: Vec::new(),
        }
    }
}

impl<T> Default for PathRouter<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> PathRouter<T> {
    pub fn new() -> Self {
        Self {
            exact: HashMap::new(),
            root: PathNode::default(),
        }
    }

    pub fn insert_exact(&mut self, path: &str, value: T) {
        self.exact.entry(path.to_string()).or_default().push(value);
    }

    pub fn insert_prefix(&mut self, prefix: &str, value: T) {
        let trimmed = prefix.trim_matches('/');
        if trimmed.is_empty() {
            self.root.prefix_values.push(value);
            return;
        }
        let mut node = &mut self.root;
        for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
            node = node.children.entry(seg.to_string()).or_default();
        }
        node.prefix_values.push(value);
    }

    /// Return candidate values ordered: exact matches first, then longest prefix -> root `/`.
    pub fn lookup_candidates(&self, path: &str) -> Vec<&T> {
        let mut out = Vec::new();
        if let Some(ex) = self.exact.get(path) {
            out.extend(ex.iter());
        }

        let mut stack: Vec<&[T]> = Vec::new();
        if !self.root.prefix_values.is_empty() {
            stack.push(&self.root.prefix_values);
        }

        let trimmed = path.trim_matches('/');
        if !trimmed.is_empty() {
            let mut node = &self.root;
            for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
                match node.children.get(seg) {
                    Some(child) => {
                        node = child;
                        if !node.prefix_values.is_empty() {
                            stack.push(&node.prefix_values);
                        }
                    }
                    None => break,
                }
            }
        }

        for slice in stack.into_iter().rev() {
            out.extend(slice.iter());
        }
        out
    }

    pub fn lookup(&self, path: &str) -> Option<&T> {
        self.lookup_candidates(path).into_iter().next()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_path_router_exact_and_longest_prefix() {
        let mut r = PathRouter::new();
        r.insert_prefix("/", "root");
        r.insert_prefix("/v1/", "v1");
        r.insert_prefix("/v1/orders/", "v1_orders");
        r.insert_exact("/ping", "ping_exact");

        assert_eq!(r.lookup("/ping"), Some(&"ping_exact"));
        assert_eq!(r.lookup("/v1/orders/123"), Some(&"v1_orders"));
        assert_eq!(r.lookup("/v1/users"), Some(&"v1"));
        assert_eq!(r.lookup("/other"), Some(&"root"));
        assert_eq!(
            r.lookup_candidates("/v1/orders/123"),
            vec![&"v1_orders", &"v1", &"root"]
        );
    }
}
