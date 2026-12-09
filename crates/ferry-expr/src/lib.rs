//! Pre-compiled, non-Turing-complete Condition DSL (inspired by BFE Condition & Nginx variables).
//!
//! Supported syntax examples:
//! - `req.path_prefix("/api/v2/") && req.header("X-Canary") == "true"`
//! - `req.method in ["POST", "PUT"] && req.header_absent("Authorization")`
//! - `!cidr_match(req.client_ip, "10.0.0.0/8") && hash_mod(req.client_ip, 100) < 10`
//! - `regex_match(req.path, "^/v[0-9]+/orders") || has_tag("vip")`

use ferry_core::{ProxyError, RequestContext};
use ipnet::IpNet;
use regex::Regex;
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Debug, Clone)]
pub struct Condition {
    source: String,
    expr: Expr,
}

impl Condition {
    pub fn compile(source: &str) -> Result<Self, ProxyError> {
        let tokens = tokenize(source)?;
        let mut parser = Parser::new(tokens);
        let expr = parser.parse_expr()?;
        if !parser.is_eof() {
            return Err(ProxyError::Expression(format!(
                "unexpected trailing token {:?} in condition: {}",
                parser.peek(),
                source
            )));
        }
        Ok(Self {
            source: source.to_string(),
            expr,
        })
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn eval(&self, ctx: &RequestContext) -> bool {
        self.expr.eval_bool(ctx)
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    And,
    Or,
    Not,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    Contains,
    Ident(String),
    Str(String),
    Int(i64),
    Bool(bool),
}

fn tokenize(input: &str) -> Result<Vec<Token>, ProxyError> {
    let mut chars = input.chars().peekable();
    let mut tokens = Vec::new();

    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        match ch {
            '(' => {
                chars.next();
                tokens.push(Token::LParen);
            }
            ')' => {
                chars.next();
                tokens.push(Token::RParen);
            }
            '[' => {
                chars.next();
                tokens.push(Token::LBracket);
            }
            ']' => {
                chars.next();
                tokens.push(Token::RBracket);
            }
            ',' => {
                chars.next();
                tokens.push(Token::Comma);
            }
            '&' => {
                chars.next();
                if chars.next() == Some('&') {
                    tokens.push(Token::And);
                } else {
                    return Err(ProxyError::Expression("expected '&&'".into()));
                }
            }
            '|' => {
                chars.next();
                if chars.next() == Some('|') {
                    tokens.push(Token::Or);
                } else {
                    return Err(ProxyError::Expression("expected '||'".into()));
                }
            }
            '!' => {
                chars.next();
                if chars.peek() == Some(&'=') {
                    chars.next();
                    tokens.push(Token::Ne);
                } else {
                    tokens.push(Token::Not);
                }
            }
            '=' => {
                chars.next();
                if chars.next() == Some('=') {
                    tokens.push(Token::Eq);
                } else {
                    return Err(ProxyError::Expression("expected '=='".into()));
                }
            }
            '<' => {
                chars.next();
                if chars.peek() == Some(&'=') {
                    chars.next();
                    tokens.push(Token::Le);
                } else {
                    tokens.push(Token::Lt);
                }
            }
            '>' => {
                chars.next();
                if chars.peek() == Some(&'=') {
                    chars.next();
                    tokens.push(Token::Ge);
                } else {
                    tokens.push(Token::Gt);
                }
            }
            '"' | '\'' => {
                let quote = chars.next().unwrap();
                let mut s = String::new();
                let mut closed = false;
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        if let Some(esc) = chars.next() {
                            match esc {
                                'n' => s.push('\n'),
                                't' => s.push('\t'),
                                'r' => s.push('\r'),
                                '\\' => s.push('\\'),
                                '"' => s.push('"'),
                                '\'' => s.push('\''),
                                other => {
                                    s.push('\\');
                                    s.push(other);
                                }
                            }
                        } else {
                            return Err(ProxyError::Expression("unterminated escape".into()));
                        }
                    } else if c == quote {
                        closed = true;
                        break;
                    } else {
                        s.push(c);
                    }
                }
                if !closed {
                    return Err(ProxyError::Expression("unterminated string literal".into()));
                }
                tokens.push(Token::Str(s));
            }
            c if c.is_ascii_digit() => {
                let mut num = String::new();
                while let Some(&d) = chars.peek() {
                    if d.is_ascii_digit() {
                        num.push(d);
                        chars.next();
                    } else {
                        break;
                    }
                }
                let val = num
                    .parse::<i64>()
                    .map_err(|e| ProxyError::Expression(format!("invalid integer {num}: {e}")))?;
                tokens.push(Token::Int(val));
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let mut ident = String::new();
                while let Some(&id) = chars.peek() {
                    if id.is_ascii_alphanumeric() || id == '_' || id == '.' {
                        ident.push(id);
                        chars.next();
                    } else {
                        break;
                    }
                }
                match ident.as_str() {
                    "in" => tokens.push(Token::In),
                    "contains" => tokens.push(Token::Contains),
                    "true" => tokens.push(Token::Bool(true)),
                    "false" => tokens.push(Token::Bool(false)),
                    _ => tokens.push(Token::Ident(ident)),
                }
            }
            other => {
                return Err(ProxyError::Expression(format!(
                    "unexpected character '{other}'"
                )));
            }
        }
    }

    Ok(tokens)
}

#[derive(Debug, Clone)]
enum ValueExpr {
    StrLit(String),
    IntLit(i64),
    BoolLit(bool),
    Var(VarKind),
    Header(String),
    Query(String),
    Cookie(String),
    HashMod(Box<ValueExpr>, u64),
}

#[derive(Debug, Clone, Copy)]
enum VarKind {
    ReqHost,
    ReqPath,
    ReqMethod,
    ReqScheme,
    ReqProto,
    ReqClientIp,
    ReqContentLength,
    ConnVip,
    ConnPort,
    TlsSni,
    TlsAlpn,
    TlsVersion,
    TenantId,
    AuthUser,
    GeoCountry,
    GeoRegion,
    GeoAsn,
    DstHost,
    DstPort,
    TrafficDirection,
    FpJa4,
    FpJa3,
    FpJa4h,
    FpFamily,
    FpDevice,
    FpUaMismatch,
    FpDomainFronting,
}

#[derive(Debug, Clone)]
enum Value {
    Str(String),
    Int(i64),
    Bool(bool),
    None,
}

impl Value {
    fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            Value::Str(s) => s.parse::<i64>().ok(),
            _ => None,
        }
    }

    fn is_truthy(&self) -> bool {
        match self {
            Value::Bool(b) => *b,
            Value::Int(i) => *i != 0,
            Value::Str(s) => !s.is_empty(),
            Value::None => false,
        }
    }
}

impl ValueExpr {
    fn eval(&self, ctx: &RequestContext) -> Value {
        match self {
            ValueExpr::StrLit(s) => Value::Str(s.clone()),
            ValueExpr::IntLit(i) => Value::Int(*i),
            ValueExpr::BoolLit(b) => Value::Bool(*b),
            ValueExpr::Var(kind) => match kind {
                VarKind::ReqHost => Value::Str(ctx.host.clone()),
                VarKind::ReqPath => Value::Str(ctx.path.clone()),
                VarKind::ReqMethod => Value::Str(ctx.method.clone()),
                VarKind::ReqScheme => Value::Str(ctx.scheme.clone()),
                VarKind::ReqProto => Value::Str(ctx.proto.clone()),
                VarKind::ReqClientIp => Value::Str(ctx.client.real_ip.to_string()),
                VarKind::ReqContentLength => Value::Int(ctx.content_length as i64),
                VarKind::ConnVip => Value::Str(ctx.client.local_addr.ip().to_string()),
                VarKind::ConnPort => Value::Int(ctx.client.local_addr.port() as i64),
                VarKind::TlsSni => ctx
                    .client
                    .tls_sni
                    .clone()
                    .map(Value::Str)
                    .unwrap_or(Value::None),
                VarKind::TlsAlpn => ctx
                    .client
                    .tls_alpn
                    .clone()
                    .map(Value::Str)
                    .unwrap_or(Value::None),
                VarKind::TlsVersion => ctx
                    .client
                    .tls_version
                    .clone()
                    .map(Value::Str)
                    .unwrap_or(Value::None),
                VarKind::TenantId => Value::Str(ctx.tenant_id.clone()),
                VarKind::AuthUser => ctx
                    .auth_user
                    .clone()
                    .map(Value::Str)
                    .unwrap_or(Value::None),
                VarKind::GeoCountry => ctx
                    .geo
                    .country
                    .clone()
                    .map(Value::Str)
                    .unwrap_or(Value::None),
                VarKind::GeoRegion => ctx
                    .geo
                    .region
                    .clone()
                    .map(Value::Str)
                    .unwrap_or(Value::None),
                VarKind::GeoAsn => ctx
                    .geo
                    .asn
                    .map(|a| Value::Int(a as i64))
                    .unwrap_or(Value::None),
                VarKind::DstHost => ctx
                    .dst_host
                    .clone()
                    .map(Value::Str)
                    .unwrap_or_else(|| Value::Str(ctx.host.clone())),
                VarKind::DstPort => ctx
                    .dst_port
                    .map(|p| Value::Int(p as i64))
                    .unwrap_or(Value::None),
                VarKind::TrafficDirection => Value::Str(ctx.direction.as_str().to_string()),
                VarKind::FpJa4 => Value::Str(
                    ctx.client
                        .fingerprint
                        .ja4
                        .clone()
                        .unwrap_or_default(),
                ),
                VarKind::FpJa3 => Value::Str(
                    ctx.client
                        .fingerprint
                        .ja3
                        .clone()
                        .unwrap_or_default(),
                ),
                VarKind::FpJa4h => Value::Str(
                    ctx.client
                        .fingerprint
                        .ja4h
                        .clone()
                        .unwrap_or_default(),
                ),
                VarKind::FpFamily => Value::Str(ctx.client.fingerprint.client_family.clone()),
                VarKind::FpDevice => Value::Str(ctx.client.fingerprint.device_type.clone()),
                VarKind::FpUaMismatch => Value::Bool(ctx.client.fingerprint.ua_mismatch),
                VarKind::FpDomainFronting => Value::Bool(ctx.client.fingerprint.domain_fronting),
            },
            ValueExpr::Header(name) => ctx
                .header_str(name)
                .map(|s| Value::Str(s.to_string()))
                .unwrap_or(Value::None),
            ValueExpr::Query(key) => ctx.query_param(key).map(Value::Str).unwrap_or(Value::None),
            ValueExpr::Cookie(key) => ctx.cookie(key).map(Value::Str).unwrap_or(Value::None),
            ValueExpr::HashMod(inner, modulo) => {
                let s = match inner.eval(ctx) {
                    Value::Str(s) => s,
                    Value::Int(i) => i.to_string(),
                    _ => String::new(),
                };
                let h = fnv1a_64(s.as_bytes());
                Value::Int((h % *modulo) as i64)
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
}

#[derive(Debug, Clone)]
enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Cmp {
        op: CmpOp,
        left: ValueExpr,
        right: ValueExpr,
    },
    InList {
        left: ValueExpr,
        items: Vec<String>,
    },
    PathPrefix(String),
    HeaderAbsent(String),
    CidrMatch {
        target: ValueExpr,
        net: IpNet,
    },
    RegexMatch {
        target: ValueExpr,
        regex: Regex,
    },
    HasTag(String),
    InGroup(String),
    Truthy(ValueExpr),
}

impl Expr {
    fn eval_bool(&self, ctx: &RequestContext) -> bool {
        match self {
            Expr::And(a, b) => a.eval_bool(ctx) && b.eval_bool(ctx),
            Expr::Or(a, b) => a.eval_bool(ctx) || b.eval_bool(ctx),
            Expr::Not(e) => !e.eval_bool(ctx),
            Expr::PathPrefix(p) => ctx.path.starts_with(p.as_str()),
            Expr::HeaderAbsent(h) => ctx.header_str(h).is_none(),
            Expr::CidrMatch { target, net } => match target.eval(ctx).as_str() {
                Some(ip_s) => IpAddr::from_str(ip_s).map(|ip| net.contains(&ip)).unwrap_or(false),
                None => false,
            },
            Expr::RegexMatch { target, regex } => match target.eval(ctx).as_str() {
                Some(s) => regex.is_match(s),
                None => false,
            },
            Expr::HasTag(t) => ctx.has_tag(t),
            Expr::InGroup(g) => ctx.has_group(g),
            Expr::InList { left, items } => match left.eval(ctx).as_str() {
                Some(s) => items.iter().any(|it| it == s),
                None => false,
            },
            Expr::Cmp { op, left, right } => {
                let lv = left.eval(ctx);
                let rv = right.eval(ctx);
                match op {
                    CmpOp::Eq => compare_eq(&lv, &rv),
                    CmpOp::Ne => !compare_eq(&lv, &rv),
                    CmpOp::Lt => lv.as_i64().zip(rv.as_i64()).map(|(a, b)| a < b).unwrap_or(false),
                    CmpOp::Le => lv.as_i64().zip(rv.as_i64()).map(|(a, b)| a <= b).unwrap_or(false),
                    CmpOp::Gt => lv.as_i64().zip(rv.as_i64()).map(|(a, b)| a > b).unwrap_or(false),
                    CmpOp::Ge => lv.as_i64().zip(rv.as_i64()).map(|(a, b)| a >= b).unwrap_or(false),
                    CmpOp::Contains => match (lv.as_str(), rv.as_str()) {
                        (Some(a), Some(b)) => a.contains(b),
                        _ => false,
                    },
                }
            }
            Expr::Truthy(v) => v.eval(ctx).is_truthy(),
        }
    }
}

fn compare_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::Int(x), Value::Int(y)) => x == y,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::None, Value::None) => true,
        (Value::Int(x), Value::Str(y)) | (Value::Str(y), Value::Int(x)) => {
            y.parse::<i64>().map(|p| p == *x).unwrap_or(false)
        }
        _ => false,
    }
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.tokens.len()
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        if self.pos < self.tokens.len() {
            let t = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(t)
        } else {
            None
        }
    }

    fn expect(&mut self, expected: Token) -> Result<(), ProxyError> {
        match self.next() {
            Some(ref t) if t == &expected => Ok(()),
            other => Err(ProxyError::Expression(format!(
                "expected {:?}, got {:?}",
                expected, other
            ))),
        }
    }

    fn parse_expr(&mut self) -> Result<Expr, ProxyError> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Result<Expr, ProxyError> {
        let mut left = self.parse_and()?;
        while self.peek() == Some(&Token::Or) {
            self.next();
            let right = self.parse_and()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, ProxyError> {
        let mut left = self.parse_unary()?;
        while self.peek() == Some(&Token::And) {
            self.next();
            let right = self.parse_unary()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, ProxyError> {
        if self.peek() == Some(&Token::Not) {
            self.next();
            let inner = self.parse_unary()?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Expr, ProxyError> {
        if self.peek() == Some(&Token::LParen) {
            self.next();
            let inner = self.parse_expr()?;
            self.expect(Token::RParen)?;
            return Ok(inner);
        }

        // Check boolean-returning predicate calls first
        if let Some(Token::Ident(name)) = self.peek().cloned() {
            if self.tokens.get(self.pos + 1) == Some(&Token::LParen) {
                match name.as_str() {
                    "req.path_prefix" => {
                        self.next();
                        self.expect(Token::LParen)?;
                        let arg = self.expect_str()?;
                        self.expect(Token::RParen)?;
                        return Ok(Expr::PathPrefix(arg));
                    }
                    "req.header_absent" => {
                        self.next();
                        self.expect(Token::LParen)?;
                        let arg = self.expect_str()?;
                        self.expect(Token::RParen)?;
                        return Ok(Expr::HeaderAbsent(arg.to_ascii_lowercase()));
                    }
                    "cidr_match" => {
                        self.next();
                        self.expect(Token::LParen)?;
                        let target = self.parse_value()?;
                        self.expect(Token::Comma)?;
                        let cidr_str = self.expect_str()?;
                        self.expect(Token::RParen)?;
                        let net = IpNet::from_str(&cidr_str).map_err(|e| {
                            ProxyError::Expression(format!("invalid CIDR '{cidr_str}': {e}"))
                        })?;
                        return Ok(Expr::CidrMatch { target, net });
                    }
                    "regex_match" => {
                        self.next();
                        self.expect(Token::LParen)?;
                        let target = self.parse_value()?;
                        self.expect(Token::Comma)?;
                        let pat = self.expect_str()?;
                        self.expect(Token::RParen)?;
                        let regex = Regex::new(&pat).map_err(|e| {
                            ProxyError::Expression(format!("invalid regex '{pat}': {e}"))
                        })?;
                        return Ok(Expr::RegexMatch { target, regex });
                    }
                    "has_tag" => {
                        self.next();
                        self.expect(Token::LParen)?;
                        let tag = self.expect_str()?;
                        self.expect(Token::RParen)?;
                        return Ok(Expr::HasTag(tag));
                    }
                    "in_group" => {
                        self.next();
                        self.expect(Token::LParen)?;
                        let grp = self.expect_str()?;
                        self.expect(Token::RParen)?;
                        return Ok(Expr::InGroup(grp));
                    }
                    _ => {}
                }
            }
        }

        let left = self.parse_value()?;
        match self.peek() {
            Some(Token::In) => {
                self.next();
                self.expect(Token::LBracket)?;
                let mut items = Vec::new();
                while self.peek() != Some(&Token::RBracket) {
                    items.push(self.expect_str()?);
                    if self.peek() == Some(&Token::Comma) {
                        self.next();
                    } else {
                        break;
                    }
                }
                self.expect(Token::RBracket)?;
                Ok(Expr::InList { left, items })
            }
            Some(Token::Eq) => {
                self.next();
                let right = self.parse_value()?;
                Ok(Expr::Cmp {
                    op: CmpOp::Eq,
                    left,
                    right,
                })
            }
            Some(Token::Ne) => {
                self.next();
                let right = self.parse_value()?;
                Ok(Expr::Cmp {
                    op: CmpOp::Ne,
                    left,
                    right,
                })
            }
            Some(Token::Lt) => {
                self.next();
                let right = self.parse_value()?;
                Ok(Expr::Cmp {
                    op: CmpOp::Lt,
                    left,
                    right,
                })
            }
            Some(Token::Le) => {
                self.next();
                let right = self.parse_value()?;
                Ok(Expr::Cmp {
                    op: CmpOp::Le,
                    left,
                    right,
                })
            }
            Some(Token::Gt) => {
                self.next();
                let right = self.parse_value()?;
                Ok(Expr::Cmp {
                    op: CmpOp::Gt,
                    left,
                    right,
                })
            }
            Some(Token::Ge) => {
                self.next();
                let right = self.parse_value()?;
                Ok(Expr::Cmp {
                    op: CmpOp::Ge,
                    left,
                    right,
                })
            }
            Some(Token::Contains) => {
                self.next();
                let right = self.parse_value()?;
                Ok(Expr::Cmp {
                    op: CmpOp::Contains,
                    left,
                    right,
                })
            }
            _ => Ok(Expr::Truthy(left)),
        }
    }

    fn parse_value(&mut self) -> Result<ValueExpr, ProxyError> {
        match self.next() {
            Some(Token::Str(s)) => Ok(ValueExpr::StrLit(s)),
            Some(Token::Int(i)) => Ok(ValueExpr::IntLit(i)),
            Some(Token::Bool(b)) => Ok(ValueExpr::BoolLit(b)),
            Some(Token::Ident(name)) => {
                if self.peek() == Some(&Token::LParen) {
                    self.next();
                    let val = match name.as_str() {
                        "req.header" => {
                            let h = self.expect_str()?;
                            ValueExpr::Header(h.to_ascii_lowercase())
                        }
                        "req.query" => ValueExpr::Query(self.expect_str()?),
                        "req.cookie" => ValueExpr::Cookie(self.expect_str()?),
                        "hash_mod" => {
                            let target = self.parse_value()?;
                            self.expect(Token::Comma)?;
                            let m = self.expect_int()?;
                            if m <= 0 {
                                return Err(ProxyError::Expression(
                                    "hash_mod modulus must be > 0".into(),
                                ));
                            }
                            ValueExpr::HashMod(Box::new(target), m as u64)
                        }
                        other => {
                            return Err(ProxyError::Expression(format!(
                                "unknown function '{other}'"
                            )));
                        }
                    };
                    self.expect(Token::RParen)?;
                    Ok(val)
                } else {
                    let var = match name.as_str() {
                        "req.host" => VarKind::ReqHost,
                        "req.path" => VarKind::ReqPath,
                        "req.method" => VarKind::ReqMethod,
                        "req.scheme" => VarKind::ReqScheme,
                        "req.proto" => VarKind::ReqProto,
                        "req.client_ip" => VarKind::ReqClientIp,
                        "req.content_length" => VarKind::ReqContentLength,
                        "conn.vip" => VarKind::ConnVip,
                        "conn.port" => VarKind::ConnPort,
                        "tls.sni" => VarKind::TlsSni,
                        "tls.alpn" => VarKind::TlsAlpn,
                        "tls.version" => VarKind::TlsVersion,
                        "tenant.id" => VarKind::TenantId,
                        "auth.user" => VarKind::AuthUser,
                        "geo.country" => VarKind::GeoCountry,
                        "geo.region" => VarKind::GeoRegion,
                        "geo.asn" => VarKind::GeoAsn,
                        "dst.host" => VarKind::DstHost,
                        "dst.port" => VarKind::DstPort,
                        "traffic.direction" => VarKind::TrafficDirection,
                        "fp.ja4" => VarKind::FpJa4,
                        "fp.ja3" => VarKind::FpJa3,
                        "fp.ja4h" => VarKind::FpJa4h,
                        "fp.family" => VarKind::FpFamily,
                        "fp.device" => VarKind::FpDevice,
                        "fp.ua_mismatch" => VarKind::FpUaMismatch,
                        "fp.domain_fronting" => VarKind::FpDomainFronting,
                        other => {
                            return Err(ProxyError::Expression(format!(
                                "unknown context variable '{other}'"
                            )));
                        }
                    };
                    Ok(ValueExpr::Var(var))
                }
            }
            other => Err(ProxyError::Expression(format!(
                "expected value expression, got {:?}",
                other
            ))),
        }
    }

    fn expect_str(&mut self) -> Result<String, ProxyError> {
        match self.next() {
            Some(Token::Str(s)) => Ok(s),
            other => Err(ProxyError::Expression(format!(
                "expected string literal, got {:?}",
                other
            ))),
        }
    }

    fn expect_int(&mut self) -> Result<i64, ProxyError> {
        match self.next() {
            Some(Token::Int(i)) => Ok(i),
            other => Err(ProxyError::Expression(format!(
                "expected integer literal, got {:?}",
                other
            ))),
        }
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferry_core::ClientInfo;
    use http::{HeaderMap, HeaderValue};
    use std::net::SocketAddr;

    fn sample_ctx() -> RequestContext {
        let mut headers = HeaderMap::new();
        headers.insert("x-canary", HeaderValue::from_static("true"));
        headers.insert("cookie", HeaderValue::from_static("sid=abc123; theme=dark"));
        headers.insert("content-length", HeaderValue::from_static("2048"));
        let client = ClientInfo::direct(
            "203.0.113.42:51234".parse::<SocketAddr>().unwrap(),
            "127.0.0.1:8080".parse::<SocketAddr>().unwrap(),
        );
        let mut ctx = RequestContext::new(
            "http_8080",
            client,
            "POST",
            "https",
            "HTTP/2",
            "api.example.com",
            "/api/v2/orders",
            Some("env=staging&debug=1".into()),
            headers,
        );
        ctx.add_tag("vip_user");
        ctx
    }

    #[test]
    fn test_complex_condition() {
        let ctx = sample_ctx();
        let cond = Condition::compile(
            r#"req.path_prefix("/api/v2/") && (req.header("X-Canary") == "true" || hash_mod(req.client_ip, 100) < 10) && !cidr_match(req.client_ip, "10.0.0.0/8")"#,
        )
        .unwrap();
        assert!(cond.eval(&ctx));
    }

    #[test]
    fn test_method_in_and_absent_and_regex() {
        let ctx = sample_ctx();
        let cond = Condition::compile(
            r#"req.method in ["POST", "PUT"] && req.header_absent("Authorization") && regex_match(req.path, "^/api/v[0-9]+/") && req.cookie("sid") == "abc123" && has_tag("vip_user")"#,
        )
        .unwrap();
        assert!(cond.eval(&ctx));
    }

    #[test]
    fn test_numeric_comparisons() {
        let ctx = sample_ctx();
        let cond = Condition::compile("req.content_length > 1024 && conn.port == 8080").unwrap();
        assert!(cond.eval(&ctx));
    }

    #[test]
    fn test_invalid_syntax_rejected_at_compile_time() {
        assert!(Condition::compile("unknown.var == \"x\"").is_err());
        assert!(Condition::compile("cidr_match(req.client_ip, \"not-a-cidr\")").is_err());
        assert!(Condition::compile("regex_match(req.path, \"[unclosed\")").is_err());
    }

    #[test]
    fn test_fingerprint_dsl_variables() {
        let mut ctx = sample_ctx();
        ctx.client.fingerprint.ja4 = Some("t13d1516h2_8daaf6152771_e5627efa2ab1".into());
        ctx.client.fingerprint.client_family = "python".into();
        ctx.client.fingerprint.device_type = "sdk".into();
        ctx.client.fingerprint.ua_mismatch = true;
        ctx.client.fingerprint.domain_fronting = false;

        let cond = Condition::compile(
            r#"fp.ua_mismatch == true && fp.family in ["python", "curl"] && !fp.domain_fronting && fp.ja4 contains "t13d1516h2_""#,
        )
        .unwrap();
        assert!(cond.eval(&ctx));
    }
}
