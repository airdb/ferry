use bytes::Bytes;
use ferry_config::StaticFsConfig;
use ferry_core::{RequestContext, SimpleResponse};
use http::{header, HeaderValue, StatusCode};
use std::path::{Component, Path, PathBuf};

pub struct StaticFsEscaper {
    cfg: StaticFsConfig,
}

impl StaticFsEscaper {
    pub fn new(cfg: StaticFsConfig) -> Self {
        Self { cfg }
    }

    pub async fn serve(&self, ctx: &RequestContext) -> SimpleResponse {
        let root = PathBuf::from(&self.cfg.root);
        let rel = sanitize_rel_path(&ctx.path);
        let mut candidate = root.join(&rel);

        if candidate.is_dir() {
            candidate = candidate.join(&self.cfg.index);
        }

        if !candidate.is_file() {
            if let Some(spa) = &self.cfg.spa_fallback {
                let fallback = root.join(spa.trim_start_matches('/'));
                if fallback.is_file() {
                    candidate = fallback;
                } else {
                    return SimpleResponse::new(StatusCode::NOT_FOUND, "404 Not Found");
                }
            } else {
                return SimpleResponse::new(StatusCode::NOT_FOUND, "404 Not Found");
            }
        }

        // Prevent symlink / traversal escape outside root
        let canon_root = match tokio::fs::canonicalize(&root).await {
            Ok(p) => p,
            Err(_) => return SimpleResponse::new(StatusCode::NOT_FOUND, "404 Not Found"),
        };
        let canon_file = match tokio::fs::canonicalize(&candidate).await {
            Ok(p) => p,
            Err(_) => return SimpleResponse::new(StatusCode::NOT_FOUND, "404 Not Found"),
        };
        if !canon_file.starts_with(&canon_root) {
            return SimpleResponse::new(StatusCode::FORBIDDEN, "403 Forbidden");
        }

        let meta = match tokio::fs::metadata(&canon_file).await {
            Ok(m) => m,
            Err(_) => return SimpleResponse::new(StatusCode::NOT_FOUND, "404 Not Found"),
        };
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let etag = format!("W/\"{}-{}\"", meta.len(), mtime);

        if ctx.header_str("if-none-match") == Some(etag.as_str()) {
            let mut r = SimpleResponse::new(StatusCode::NOT_MODIFIED, Bytes::new());
            if let Ok(v) = HeaderValue::from_str(&etag) {
                r.headers.insert(header::ETAG, v);
            }
            return r;
        }

        let data = match tokio::fs::read(&canon_file).await {
            Ok(d) => d,
            Err(_) => {
                return SimpleResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Failed to read static asset",
                )
            }
        };

        let mime = guess_mime(&canon_file);

        // Optional Range support (single byte range)
        if let Some(range_hdr) = ctx.header_str("range") {
            if let Some((start, end)) = parse_byte_range(range_hdr, data.len()) {
                let slice = Bytes::copy_from_slice(&data[start..=end]);
                let mut resp = SimpleResponse::new(StatusCode::PARTIAL_CONTENT, slice);
                resp.headers
                    .insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
                resp.headers
                    .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                if let Ok(v) = HeaderValue::from_str(&format!(
                    "bytes {}-{}/{}",
                    start,
                    end,
                    data.len()
                )) {
                    resp.headers.insert(header::CONTENT_RANGE, v);
                }
                if let Ok(v) = HeaderValue::from_str(&etag) {
                    resp.headers.insert(header::ETAG, v);
                }
                return resp;
            }
        }

        let mut resp = SimpleResponse::new(StatusCode::OK, Bytes::from(data));
        resp.headers
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
        resp.headers
            .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        if let Ok(v) = HeaderValue::from_str(&etag) {
            resp.headers.insert(header::ETAG, v);
        }
        resp
    }
}

fn sanitize_rel_path(req_path: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in Path::new(req_path).components() {
        if let Component::Normal(part) = comp {
            out.push(part);
        }
    }
    out
}

fn parse_byte_range(hdr: &str, total: usize) -> Option<(usize, usize)> {
    let spec = hdr.strip_prefix("bytes=")?;
    if spec.contains(',') || total == 0 {
        return None;
    }
    let (s, e) = spec.split_once('-')?;
    let start = if s.is_empty() {
        let suffix: usize = e.parse().ok()?;
        total.saturating_sub(suffix)
    } else {
        s.parse().ok()?
    };
    let end = if e.is_empty() {
        total - 1
    } else {
        e.parse::<usize>().ok()?.min(total - 1)
    };
    if start <= end && start < total {
        Some((start, end))
    } else {
        None
    }
}

fn guess_mime(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "txt" | "md" => "text/plain; charset=utf-8",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}
