use crate::{HttpPlugin, PluginResult};
use async_trait::async_trait;
use bytes::Bytes;
use ferry_core::{PluginAction, ProxyError, RequestContext};
use ferry_expr::Condition;
use flate2::write::GzEncoder;
use flate2::Compression;
use http::{header, HeaderMap, HeaderValue, StatusCode};
use std::io::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodingAlgo {
    Zstd,
    Brotli,
    Gzip,
}

impl EncodingAlgo {
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "zstd" => Some(Self::Zstd),
            "br" | "brotli" => Some(Self::Brotli),
            "gzip" => Some(Self::Gzip),
            _ => None,
        }
    }

    pub fn token(&self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Brotli => "br",
            Self::Gzip => "gzip",
        }
    }
}

pub struct CompressPlugin {
    name: String,
    condition: Option<Condition>,
    algorithms: Vec<EncodingAlgo>,
    min_bytes: usize,
    level: Option<u32>,
    mime_types: Vec<String>,
}

impl CompressPlugin {
    pub fn new(
        name: &str,
        condition_src: Option<&str>,
        algorithms: &[String],
        min_bytes: usize,
        level: Option<u32>,
        mime_types: &[String],
    ) -> Result<Self, ProxyError> {
        let condition = match condition_src {
            Some(src) => Some(Condition::compile(src).map_err(|e| {
                ProxyError::Config(format!("plugin '{name}' condition compile error: {e}"))
            })?),
            None => None,
        };
        let mut parsed_algos = Vec::with_capacity(algorithms.len());
        for a in algorithms {
            let algo = EncodingAlgo::parse_str(a).ok_or_else(|| {
                ProxyError::Config(format!(
                    "plugin '{name}' unsupported compression algorithm '{a}'"
                ))
            })?;
            if !parsed_algos.contains(&algo) {
                parsed_algos.push(algo);
            }
        }
        let mimes = mime_types
            .iter()
            .map(|m| m.trim().to_ascii_lowercase())
            .filter(|m| !m.is_empty())
            .collect();
        Ok(Self {
            name: name.to_string(),
            condition,
            algorithms: parsed_algos,
            min_bytes: min_bytes.max(32),
            level,
            mime_types: mimes,
        })
    }

    pub fn negotiate(&self, req_headers: &HeaderMap) -> Option<EncodingAlgo> {
        let ae = req_headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())?;

        // Parse client Accept-Encoding items with optional `;q=` weights
        let mut offered: Vec<(&str, f32)> = Vec::new();
        for item in ae.split(',') {
            let mut parts = item.trim().split(';');
            let enc = parts.next().unwrap_or("").trim();
            if enc.is_empty() {
                continue;
            }
            let mut q = 1.0f32;
            for param in parts {
                let p = param.trim();
                if let Some(q_str) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")) {
                    if let Ok(parsed) = q_str.trim().parse::<f32>() {
                        q = parsed;
                    }
                }
            }
            offered.push((enc, q));
        }

        // Pick highest client `q > 0`; break ties using server `self.algorithms` priority order!
        let mut best: Option<(EncodingAlgo, f32)> = None;
        for &algo in &self.algorithms {
            let mut matched_q: Option<f32> = None;
            let mut wildcard_q: Option<f32> = None;
            for &(enc, q) in &offered {
                if enc.eq_ignore_ascii_case(algo.token()) {
                    matched_q = Some(q);
                    break;
                } else if enc == "*" {
                    wildcard_q = Some(q);
                }
            }
            let effective_q = matched_q.or(wildcard_q).unwrap_or(0.0);
            if effective_q > 0.0 {
                match best {
                    None => best = Some((algo, effective_q)),
                    Some((_, best_q)) if effective_q > best_q => best = Some((algo, effective_q)),
                    _ => {}
                }
            }
        }
        best.map(|(a, _)| a)
    }

    fn is_compressible_mime(&self, resp_headers: &HeaderMap) -> bool {
        let Some(ct) = resp_headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        let media = ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if media.ends_with("+json") || media.ends_with("+xml") {
            return true;
        }
        self.mime_types.iter().any(|m| {
            if m.ends_with('/') {
                media.starts_with(m)
            } else {
                media == *m
            }
        })
    }

    pub fn compress_bytes(&self, algo: EncodingAlgo, input: &[u8]) -> Option<Vec<u8>> {
        match algo {
            EncodingAlgo::Gzip => {
                let lvl = Compression::new(self.level.unwrap_or(6).min(9));
                let mut enc = GzEncoder::new(Vec::with_capacity(input.len() / 2), lvl);
                enc.write_all(input).ok()?;
                enc.finish().ok()
            }
            EncodingAlgo::Zstd => {
                let lvl = self.level.map(|l| l.min(19) as i32).unwrap_or(3);
                zstd::stream::encode_all(input, lvl).ok()
            }
            EncodingAlgo::Brotli => {
                let quality = self.level.unwrap_or(5).min(11);
                let mut out = Vec::with_capacity(input.len() / 2);
                {
                    let mut writer = brotli::CompressorWriter::new(&mut out, 4096, quality, 22);
                    writer.write_all(input).ok()?;
                    writer.flush().ok()?;
                }
                Some(out)
            }
        }
    }
}

#[async_trait]
impl HttpPlugin for CompressPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn category(&self) -> &str {
        "compress"
    }

    fn condition(&self) -> Option<&Condition> {
        self.condition.as_ref()
    }

    async fn on_response_body_chunk(
        &self,
        ctx: &mut RequestContext,
        chunk: &mut Bytes,
        _eos: bool,
    ) -> PluginResult {
        if ctx.method == "HEAD" || chunk.len() < self.min_bytes {
            return Ok(PluginAction::Continue);
        }
        if let Some(sc) = ctx.response_status {
            if sc.is_informational()
                || sc == StatusCode::NO_CONTENT
                || sc == StatusCode::PARTIAL_CONTENT
                || sc == StatusCode::NOT_MODIFIED
            {
                return Ok(PluginAction::Continue);
            }
        }
        // Never double-compress if upstream already encoded response
        if ctx.response_headers.contains_key(header::CONTENT_ENCODING) {
            return Ok(PluginAction::Continue);
        }
        if !self.is_compressible_mime(&ctx.response_headers) {
            return Ok(PluginAction::Continue);
        }

        // Always append `Vary: Accept-Encoding` for compressible resources so CDN/browser caches key properly
        append_vary_accept_encoding(&mut ctx.response_headers);

        let Some(algo) = self.negotiate(&ctx.request_headers) else {
            return Ok(PluginAction::Continue);
        };

        if let Some(compressed) = self.compress_bytes(algo, chunk) {
            if compressed.len() < chunk.len() {
                *chunk = Bytes::from(compressed);
                ctx.bytes_out = chunk.len() as u64;
                ctx.response_headers
                    .insert(header::CONTENT_ENCODING, HeaderValue::from_static(algo.token()));
                ctx.response_headers.remove(header::TRANSFER_ENCODING);
                if let Ok(cl) = HeaderValue::from_str(&chunk.len().to_string()) {
                    ctx.response_headers.insert(header::CONTENT_LENGTH, cl);
                }
                // Weaken strong ETag per RFC 9110 §8.8.3 when representation encoding changes
                if let Some(etag) = ctx
                    .response_headers
                    .get(header::ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned)
                {
                    if etag.starts_with('"') {
                        if let Ok(weak) = HeaderValue::from_str(&format!("W/{etag}")) {
                            ctx.response_headers.insert(header::ETAG, weak);
                        }
                    }
                }
                ctx.add_tag(format!("compress:{}", algo.token()));
            }
        }

        Ok(PluginAction::Continue)
    }
}

fn append_vary_accept_encoding(headers: &mut HeaderMap) {
    let already_has = headers
        .get_all(header::VARY)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|s| {
            s.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("accept-encoding") || t.trim() == "*")
        });
    if !already_has {
        if let Some(existing) = headers
            .get(header::VARY)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned)
        {
            if let Ok(merged) = HeaderValue::from_str(&format!("{existing}, Accept-Encoding")) {
                headers.insert(header::VARY, merged);
                return;
            }
        }
        headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::io::Read;

    #[test]
    fn test_accept_encoding_negotiation_and_roundtrip_gzip_zstd_brotli() {
        let plugin = CompressPlugin::new(
            "comp",
            None,
            &["zstd".into(), "br".into(), "gzip".into()],
            64,
            None,
            &["application/json".into(), "text/".into()],
        )
        .unwrap();

        // 1. Server priority wins on equal q=1.0 (`gzip, br, zstd` -> `zstd`)
        let mut h = HeaderMap::new();
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, deflate, br, zstd"),
        );
        assert_eq!(plugin.negotiate(&h), Some(EncodingAlgo::Zstd));

        // 2. Client explicit q-weight respected (`br;q=1.0, zstd;q=0.5` -> `br`; `zstd;q=0` -> skipped)
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("zstd;q=0, br;q=0.9, gzip;q=0.5"),
        );
        assert_eq!(plugin.negotiate(&h), Some(EncodingAlgo::Brotli));

        // 3. Round-trip compress + decompress for Gzip, Zstd, and Brotli
        let sample = r#"{"service":"ferry-agw","message":"high-performance response compression test payload!","items":[1,2,3,4,5,6,7,8,9,10]}"#
            .repeat(8);
        let raw = sample.as_bytes();

        // Gzip
        let gz = plugin.compress_bytes(EncodingAlgo::Gzip, raw).unwrap();
        assert!(gz.len() < raw.len());
        let mut gz_out = Vec::new();
        GzDecoder::new(&gz[..]).read_to_end(&mut gz_out).unwrap();
        assert_eq!(gz_out, raw);

        // Zstd
        let zs = plugin.compress_bytes(EncodingAlgo::Zstd, raw).unwrap();
        assert!(zs.len() < raw.len());
        let zs_out = zstd::stream::decode_all(&zs[..]).unwrap();
        assert_eq!(zs_out, raw);

        // Brotli
        let br = plugin.compress_bytes(EncodingAlgo::Brotli, raw).unwrap();
        assert!(br.len() < raw.len());
        let mut br_out = Vec::new();
        brotli::Decompressor::new(&br[..], 4096)
            .read_to_end(&mut br_out)
            .unwrap();
        assert_eq!(br_out, raw);
    }
}
