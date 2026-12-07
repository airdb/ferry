use crate::schema::FerryConfig;
use crate::validate::validate_config;
use async_trait::async_trait;
use ferry_core::ProxyError;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[async_trait]
pub trait ConfigStore: Send + Sync {
    async fn load_snapshot(&self) -> Result<FerryConfig, ProxyError>;
}

#[derive(Debug, Clone)]
pub struct FileConfigStore {
    path: PathBuf,
}

impl FileConfigStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load_sync(&self) -> Result<FerryConfig, ProxyError> {
        let content = std::fs::read_to_string(&self.path).map_err(|e| {
            ProxyError::Config(format!(
                "failed reading config '{}': {e}",
                self.path.display()
            ))
        })?;
        let mut cfg: FerryConfig = toml::from_str(&content).map_err(|e| {
            ProxyError::Config(format!(
                "failed parsing TOML '{}': {e}",
                self.path.display()
            ))
        })?;
        cfg.normalize();
        validate_config(&cfg)?;
        Ok(cfg)
    }

    pub fn modified_time(&self) -> Option<SystemTime> {
        std::fs::metadata(&self.path).ok()?.modified().ok()
    }
}

#[async_trait]
impl ConfigStore for FileConfigStore {
    async fn load_snapshot(&self) -> Result<FerryConfig, ProxyError> {
        self.load_sync()
    }
}
