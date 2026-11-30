use aegis_core::{
    classify_remote_ipv4, GeoIpResolution, OfflineMmdbReader, MAX_MMDB_FILE_BYTES,
};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

const UNEXPANDED_GEOIP_HINT: &str = r"%LOCALAPPDATA%\AEGIS-LAN\geoip";

#[derive(Debug, Clone)]
pub struct LocalGeoIpEngine {
    geoip_dir: Option<PathBuf>,
    loaded_filename: Option<String>,
    reader: Option<OfflineMmdbReader>,
}

impl LocalGeoIpEngine {
    pub fn from_optional_base_dir(base_dir: Option<&Path>) -> Self {
        let geoip_dir = base_dir.map(|dir| dir.join("geoip"));
        let mut engine = Self {
            geoip_dir,
            loaded_filename: None,
            reader: None,
        };
        engine.try_reload_database();
        engine
    }

    pub fn from_base_dir(base_dir: &Path) -> Self {
        Self::from_optional_base_dir(Some(base_dir))
    }

    pub fn directory_hint(&self) -> String {
        UNEXPANDED_GEOIP_HINT.to_owned()
    }

    pub fn is_loaded(&self) -> bool {
        self.reader.is_some()
    }

    pub fn loaded_filename(&self) -> Option<String> {
        self.loaded_filename.clone()
    }

    pub fn try_reload_database(&mut self) {
        if self.reader.is_some() {
            return;
        }
        let Some(ref geoip_dir) = self.geoip_dir else {
            return;
        };
        let Ok(entries) = std::fs::read_dir(geoip_dir) else {
            return;
        };

        let mut candidates: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|path| {
                path.is_file()
                    && path
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .map(|ext| ext.eq_ignore_ascii_case("mmdb"))
                        .unwrap_or(false)
            })
            .collect();

        candidates.sort();

        for path in candidates {
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            if meta.len() < 64 || meta.len() > (MAX_MMDB_FILE_BYTES as u64) {
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            if let Some(parsed_reader) = OfflineMmdbReader::from_bytes(bytes) {
                self.loaded_filename = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_owned);
                self.reader = Some(parsed_reader);
                return;
            }
        }
    }

    pub fn resolve(&self, ip: Ipv4Addr) -> GeoIpResolution {
        match self.reader.as_ref() {
            Some(mmdb) => mmdb.resolve_ipv4(ip),
            None => classify_remote_ipv4(ip),
        }
    }
}
