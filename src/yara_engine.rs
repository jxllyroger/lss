use crate::config::{append_log, Paths, DEFAULT_YARA_FEED};
use anyhow::{anyhow, Context, Result};
use regex::Regex;
use serde::Deserialize;
use std::fs;
use std::io::Read;
use std::path::Path;
use yara_x::{Compiler, Rules, Scanner};

#[derive(Deserialize)]
struct GithubRelease {
    assets: Vec<GithubAsset>,
}

#[derive(Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

/// Compile local_guard.yar and all downloaded feed .yar files into combined.yarac
pub fn compile_all_rules(paths: &Paths) -> Result<usize> {
    paths.ensure_user_dirs()?;
    let mut compiler = Compiler::new();
    let mut count = 0usize;

    if paths.local_yar.exists() {
        let src = fs::read_to_string(&paths.local_yar)
            .with_context(|| format!("Reading {}", paths.local_yar.display()))?;
        compiler
            .add_source(src.as_str())
            .map_err(|e| anyhow!("local_guard.yar compile error: {e}"))?;
        count += 1;
    }

    if paths.yara_feeds_dir.exists() {
        let mut entries: Vec<_> = fs::read_dir(&paths.yara_feeds_dir)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                matches!(
                    p.extension().and_then(|x| x.to_str()),
                    Some("yar" | "yara")
                )
            })
            .collect();
        entries.sort();

        for feed in entries {
            let src = fs::read_to_string(&feed)
                .with_context(|| format!("Reading feed {}", feed.display()))?;
            compiler
                .add_source(src.as_str())
                .map_err(|e| anyhow!("Feed {} compile error: {e}", feed.display()))?;
            count += 1;
        }
    }

    let rules = compiler.build();
    let serialized = rules.serialize()?;
    let tmp_out = paths.combined_yarac.with_extension("yarac.tmp");
    fs::write(&tmp_out, serialized)?;
    fs::rename(&tmp_out, &paths.combined_yarac)?;
    Ok(count)
}

/// Validate a YARA source snippet in-memory without writing to disk
pub fn validate_yar_source(src: &str) -> Result<()> {
    let mut compiler = Compiler::new();
    compiler
        .add_source(src)
        .map_err(|e| anyhow!("{e}"))?;
    let _ = compiler.build();
    Ok(())
}

/// Pull remote feeds from yara-sources.txt and recompile combined.yarac
pub fn update_feeds_and_compile(paths: &Paths) -> Result<String> {
    paths.ensure_user_dirs()?;
    if !paths.sources_file.exists() {
        fs::write(&paths.sources_file, format!("{DEFAULT_YARA_FEED}\n"))?;
    }

    // Download into a staging directory so a failed fetch keeps the old feeds.
    let staging = paths.yara_dir.join("feeds.new");
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)?;

    let raw_sources = fs::read_to_string(&paths.sources_file)?;
    let mut idx = 0usize;

    for line in raw_sources.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if clean.is_empty() {
            continue;
        }
        idx += 1;

        let download_url = if let Some((api_url, pattern)) = clean.split_once('|') {
            let re = Regex::new(pattern).with_context(|| format!("Invalid feed regex: {pattern}"))?;
            let release: GithubRelease = ureq::get(api_url)
                .header("User-Agent", "linux-sec-suite/2.0")
                .call()?
                .body_mut()
                .read_json()?;
            release
                .assets
                .into_iter()
                .find(|a| re.is_match(&a.name))
                .map(|a| a.browser_download_url)
                .ok_or_else(|| anyhow!("No release asset matched pattern '{pattern}'"))?
        } else {
            clean.to_string()
        };

        let mut bytes = Vec::new();
        ureq::get(&download_url)
            .header("User-Agent", "linux-sec-suite/2.0")
            .call()?
            .body_mut()
            .as_reader()
            .read_to_end(&mut bytes)?;

        let out_yar = staging.join(format!("feed_{idx}.yar"));
        if bytes.starts_with(b"PK\x03\x04") {
            let cursor = std::io::Cursor::new(bytes);
            let mut archive = zip::ZipArchive::new(cursor)?;
            for i in 0..archive.len() {
                let mut file = archive.by_index(i)?;
                let name = file.name().to_string();
                if name.ends_with(".yar") || name.ends_with(".yara") {
                    let mut content = String::new();
                    file.read_to_string(&mut content)?;
                    fs::write(&out_yar, content)?;
                    break;
                }
            }
        } else {
            fs::write(&out_yar, bytes)?;
        }
    }

    let _ = fs::remove_dir_all(&paths.yara_feeds_dir);
    fs::rename(&staging, &paths.yara_feeds_dir)?;

    let compiled = compile_all_rules(paths)?;
    let hash_count = update_hash_feed(paths);
    let msg = format!("Compiled {compiled} YARA source(s) + {hash_count} MalwareBazaar SHA-256 hashes.");
    let _ = append_log(&paths.log_file, "INFO", "YARA-UPDATE", &msg);
    Ok(msg)
}

pub fn update_hash_feed(paths: &Paths) -> usize {
    let url = format!("https://{}.{}.{}/export/txt/sha256/recent/", "bazaar", "abuse", "ch");
    let Ok(mut resp) = ureq::get(&url).header("User-Agent", "linux-sec-suite/2.2").call() else {
        return 0;
    };
    let Ok(body) = resp.body_mut().read_to_string() else {
        return 0;
    };
    let hashes: Vec<String> = body
        .lines()
        .map(|l| l.trim().to_lowercase())
        .filter(|l| l.len() == 64 && l.chars().all(|c| c.is_ascii_hexdigit()))
        .collect();
    if !hashes.is_empty() {
        let _ = fs::write(&paths.hash_db_file, hashes.join("\n") + "\n");
    }
    hashes.len()
}

pub fn load_hash_db(paths: &Paths) -> std::collections::HashSet<String> {
    fs::read_to_string(&paths.hash_db_file)
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_lowercase())
        .filter(|l| l.len() == 64)
        .collect()
}

pub fn load_compiled_rules(paths: &Paths) -> Result<Rules> {
    if !paths.combined_yarac.exists() {
        compile_all_rules(paths)?;
    }
    let data = fs::read(&paths.combined_yarac)
        .with_context(|| format!("Reading {}", paths.combined_yarac.display()))?;
    let rules = Rules::deserialize(&data)?;
    Ok(rules)
}

/// Scan an arbitrary byte buffer against loaded Rules and return matched rule identifiers
pub fn scan_bytes(rules: &Rules, data: &[u8]) -> Vec<String> {
    let mut scanner = Scanner::new(rules);
    match scanner.scan(data) {
        Ok(results) => results
            .matching_rules()
            .map(|r| r.identifier().to_string())
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Scan a file path on disk
pub fn scan_file(rules: &Rules, path: &Path) -> Vec<String> {
    match fs::read(path) {
        Ok(data) => scan_bytes(rules, &data),
        Err(_) => Vec::new(),
    }
}
