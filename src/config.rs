//! Settings file and key file.
//!
//! The config file holds command-line options, one per line, without the
//! dashes. Options before any `[section]` apply to every command; options
//! under `[node]`, `[share]`, `[irc]`... apply only to that command. They are
//! read first, so options typed on the command line come after them: a
//! single-value option on the command line wins, repeatable ones add up.
//!
//! ```text
//! epoch 300
//! peer 203.0.113.5:7000
//!
//! [node]
//! key ~/.config/epochnet/key
//! udp 0.0.0.0:7000
//! name alice
//! ```
//!
//! Default location: `$XDG_CONFIG_HOME/epochnet/config`, else
//! `~/.config/epochnet/config`. `--config <file>` picks another one,
//! `--no-config` skips it.

use epochnet::Identity;
use std::path::{Path, PathBuf};

pub fn config_dir() -> Option<PathBuf> {
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME").filter(|x| !x.is_empty()) {
        return Some(PathBuf::from(x).join("epochnet"));
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config").join("epochnet"))
}

/// `~/x` → `$HOME/x`.
pub fn expand(p: &str) -> PathBuf {
    match (p.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(h)) => PathBuf::from(h).join(rest),
        _ => PathBuf::from(p),
    }
}

/// Turn the lines of a config file into options for `command`.
pub fn parse(text: &str, command: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut section: Option<String> = None;
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(s) = line.strip_prefix('[') {
            let s = s.strip_suffix(']').ok_or(format!("line {}: [section] not closed", n + 1))?;
            section = Some(s.trim().to_string());
            continue;
        }
        if section.as_deref().is_some_and(|s| s != command) {
            continue;
        }
        let (k, v) = match line.split_once(char::is_whitespace) {
            Some((k, v)) => (k, Some(v.trim())),
            None => (line, None),
        };
        let k = k.trim_start_matches('-');
        if k.is_empty() {
            return Err(format!("line {}: no option name", n + 1));
        }
        out.push(format!("--{k}"));
        if let Some(v) = v {
            // paths in the file may start with ~
            let v = if v.starts_with("~/") { expand(v).to_string_lossy().into_owned() } else { v.to_string() };
            out.push(v);
        }
    }
    Ok(out)
}

/// The options from the config file followed by those given, minus
/// `--config`/`--no-config` themselves.
pub fn with_config(command: &str, args: &[String]) -> Result<Vec<String>, String> {
    let mut given = Vec::new();
    let mut file: Option<PathBuf> = config_dir().map(|d| d.join("config"));
    let mut explicit = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--no-config" => file = None,
            "--config" => {
                file = Some(expand(it.next().ok_or("--config needs a file")?));
                explicit = true;
            }
            _ => given.push(a.clone()),
        }
    }
    let mut out = Vec::new();
    if let Some(f) = file {
        match std::fs::read_to_string(&f) {
            Ok(text) => out = parse(&text, command).map_err(|e| format!("{}: {e}", f.display()))?,
            Err(e) if explicit || e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("{}: {e}", f.display()));
            }
            Err(_) => {}
        }
    }
    out.extend(given);
    Ok(out)
}

/// `--key` takes the 64 hex characters from `keygen`, or a file holding them.
pub fn load_identity(key: Option<&str>) -> Result<Identity, String> {
    let Some(k) = key else { return Ok(Identity::generate()) };
    let hex_text = if k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()) {
        k.to_string()
    } else {
        let p = expand(k);
        std::fs::read_to_string(&p).map_err(|e| format!("--key {}: {e}", p.display()))?.trim().to_string()
    };
    let bytes: [u8; 32] = hex::decode(&hex_text)
        .map_err(|_| "--key: not hex (use the secret from `epochnet keygen`, or a file holding it)")?
        .try_into()
        .map_err(|_| "--key: must be 32 bytes")?;
    Ok(Identity::from_secret(bytes))
}

/// Write a secret key file readable only by its owner. Never overwrites.
pub fn save_key(path: &Path, id: &Identity) -> Result<(), String> {
    use std::io::Write;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    writeln!(f, "{}", hex::encode(id.secret_bytes())).map_err(|e| e.to_string())
}

pub const STARTER: &str = "# epochnet settings: command-line options, one per line, without the dashes.
# Options typed on the command line are added after these (and win).
# Lines before any [section] apply to every command.

epoch 300
# peer 203.0.113.5:7000     # a node to join through (repeatable)

[node]
key ~/.config/epochnet/key
# udp 0.0.0.0:7000
# raw all                   # also run straight on every Ethernet cable (root)
# name alice
names ~/.config/epochnet/pins
# tun ek0                   # virtual network interface (root)

# Apps get a fresh identity each run unless you give them a key of their own
# (two programs must never share one key at the same time):
# [share]
# key ~/.config/epochnet/share.key
# name files
";

/// `epochnet init`: create the key and a starter config if they're missing.
pub fn init() -> Result<(), String> {
    let dir = config_dir().ok_or("no home folder")?;
    let key = dir.join("key");
    if key.exists() {
        println!("key     {} (already there)", key.display());
    } else {
        let id = Identity::generate();
        save_key(&key, &id)?;
        println!("key     {} (new)", key.display());
    }
    let id = load_identity(Some(&key.to_string_lossy()))?;
    let cfg = dir.join("config");
    if cfg.exists() {
        println!("config  {} (already there)", cfg.display());
    } else {
        let home_default = expand("~/.config/epochnet");
        let text = if dir == home_default {
            STARTER.to_string()
        } else {
            STARTER.replace("~/.config/epochnet", &dir.to_string_lossy())
        };
        std::fs::write(&cfg, text).map_err(|e| format!("{}: {e}", cfg.display()))?;
        println!("config  {} (new; edit it)", cfg.display());
    }
    println!("card    {}", id.card());
    println!("now `epochnet node` uses this identity and these settings");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections_and_flags() {
        let text = "epoch 60\npeer 1.2.3.4:5 # comment\n\n[node]\nname alice\nraw all\n[share]\nname files\n";
        assert_eq!(parse(text, "node").unwrap(), ["--epoch", "60", "--peer", "1.2.3.4:5", "--name", "alice", "--raw", "all"]);
        assert_eq!(parse(text, "share").unwrap(), ["--epoch", "60", "--peer", "1.2.3.4:5", "--name", "files"]);
        assert_eq!(parse(text, "ping").unwrap(), ["--epoch", "60", "--peer", "1.2.3.4:5"]);
        assert!(parse("[node\n", "node").is_err());
    }

    #[test]
    fn key_from_hex_or_file() {
        let id = Identity::generate();
        let hex_key = hex::encode(id.secret_bytes());
        assert_eq!(load_identity(Some(&hex_key)).unwrap().card(), id.card());
        let dir = std::env::temp_dir().join(format!("epochnet-key-{}", std::process::id()));
        let p = dir.join("key");
        save_key(&p, &id).unwrap();
        assert!(save_key(&p, &id).is_err(), "never overwrites a key");
        assert_eq!(load_identity(Some(&p.to_string_lossy())).unwrap().card(), id.card());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
