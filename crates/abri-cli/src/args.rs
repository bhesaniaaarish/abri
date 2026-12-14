// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Minimal argument parser: `--name value`, `--name=value`, boolean flags and positionals.

use crate::error::{usage, CliResult};

/// Parsed arguments of one command.
#[derive(Debug)]
pub struct Parsed {
    opts: Vec<(String, String)>,
    flags: Vec<String>,
    pos: Vec<String>,
}

impl Parsed {
    /// Parses `args`. Names in `bool_flags` take no value; every other `--name` takes one.
    pub fn parse(args: &[String], bool_flags: &[&str]) -> CliResult<Self> {
        let mut p = Parsed {
            opts: Vec::new(),
            flags: Vec::new(),
            pos: Vec::new(),
        };
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            i += 1;
            if let Some(rest) = a.strip_prefix("--") {
                if rest.is_empty() {
                    p.pos.extend(args[i..].iter().cloned());
                    break;
                }
                if let Some((k, v)) = rest.split_once('=') {
                    if bool_flags.contains(&k) {
                        return Err(usage(format!("option --{k} takes no value")));
                    }
                    p.opts.push((k.to_string(), v.to_string()));
                } else if bool_flags.contains(&rest) {
                    p.flags.push(rest.to_string());
                } else {
                    let v = args
                        .get(i)
                        .ok_or_else(|| usage(format!("option --{rest} needs a value")))?;
                    i += 1;
                    p.opts.push((rest.to_string(), v.clone()));
                }
            } else {
                p.pos.push(a.clone());
            }
        }
        Ok(p)
    }

    /// Takes an optional single-valued option.
    pub fn opt(&mut self, name: &str) -> CliResult<Option<String>> {
        let mut found: Vec<String> = Vec::new();
        self.opts.retain(|(k, v)| {
            if k == name {
                found.push(v.clone());
                false
            } else {
                true
            }
        });
        match found.len() {
            0 => Ok(None),
            1 => Ok(found.pop()),
            _ => Err(usage(format!("option --{name} given more than once"))),
        }
    }

    /// Takes a required single-valued option.
    pub fn req(&mut self, name: &str) -> CliResult<String> {
        self.opt(name)?
            .ok_or_else(|| usage(format!("missing required option --{name}")))
    }

    /// Takes every occurrence of a repeatable option.
    pub fn all(&mut self, name: &str) -> Vec<String> {
        let mut found = Vec::new();
        self.opts.retain(|(k, v)| {
            if k == name {
                found.push(v.clone());
                false
            } else {
                true
            }
        });
        found
    }

    /// Takes a boolean flag.
    pub fn flag(&mut self, name: &str) -> bool {
        let before = self.flags.len();
        self.flags.retain(|f| f != name);
        self.flags.len() != before
    }

    /// Takes the first positional argument.
    pub fn positional(&mut self) -> Option<String> {
        if self.pos.is_empty() {
            None
        } else {
            Some(self.pos.remove(0))
        }
    }

    /// Fails when anything was not consumed.
    pub fn done(self) -> CliResult {
        if let Some((k, _)) = self.opts.first() {
            return Err(usage(format!("unknown option --{k}")));
        }
        if let Some(f) = self.flags.first() {
            return Err(usage(format!("unknown flag --{f}")));
        }
        if let Some(p) = self.pos.first() {
            return Err(usage(format!("unexpected argument {p:?}")));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_options_flags_and_positionals() {
        let mut p = Parsed::parse(
            &v(&[
                "--out", "x", "--to=a", "--to", "b", "--force", "file", "--in", "-",
            ]),
            &["force"],
        )
        .unwrap();
        assert_eq!(p.req("out").unwrap(), "x");
        assert_eq!(p.all("to"), v(&["a", "b"]));
        assert!(p.flag("force"));
        assert!(!p.flag("force"));
        assert_eq!(p.req("in").unwrap(), "-");
        assert_eq!(p.positional().as_deref(), Some("file"));
        p.done().unwrap();
    }

    #[test]
    fn rejects_unknown_missing_and_duplicate() {
        assert!(Parsed::parse(&v(&["--out"]), &[]).is_err());
        let mut p = Parsed::parse(&v(&["--a", "1", "--a", "2"]), &[]).unwrap();
        assert!(p.opt("a").is_err());
        let p = Parsed::parse(&v(&["--zzz", "1"]), &[]).unwrap();
        assert!(p.done().is_err());
        let mut p = Parsed::parse(&v(&[]), &[]).unwrap();
        assert!(p.req("out").is_err());
        assert!(Parsed::parse(&v(&["--force=1"]), &["force"]).is_err());
    }
}
