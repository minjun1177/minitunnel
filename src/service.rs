//! Registering a tunnel as a systemd service.
//!
//! Linux only, on purpose: it writes a unit file and lets `systemctl` do the
//! rest, which is the whole job on a systemd host and nothing like the job on
//! any other kind of host.

/// What to install, in the terms the unit file needs.
pub struct Spec {
    /// Unit name without the `.service` suffix.
    pub name: String,
    /// Install under `~/.config/systemd/user` instead of system-wide.
    pub user_unit: bool,
    /// `User=` for the service (system units only).
    pub run_as: Option<String>,
    /// The minitunnel command line to run, e.g. `["server", "--config", "..."]`.
    pub command: Vec<String>,
}

#[cfg(target_os = "linux")]
pub use linux::{install, status, uninstall};

#[cfg(target_os = "linux")]
mod linux {
    use super::Spec;
    use anyhow::{bail, Context, Result};
    use std::path::PathBuf;
    use std::process::Command;

    pub fn install(spec: &Spec) -> Result<()> {
        let role = spec.command.first().map(String::as_str).unwrap_or_default();
        if !matches!(role, "server" | "client") {
            bail!(
                "say what to run after `--`, starting with `server` or `client`, e.g.\n  \
                 minitunnel service install -- server --config /etc/minitunnel.toml"
            );
        }
        let exe = std::env::current_exe().context("finding this executable")?;
        let exe = exe.canonicalize().unwrap_or(exe);
        let path = unit_path(spec)?;

        let unit = unit_file(spec, &exe.to_string_lossy(), role);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("creating {}", dir.display()))?;
        }
        std::fs::write(&path, unit).map_err(|e| permission_hint(e, &path, spec.user_unit))?;
        println!("wrote {}", path.display());

        systemctl(spec.user_unit, &["daemon-reload"])?;
        systemctl(spec.user_unit, &["enable", "--now", &unit_name(spec)])?;
        println!("enabled and started {}", unit_name(spec));
        println!(
            "  logs:   journalctl {}-u {} -f",
            if spec.user_unit { "--user " } else { "" },
            unit_name(spec)
        );
        // A unit pointing at a build directory works until the next cargo clean.
        if exe.starts_with("/tmp") || exe.to_string_lossy().contains("/target/") {
            println!(
                "  note:   the unit runs {}, so keep that path in place \
                 (copy the binary to /usr/local/bin and reinstall to change it)",
                exe.display()
            );
        }
        Ok(())
    }

    pub fn uninstall(name: &str, user_unit: bool) -> Result<()> {
        let spec = Spec {
            name: name.to_string(),
            user_unit,
            run_as: None,
            command: Vec::new(),
        };
        let unit = unit_name(&spec);
        // Keep going if it was already stopped: the goal is that it is gone.
        let _ = systemctl(user_unit, &["disable", "--now", &unit]);
        let path = unit_path(&spec)?;
        match std::fs::remove_file(&path) {
            Ok(()) => println!("removed {}", path.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!("no unit at {}", path.display())
            }
            Err(e) => return Err(permission_hint(e, &path, user_unit)),
        }
        systemctl(user_unit, &["daemon-reload"])?;
        Ok(())
    }

    pub fn status(name: &str, user_unit: bool) -> Result<()> {
        let spec = Spec {
            name: name.to_string(),
            user_unit,
            run_as: None,
            command: Vec::new(),
        };
        // `status` exits non-zero for a stopped unit, which is an answer, not a
        // failure, so its exit code is not checked.
        let mut cmd = Command::new("systemctl");
        if user_unit {
            cmd.arg("--user");
        }
        cmd.args(["status", "--no-pager", &unit_name(&spec)]);
        cmd.status().context("running systemctl status")?;
        Ok(())
    }

    fn unit_name(spec: &Spec) -> String {
        format!("{}.service", spec.name)
    }

    fn unit_path(spec: &Spec) -> Result<PathBuf> {
        if !spec.user_unit {
            return Ok(PathBuf::from("/etc/systemd/system").join(unit_name(spec)));
        }
        let home = std::env::var_os("HOME").context("HOME is not set, so --user has no home to write to")?;
        Ok(PathBuf::from(home).join(".config/systemd/user").join(unit_name(spec)))
    }

    fn unit_file(spec: &Spec, exe: &str, role: &str) -> String {
        let exec: String = std::iter::once(exe.to_string())
            .chain(spec.command.iter().map(|a| quote(a)))
            .collect::<Vec<_>>()
            .join(" ");

        let mut out = String::new();
        out.push_str(&format!(
            "[Unit]\n\
             Description=minitunnel {role}\n\
             After=network-online.target\n\
             Wants=network-online.target\n\n\
             [Service]\n\
             Type=simple\n\
             ExecStart={exec}\n\
             Restart=always\n\
             RestartSec=2\n"
        ));
        if !spec.user_unit {
            if let Some(user) = &spec.run_as {
                out.push_str(&format!("User={user}\n"));
            }
            // Lets an unprivileged user bind :443 without extra setup, and
            // stops the service from gaining anything beyond that.
            out.push_str("AmbientCapabilities=CAP_NET_BIND_SERVICE\n");
            out.push_str("NoNewPrivileges=true\n");
        }
        out.push_str(&format!(
            "\n[Install]\nWantedBy={}\n",
            if spec.user_unit { "default.target" } else { "multi-user.target" }
        ));
        out
    }

    /// systemd's own quoting: double quotes, with backslashes and quotes escaped.
    fn quote(arg: &str) -> String {
        if !arg.is_empty() && arg.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\' && b != b'$' && b != b'%') {
            return arg.to_string();
        }
        let escaped: String = arg
            .chars()
            .flat_map(|c| match c {
                '"' | '\\' => vec!['\\', c],
                c => vec![c],
            })
            .collect();
        format!("\"{escaped}\"")
    }

    fn systemctl(user_unit: bool, args: &[&str]) -> Result<()> {
        let mut cmd = Command::new("systemctl");
        if user_unit {
            cmd.arg("--user");
        }
        cmd.args(args);
        let status = cmd
            .status()
            .context("running systemctl (is this a systemd host?)")?;
        if !status.success() {
            bail!("systemctl {} failed with {status}", args.join(" "));
        }
        Ok(())
    }

    /// Turns "permission denied" into the instruction that fixes it.
    fn permission_hint(e: std::io::Error, path: &std::path::Path, user_unit: bool) -> anyhow::Error {
        if e.kind() == std::io::ErrorKind::PermissionDenied && !user_unit {
            return anyhow::anyhow!(
                "no permission to write {} — run this with sudo, or use --user for a unit \
                 that belongs to your login",
                path.display()
            );
        }
        anyhow::Error::new(e).context(format!("writing {}", path.display()))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn spec() -> Spec {
            Spec {
                name: "minitunnel".into(),
                user_unit: false,
                run_as: Some("tunnel".into()),
                command: vec!["server".into(), "--token".into(), "a b".into()],
            }
        }

        #[test]
        fn writes_a_unit_that_says_what_to_run() {
            let unit = unit_file(&spec(), "/usr/local/bin/minitunnel", "server");
            assert!(unit.contains("ExecStart=/usr/local/bin/minitunnel server --token \"a b\"\n"));
            assert!(unit.contains("Restart=always"));
            assert!(unit.contains("User=tunnel"));
            assert!(unit.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE"));
            assert!(unit.contains("WantedBy=multi-user.target"));
        }

        /// A user unit may not set User= or ask for capabilities; systemd
        /// refuses to start one that does.
        #[test]
        fn a_user_unit_leaves_out_what_it_may_not_have() {
            let mut s = spec();
            s.user_unit = true;
            let unit = unit_file(&s, "/home/me/bin/minitunnel", "client");
            assert!(!unit.contains("User="));
            assert!(!unit.contains("AmbientCapabilities"));
            assert!(unit.contains("WantedBy=default.target"));
        }

        #[test]
        fn quotes_only_what_needs_it() {
            assert_eq!(quote("server"), "server");
            assert_eq!(quote("--listen"), "--listen");
            assert_eq!(quote("a b"), "\"a b\"");
            assert_eq!(quote("say \"hi\""), "\"say \\\"hi\\\"\"");
            assert_eq!(quote("back\\slash"), "\"back\\\\slash\"");
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod other {
    use super::Spec;
    use anyhow::{bail, Result};

    fn unsupported() -> anyhow::Error {
        anyhow::anyhow!(
            "`minitunnel service` registers a systemd unit and is Linux only.\n\
             On Windows, run it at boot with Task Scheduler:\n  \
             schtasks /create /tn minitunnel /sc onstart /ru SYSTEM \\\n    \
             /tr \"\\\"C:\\\\path\\\\minitunnel.exe\\\" server --config C:\\\\path\\\\server.toml\""
        )
    }

    pub fn install(_spec: &Spec) -> Result<()> {
        bail!(unsupported())
    }
    pub fn uninstall(_name: &str, _user_unit: bool) -> Result<()> {
        bail!(unsupported())
    }
    pub fn status(_name: &str, _user_unit: bool) -> Result<()> {
        bail!(unsupported())
    }
}

#[cfg(not(target_os = "linux"))]
pub use other::{install, status, uninstall};
