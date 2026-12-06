//! The `share-edge` command.

use serde_json::json;
use share_edge::config::{self, Config, DnsMode, TlsSource};
use share_edge::{admin, cloudflare::Cloudflare, dns, net};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
usage: share-edge [--config FILE] COMMAND

commands:
  serve                    run the edge (the default)
  check                    check the config, the Cloudflare token and zone, and the
                           public address; changes nothing
  admin EMAIL USERNAME     portal: make an admin (or let one back in); prints a link to
                           set the password
  invite NAME [--hours N]  make a one-time sign-in code for NAME
  users                    list accounts
  revoke NAME              sign NAME out everywhere and stop their tunnels
  tunnels                  list live tunnels
  health                   exit 0 when the running edge answers (for Docker)
  version                  print the version

--config defaults to $SHARE_EDGE_CONFIG, then /etc/share-edge/share-edge.toml.
The Cloudflare token can come from $CLOUDFLARE_API_TOKEN instead of the file.
Logging: RUST_LOG=debug for more detail.";

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help" || a == "help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let config_path = match args.iter().position(|a| a == "--config") {
        Some(i) if i + 1 < args.len() => {
            let p = args.remove(i + 1);
            args.remove(i);
            PathBuf::from(p)
        }
        Some(_) => return fail("--config needs a file"),
        None => std::env::var_os("SHARE_EDGE_CONFIG").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(config::DEFAULT_PATH)),
    };
    let cmd = args.first().cloned().unwrap_or_else(|| "serve".into());
    if cmd == "version" {
        println!("share-edge {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_target(false)
        // Plain text when not on a terminal (docker logs, journald, files).
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .init();
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cfg = match Config::load(&config_path) {
        Ok(c) => c,
        Err(e) => return fail(&format!("config: {e}")),
    };
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => return fail(&e.to_string()),
    };
    let sock = cfg.admin_socket();
    let arg1 = args.get(1).cloned().unwrap_or_default();
    let result: Result<(), String> = rt.block_on(async {
        match cmd.as_str() {
            "serve" => share_edge::serve(cfg).await.map_err(|e| e.to_string()),
            "check" => check(&cfg).await,
            "health" => admin::call(&sock, json!({"cmd": "ping"}))
                .await
                .map_err(|e| e.to_string())
                .and_then(|v| if v["tls"].as_bool() == Some(true) { Ok(()) } else { Err("running, still getting its certificate".into()) }),
            "invite" => {
                if arg1.is_empty() {
                    return Err("usage: share-edge invite NAME [--hours N]".into());
                }
                let hours = args.iter().position(|a| a == "--hours").and_then(|i| args.get(i + 1)).and_then(|h| h.parse::<u64>().ok());
                let v = admin::call(&sock, json!({"cmd": "invite", "login": arg1, "hours": hours})).await.map_err(|e| e.to_string())?;
                let (login, code, domain) = (v["login"].as_str().unwrap_or(""), v["code"].as_str().unwrap_or(""), v["domain"].as_str().unwrap_or(""));
                println!("Invite for {login}: works once, until {}.\n", v["expires"].as_str().unwrap_or("?"));
                println!("On {login}'s computer, with kiri built for this edge:");
                println!("    kiri share login --dev {login}:{code}\n");
                println!("With stock kiri (once; it remembers the edge only if you add \"server\" to ~/.kiri/share.json):");
                println!("    KIRI_SHARE_SERVER={domain} kiri share login --dev {login}:{code}");
                Ok(())
            }
            "admin" => {
                let arg2 = args.get(2).cloned().unwrap_or_default();
                if arg1.is_empty() || arg2.is_empty() {
                    return Err("usage: share-edge admin EMAIL USERNAME".into());
                }
                let v = admin::call(&sock, json!({"cmd": "portal-admin", "email": arg1, "username": arg2})).await.map_err(|e| e.to_string())?;
                println!("Open this link to set the password (works once, until {}):\n", v["expires"].as_str().unwrap_or("?"));
                println!("    {}", v["link"].as_str().unwrap_or(""));
                Ok(())
            }
            "users" => {
                let v = admin::call(&sock, json!({"cmd": "users"})).await.map_err(|e| e.to_string())?;
                let users = v["users"].as_array().cloned().unwrap_or_default();
                if users.is_empty() {
                    println!("No accounts yet.");
                }
                println!("{:<20} {:<7} {:>7} {:>12}  reserved names", "account", "via", "devices", "this month");
                for u in users {
                    println!(
                        "{:<20} {:<7} {:>7} {:>12}  {}",
                        u["login"].as_str().unwrap_or(""),
                        u["via"].as_str().unwrap_or(""),
                        u["devices"],
                        human(u["used_this_month"].as_u64().unwrap_or(0)),
                        u["names"].as_array().map(|n| n.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default()
                    );
                }
                Ok(())
            }
            "revoke" => {
                if arg1.is_empty() {
                    return Err("usage: share-edge revoke NAME".into());
                }
                let v = admin::call(&sock, json!({"cmd": "revoke", "login": arg1})).await.map_err(|e| e.to_string())?;
                println!("{arg1} is signed out everywhere; {} live tunnel(s) stopped.", v["stopped"]);
                Ok(())
            }
            "tunnels" => {
                let v = admin::call(&sock, json!({"cmd": "tunnels"})).await.map_err(|e| e.to_string())?;
                let list = v["tunnels"].as_array().cloned().unwrap_or_default();
                if list.is_empty() {
                    println!("No live tunnels.");
                }
                for t in list {
                    println!(
                        "{}  {}  from {} -> {}  since {}",
                        t["url"].as_str().unwrap_or(""),
                        t["login"].as_str().unwrap_or(""),
                        t["host"].as_str().unwrap_or(""),
                        t["target"].as_str().unwrap_or(""),
                        t["started"].as_str().unwrap_or("")
                    );
                }
                Ok(())
            }
            other => Err(format!("unknown command `{other}`\n\n{USAGE}")),
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e),
    }
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("share-edge: {msg}");
    ExitCode::FAILURE
}

fn human(n: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let (mut v, mut i) = (n as f64, 0);
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{n} B") } else { format!("{v:.1} {}", U[i]) }
}

/// `share-edge check`: everything `serve` would rely on, without changing
/// anything.
async fn check(cfg: &Config) -> Result<(), String> {
    println!("config      OK, domain {}", cfg.domain);
    let http = net::client(&cfg.http.extra_ca_file).map_err(|e| e.to_string())?;
    let needs_cf = cfg.tls.source == TlsSource::Acme || cfg.dns.manage;
    if needs_cf {
        let status = Cloudflare::verify_token(&http, &cfg.cloudflare.api_url, &cfg.cloudflare.api_token).await.map_err(|e| e.to_string())?;
        println!("cloudflare  token {status}");
        let cf = Cloudflare::connect(http.clone(), &cfg.cloudflare.api_url, &cfg.cloudflare.api_token, &cfg.cloudflare.zone_id, &cfg.domain)
            .await
            .map_err(|e| e.to_string())?;
        println!("cloudflare  zone {} ({})", cf.zone_name, cf.zone_id);
        // Listing records proves the DNS permission without changing anything.
        cf.list("A", &cfg.domain).await.map_err(|e| format!("Cloudflare DNS read failed (does the token have Zone:DNS:Edit?): {e}"))?;
        println!("cloudflare  DNS access OK");
    }
    if cfg.dns.manage {
        let a = dns::detect(&http, &cfg.dns).await;
        if a.v4.is_none() && a.v6.is_none() {
            return Err("could not find the public address; set dns.ipv4 in the config".into());
        }
        let addr = [a.v4.map(|x| format!("A {x}")), a.v6.map(|x| format!("AAAA {x}"))].into_iter().flatten().collect::<Vec<_>>().join(", ");
        println!("dns         will point {} at {addr}", cfg.domain);
        match cfg.dns.mode {
            _ if cfg.portal.on() => {
                println!("dns         will point {} at {addr}", cfg.portal.domain);
                println!("dns         will add *.CODE.{} for each portal user", cfg.domain);
            }
            DnsMode::Wildcard => println!("dns         will point *.{} at {addr}", cfg.domain),
            DnsMode::PerTunnel => println!("dns         will add NAME.{} for each live tunnel", cfg.domain),
        }
    } else {
        println!("dns         not managed: point {0} and *.{0} at this server yourself", cfg.domain);
    }
    match cfg.tls.source {
        TlsSource::Acme if cfg.portal.on() => {
            println!("tls         certificate for {} and {}, plus *.CODE.{} per portal user, from {}", cfg.domain, cfg.portal.domain, cfg.domain, cfg.acme_directory())
        }
        TlsSource::Acme => println!("tls         certificate for {0} and *.{0} from {1}", cfg.domain, cfg.acme_directory()),
        TlsSource::Files => {
            let chain = std::fs::read(&cfg.tls.cert_file).map_err(|e| format!("{}: {e}", cfg.tls.cert_file))?;
            let key = std::fs::read(&cfg.tls.key_file).map_err(|e| format!("{}: {e}", cfg.tls.key_file))?;
            share_edge::certs::certified_key(&chain, &key).map_err(|e| e.to_string())?;
            let names = share_edge::certs::names(&chain);
            let want = [cfg.domain.clone(), if cfg.portal.on() { cfg.portal.domain.clone() } else { format!("*.{}", cfg.domain) }];
            if !want.iter().all(|w| names.contains(w)) {
                return Err(format!("{} covers {names:?}, not {want:?}", cfg.tls.cert_file));
            }
            println!("tls         {} OK", cfg.tls.cert_file);
        }
    }
    if cfg.portal.on() {
        println!("sign-in     portal at https://{}", cfg.portal.domain);
        println!("\nAll checks passed.");
        return Ok(());
    }
    let gh = if cfg.auth.github_client_id.is_empty() { "off".to_owned() } else { format!("on for {}", cfg.auth.github_allow.join(", ")) };
    println!("sign-in     invite codes {}, GitHub {gh}", if cfg.auth.invites { "on" } else { "off" });
    println!("\nAll checks passed.");
    Ok(())
}
