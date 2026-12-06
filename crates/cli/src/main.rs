use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use comfy_table::presets::UTF8_FULL_CONDENSED;
use comfy_table::{Cell, Color, ContentArrangement, Table};
use indicatif::{ProgressBar, ProgressStyle};
use scanly_core::diff::{self, ScanDiff};
use scanly_core::report::{PortReport, Report, Severity};
use scanly_core::target::{self, DEFAULT_PORTS};
use scanly_core::udp;
use scanly_core::{CveClient, Event, ScanConfig, ScanRequest};

const LEGAL: &str = "Only scan machines you own or have written permission to test.";

#[derive(Parser)]
#[command(name = "scanly", version, about = "Port scanner with service detection and CVE matching", after_help = LEGAL)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a host, a list of hosts or a CIDR network.
    Scan(ScanArgs),
    /// Compare two JSON reports. Exits with status 2 when something new and risky appeared.
    Diff(DiffArgs),
    /// Render a JSON report as a printable PDF.
    Pdf {
        /// JSON report written by `scanly scan -o`.
        input: PathBuf,
        /// PDF file to write.
        output: PathBuf,
    },
}

#[derive(Args)]
struct DiffArgs {
    /// Older report.
    old: PathBuf,
    /// Newer report.
    new: PathBuf,
    /// Print the diff as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ScanArgs {
    /// IP, host name, CIDR block, or a comma separated mix (e.g. 192.168.1.0/24).
    target: String,
    /// Ports: `22,80,443`, `1-1024` or a mix.
    #[arg(short, long, default_value = DEFAULT_PORTS)]
    ports: String,
    /// Also scan UDP. Optional port list; defaults to common UDP services.
    #[arg(short, long, num_args = 0..=1, default_missing_value = udp::DEFAULT_UDP_PORTS, value_name = "PORTS")]
    udp: Option<String>,
    /// Half-open SYN scan over raw sockets, with OS guessing. Linux and root only.
    #[arg(short = 's', long)]
    syn: bool,
    /// Skip the TCP scan (use with --udp).
    #[arg(long, requires = "udp")]
    no_tcp: bool,
    /// Maximum simultaneous connections.
    #[arg(short, long, default_value_t = 500)]
    concurrency: usize,
    /// Connect timeout in milliseconds.
    #[arg(short, long, default_value_t = 800)]
    timeout: u64,
    /// Skip banner grabbing and service detection (open ports only).
    #[arg(long)]
    no_services: bool,
    /// Skip the CVE lookup.
    #[arg(long)]
    no_cve: bool,
    /// Write the JSON report to this file.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Also write a printable PDF report to this file.
    #[arg(long)]
    pdf: Option<PathBuf>,
    /// Print the JSON report on stdout instead of tables.
    #[arg(long)]
    json: bool,
    /// List every CVE found, not only the count per port.
    #[arg(short = 'd', long)]
    details: bool,
    /// SQLite file caching NVD answers.
    #[arg(long, env = "SCANLY_CACHE")]
    cache: Option<PathBuf>,
    /// NVD API key: raises the NVD rate limit from 5 to 50 requests per 30 s.
    #[arg(long, env = "NVD_API_KEY", hide_env_values = true)]
    nvd_api_key: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    match Cli::parse().command {
        Command::Scan(args) => scan(args).await,
        Command::Diff(args) => diff_reports(args),
        Command::Pdf { input, output } => write_pdf(&load_report(&input)?, &output),
    }
}

async fn scan(args: ScanArgs) -> Result<()> {
    let ports = if args.no_tcp { Vec::new() } else { target::parse_ports(&args.ports)? };
    let udp_ports = args.udp.as_deref().map(target::parse_ports).transpose()?.unwrap_or_default();
    let targets = target::resolve_targets(&args.target).await?;

    if args.syn {
        scanly_core::syn::check(&targets)?;
    }
    let config = ScanConfig {
        concurrency: args.concurrency,
        connect_timeout: Duration::from_millis(args.timeout),
        ..Default::default()
    }
    .fit_to_fd_limit();
    if config.concurrency < args.concurrency {
        eprintln!("note: concurrency lowered to {} (open-file limit)", config.concurrency);
    }

    let cve = if args.no_cve || args.no_services { None } else { Some(Arc::new(open_cache(&args).await?)) };

    let show_ui = !args.json && std::io::stderr().is_terminal();
    let bar = if show_ui { ProgressBar::new(0) } else { ProgressBar::hidden() };
    bar.set_style(
        ProgressStyle::with_template("{spinner:.cyan} {msg:<28} [{bar:30.cyan/blue}] {pos}/{len} ({eta})")?
            .progress_chars("=> "),
    );
    bar.set_message("scanning");

    let req = ScanRequest {
        target_label: args.target.clone(),
        targets,
        ports_label: match (&args.udp, args.no_tcp) {
            (Some(u), true) => format!("udp:{u}"),
            (Some(u), false) => format!("{} + udp:{u}", args.ports),
            (None, _) => args.ports.clone(),
        },
        ports,
        udp_ports,
        syn: args.syn,
        config,
        detect_services: !args.no_services,
    };

    let mut open = 0usize;
    let report = scanly_core::run(req, cve, |event| match event {
        Event::Started { probes } => bar.set_length(probes as u64),
        Event::Progress { done, .. } => bar.set_position(done as u64),
        Event::PortOpen { .. } => {
            open += 1;
            bar.set_message(format!("scanning ({open} open)"));
        }
        Event::PortDetails { .. } => bar.set_message("identifying services"),
    })
    .await;
    bar.finish_and_clear();

    if let Some(path) = &args.output {
        let json = serde_json::to_string_pretty(&report)?;
        tokio::fs::write(path, json).await.with_context(|| format!("writing {}", path.display()))?;
        eprintln!("report written to {}", path.display());
    }
    if let Some(path) = &args.pdf {
        write_pdf(&report, path)?;
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_report(&report, args.details);
    }
    Ok(())
}

fn write_pdf(report: &Report, path: &PathBuf) -> Result<()> {
    std::fs::write(path, scanly_core::pdf::render(report)).with_context(|| format!("writing {}", path.display()))?;
    eprintln!("PDF written to {}", path.display());
    Ok(())
}

async fn open_cache(args: &ScanArgs) -> Result<CveClient> {
    let path = match &args.cache {
        Some(p) => p.clone(),
        None => {
            let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
            home.join(".cache").join("scanly").join("cve-cache.db")
        }
    };
    if let Some(dir) = path.parent() {
        tokio::fs::create_dir_all(dir).await.with_context(|| format!("creating {}", dir.display()))?;
    }
    let url = format!("sqlite://{}", path.display());
    Ok(CveClient::connect(&url, args.nvd_api_key.clone()).await?)
}

fn severity_color(s: Severity) -> Color {
    match s {
        Severity::Critical => Color::Magenta,
        Severity::High => Color::Red,
        Severity::Medium => Color::Yellow,
        Severity::Low => Color::Green,
        Severity::Unknown => Color::DarkGrey,
    }
}

fn print_report(report: &Report, details: bool) {
    println!("Scanly report for {} (ports {})", report.target, report.ports);
    println!("Scanned in {:.2}s\n", report.duration_ms as f64 / 1000.0);

    if report.hosts.is_empty() {
        println!("No open ports found.");
        return;
    }

    for host in &report.hosts {
        println!("{}", host.ip);
        if let Some(os) = &host.os {
            println!("OS guess: {} ({:?} confidence)", os.family, os.confidence);
            for e in &os.evidence {
                println!("  - {e}");
            }
        }
        let mut table = Table::new();
        table
            .load_style(UTF8_FULL_CONDENSED)
            .set_content_arrangement(ContentArrangement::Dynamic)
            .set_header(["PORT", "STATE", "SERVICE", "PRODUCT", "VERSION", "CVEs", "TOP RISK"]);
        for p in &host.ports {
            table.add_row(port_row(p));
        }
        println!("{table}");

        if details {
            for p in host.ports.iter().filter(|p| !p.vulnerabilities.is_empty()) {
                println!("\n  port {}:", p.port);
                for v in p.vulnerabilities.iter().take(15) {
                    let score = v.score.map_or("n/a".into(), |s| format!("{s:.1}"));
                    println!("    {:<16} {:>4} {:<8} {}", v.id, score, v.severity.as_str(), v.url);
                }
                if p.vulnerabilities.len() > 15 {
                    println!("    … and {} more", p.vulnerabilities.len() - 15);
                }
            }
        }
        for p in host.ports.iter().filter(|p| p.lookup_error.is_some()) {
            println!("  ! port {}: CVE lookup failed ({})", p.port, p.lookup_error.as_deref().unwrap_or_default());
        }
        println!();
    }

    let s = &report.summary;
    println!(
        "{} open port(s) on {} host(s){} · {} CVE(s): {} critical, {} high, {} medium, {} low",
        s.open_ports, s.hosts_with_open_ports,
        if s.open_filtered_ports > 0 { format!(" (+{} open|filtered)", s.open_filtered_ports) } else { String::new() }, s.vulnerabilities, s.by_severity.critical, s.by_severity.high,
        s.by_severity.medium, s.by_severity.low
    );
}

fn port_row(p: &PortReport) -> Vec<Cell> {
    let svc = p.service.as_ref();
    let risk = match p.highest_severity() {
        Some(sev) => Cell::new(sev.as_str()).fg(severity_color(sev)),
        None => Cell::new("-"),
    };
    vec![
        Cell::new(format!("{}/{}", p.port, p.protocol)),
        Cell::new(&p.state),
        Cell::new(svc.map_or("unknown", |s| s.name.as_str())),
        Cell::new(svc.and_then(|s| s.product.as_deref()).unwrap_or("-")),
        Cell::new(svc.and_then(|s| s.version.as_deref()).unwrap_or("-")),
        Cell::new(p.vulnerabilities.len()),
        risk,
    ]
}

fn load_report(path: &PathBuf) -> Result<Report> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

fn diff_reports(args: DiffArgs) -> Result<()> {
    let d = diff::diff(&load_report(&args.old)?, &load_report(&args.new)?);
    if args.json {
        println!("{}", serde_json::to_string_pretty(&d)?);
    } else {
        print_diff(&d);
    }
    if d.alert {
        std::process::exit(2);
    }
    Ok(())
}

fn print_diff(d: &ScanDiff) {
    println!("Scanly diff: {} -> {}", d.old_target, d.new_target);
    if !d.same_scope {
        println!("warning: the two scans do not cover the same target and ports, the diff may be misleading");
    }
    let section = |title: &str, lines: Vec<String>| {
        if !lines.is_empty() {
            println!("\n{title}");
            lines.iter().for_each(|l| println!("  {l}"));
        }
    };
    let port = |p: &diff::PortRef| format!("{}:{}/{}  {}", p.ip, p.port, p.protocol, p.service);
    section("NEW OPEN PORTS", d.opened.iter().map(port).collect());
    section("CLOSED PORTS", d.closed.iter().map(port).collect());
    section(
        "SERVICE CHANGES",
        d.changed.iter().map(|c| format!("{}:{}/{}  {} -> {}", c.ip, c.port, c.protocol, c.from, c.to)).collect(),
    );
    let vuln = |v: &diff::VulnChange| {
        format!("{}:{}/{}  {}  {}", v.ip, v.port, v.protocol, v.id, v.severity.as_str())
    };
    section("NEW CVEs", d.new_vulns.iter().map(vuln).collect());
    section("RESOLVED CVEs", d.resolved_vulns.iter().map(vuln).collect());
    if d.opened.is_empty() && d.closed.is_empty() && d.changed.is_empty() && d.new_vulns.is_empty() && d.resolved_vulns.is_empty() {
        println!("\nNo changes.");
    }
    if d.alert {
        println!("\nALERT: new open port or new high/critical CVE.");
    }
}
