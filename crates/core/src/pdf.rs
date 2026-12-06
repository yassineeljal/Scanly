//! Minimal PDF 1.4 writer for printable reports. Courier (a PDF base-14 font) keeps
//! line wrapping exact, needs no embedded font, and fits a technical report.

use std::fmt::Write as _;

use time::format_description::well_known::Rfc3339;

use crate::report::{Report, STATE_OPEN, Severity};

const PAGE_W: f32 = 595.0;
const PAGE_H: f32 = 842.0;
const MARGIN: f32 = 44.0;
const SIZE: f32 = 9.0;
const LEADING: f32 = 12.0;
/// Courier glyphs are 600/1000 em wide.
const CHAR_W: f32 = SIZE * 0.6;
const COLS: usize = ((PAGE_W - 2.0 * MARGIN) / CHAR_W) as usize;
const MAX_CVES_PER_PORT: usize = 40;

#[derive(Clone, Copy)]
enum Style {
    Normal,
    Bold,
    Title,
    Dim,
    Sev(Severity),
}

struct Line {
    text: String,
    style: Style,
    /// Lines (this one included) that must fit on the page, so a heading is never stranded.
    keep: usize,
}

impl Style {
    fn font_size_color(self) -> (&'static str, f32, (f32, f32, f32)) {
        match self {
            Style::Normal => ("F1", SIZE, (0.1, 0.1, 0.1)),
            Style::Bold => ("F2", SIZE, (0.0, 0.0, 0.0)),
            Style::Title => ("F2", 18.0, (0.0, 0.0, 0.0)),
            Style::Dim => ("F1", SIZE, (0.4, 0.4, 0.4)),
            Style::Sev(s) => (
                "F2",
                SIZE,
                match s {
                    Severity::Critical => (0.75, 0.05, 0.25),
                    Severity::High => (0.85, 0.35, 0.05),
                    Severity::Medium => (0.65, 0.5, 0.0),
                    Severity::Low => (0.1, 0.5, 0.2),
                    Severity::Unknown => (0.4, 0.4, 0.4),
                },
            ),
        }
    }
}

/// Maps a char to its WinAnsi byte; anything unrepresentable becomes `?`.
fn winansi(c: char) -> u8 {
    match c {
        ' '..='~' => c as u8,
        '\u{a0}'..='\u{ff}' => c as u32 as u8,
        '€' => 0x80,
        '…' => 0x85,
        '‘' => 0x91,
        '’' => 0x92,
        '“' => 0x93,
        '”' => 0x94,
        '•' => 0x95,
        '–' => 0x96,
        '—' => 0x97,
        c if c.is_control() => b' ',
        _ => b'?',
    }
}

/// A PDF string literal, with `( ) \` and high bytes escaped.
fn literal(text: &str) -> String {
    let mut out = String::from("(");
    for b in text.chars().map(winansi) {
        match b {
            b'(' | b')' | b'\\' => {
                out.push('\\');
                out.push(b as char);
            }
            0x20..=0x7e => out.push(b as char),
            _ => {
                let _ = write!(out, "\\{b:03o}");
            }
        }
    }
    out.push(')');
    out
}

/// Hard-wraps to `width` columns at spaces; continuation lines get `indent` spaces.
fn wrap(text: &str, width: usize, indent: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        let word: Vec<char> = word.chars().collect();
        let mut word_str: String = word.iter().collect();
        // A single word longer than the line (long URL, base64) is split.
        while word_str.chars().count() > width.saturating_sub(indent).max(1) {
            if !cur.is_empty() {
                lines.push(std::mem::take(&mut cur));
            }
            let take = width.saturating_sub(indent).max(1);
            let head: String = word_str.chars().take(take).collect();
            word_str = word_str.chars().skip(take).collect();
            lines.push(head);
        }
        let pad = if lines.is_empty() { 0 } else { indent };
        let needed = cur.chars().count() + usize::from(!cur.is_empty()) + word_str.chars().count();
        if !cur.is_empty() && pad + needed > width {
            lines.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(&word_str);
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
        .into_iter()
        .enumerate()
        .map(|(i, l)| if i == 0 { l } else { format!("{}{l}", " ".repeat(indent)) })
        .collect()
}

fn layout(report: &Report) -> Vec<Line> {
    let mut out: Vec<Line> = Vec::new();
    let mut push = |text: String, style: Style, keep: usize| out.push(Line { text, style, keep });
    let blank = |out: &mut Vec<Line>| out.push(Line { text: String::new(), style: Style::Normal, keep: 1 });

    push("Scanly report".into(), Style::Title, 3);
    push(String::new(), Style::Normal, 1);
    let started = report.started_at.format(&Rfc3339).unwrap_or_default();
    for l in [
        format!("Target    {}", report.target),
        format!("Ports     {}", report.ports),
        format!("Started   {started}"),
        format!("Duration  {:.1} s", report.duration_ms as f64 / 1000.0),
    ] {
        for w in wrap(&l, COLS, 10) {
            push(w, Style::Normal, 1);
        }
    }
    let s = &report.summary;
    push(String::new(), Style::Normal, 1);
    push(
        format!(
            "{} open port(s) on {} host(s), {} CVE(s): {} critical, {} high, {} medium, {} low",
            s.open_ports, s.hosts_with_open_ports, s.vulnerabilities, s.by_severity.critical, s.by_severity.high,
            s.by_severity.medium, s.by_severity.low
        ),
        Style::Bold,
        1,
    );
    for w in wrap("Only scan systems you own or have written permission to test.", COLS, 0) {
        push(w, Style::Dim, 1);
    }

    for host in &report.hosts {
        blank(&mut out);
        let mut push = |text: String, style: Style, keep: usize| out.push(Line { text, style, keep });
        push(format!("== {} ==", host.ip), Style::Bold, 4);
        if let Some(os) = &host.os {
            let conf = serde_json::to_value(os.confidence).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default();
            push(format!("OS guess: {} ({conf} confidence)", os.family), Style::Normal, 1);
            for e in &os.evidence {
                for w in wrap(&format!("  - {e}"), COLS, 4) {
                    push(w, Style::Dim, 1);
                }
            }
        }
        for p in &host.ports {
            push(String::new(), Style::Normal, 1);
            let svc = p.service.as_ref();
            let what = svc
                .map(|s| [s.product.as_deref().unwrap_or(&s.name), s.version.as_deref().unwrap_or("")].join(" "))
                .unwrap_or_else(|| "unknown".into());
            let state = if p.state == STATE_OPEN { String::new() } else { format!("  [{}]", p.state) };
            push(format!("{}/{}  {}{}", p.port, p.protocol, what.trim(), state), Style::Bold, 4);
            if let Some(b) = &p.banner {
                for w in wrap(&format!("banner: {b}"), COLS, 8) {
                    push(w, Style::Dim, 1);
                }
            }
            if let Some(e) = &p.lookup_error {
                push(format!("CVE lookup failed: {e}"), Style::Sev(Severity::High), 1);
            }
            for v in p.vulnerabilities.iter().take(MAX_CVES_PER_PORT) {
                let score = v.score.map_or("n/a".to_owned(), |s| format!("{s:.1}"));
                push(format!("  {:<16}{:>5}  {}", v.id, score, v.severity.as_str()), Style::Sev(v.severity), 2);
                for w in wrap(&v.description, COLS - 6, 0) {
                    push(format!("      {w}"), Style::Normal, 1);
                }
            }
            if p.vulnerabilities.len() > MAX_CVES_PER_PORT {
                push(
                    format!("  ... and {} more (see the JSON report)", p.vulnerabilities.len() - MAX_CVES_PER_PORT),
                    Style::Dim,
                    1,
                );
            }
        }
    }
    out
}

fn paginate(lines: &[Line]) -> Vec<Vec<&Line>> {
    let usable = ((PAGE_H - 2.0 * MARGIN - 20.0) / LEADING) as usize;
    let mut pages: Vec<Vec<&Line>> = vec![Vec::new()];
    for line in lines {
        let page = pages.last_mut().expect("at least one page");
        let weight = if matches!(line.style, Style::Title) { 2 } else { 1 };
        let used: usize = page.iter().map(|l| if matches!(l.style, Style::Title) { 2 } else { 1 }).sum();
        // Skip blank lines that would start a page.
        if page.is_empty() && line.text.is_empty() {
            continue;
        }
        if used + line.keep.max(weight) > usable && !page.is_empty() {
            if line.text.is_empty() {
                pages.push(Vec::new());
                continue;
            }
            pages.push(Vec::new());
        }
        pages.last_mut().expect("page").push(line);
    }
    pages
}

fn content_stream(page: &[&Line], number: usize, total: usize) -> String {
    let mut s = String::new();
    let mut y = PAGE_H - MARGIN;
    for line in page {
        let (font, size, (r, g, b)) = line.style.font_size_color();
        y -= if matches!(line.style, Style::Title) { size } else { LEADING };
        if line.text.is_empty() {
            continue;
        }
        let _ = writeln!(s, "BT /{font} {size} Tf {r} {g} {b} rg {MARGIN} {y:.1} Td {} Tj ET", literal(&line.text));
    }
    let footer = format!("Scanly - page {number} of {total}");
    let _ = writeln!(s, "BT /F1 8 Tf 0.5 0.5 0.5 rg {MARGIN} {} Td {} Tj ET", MARGIN - 18.0, literal(&footer));
    s
}

/// Renders a report as a PDF document.
pub fn render(report: &Report) -> Vec<u8> {
    let lines = layout(report);
    let pages = paginate(&lines);
    let total = pages.len();

    // Object ids: 1 catalog, 2 pages, 3 Courier, 4 Courier-Bold, 5 info, then (page, content) pairs.
    let mut objects: Vec<Vec<u8>> = Vec::new();
    let kids: Vec<String> = (0..total).map(|i| format!("{} 0 R", 6 + 2 * i)).collect();
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    objects.push(format!("<< /Type /Pages /Kids [{}] /Count {total} >>", kids.join(" ")).into_bytes());
    objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>".to_vec());
    objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>".to_vec());
    objects.push(format!("<< /Title {} /Producer (scanly) >>", literal(&format!("Scanly report - {}", report.target))).into_bytes());
    for (i, page) in pages.iter().enumerate() {
        let content = content_stream(page, i + 1, total);
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {} 0 R >>",
                7 + 2 * i
            )
            .into_bytes(),
        );
        let mut stream = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
        stream.extend_from_slice(content.as_bytes());
        stream.extend_from_slice(b"endstream");
        objects.push(stream);
    }

    let mut pdf = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for (i, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref = pdf.len();
    let mut tail = format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
    for off in offsets {
        let _ = writeln!(tail, "{off:010} 00000 n ");
    }
    let _ = write!(
        tail,
        "trailer\n<< /Size {} /Root 1 0 R /Info 5 0 R >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    );
    pdf.extend_from_slice(tail.as_bytes());
    pdf
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::Service;
    use crate::report::{HostReport, PortReport, Vulnerability};
    use time::OffsetDateTime;

    fn report(n_vulns: usize) -> Report {
        let vulns = (0..n_vulns)
            .map(|i| Vulnerability {
                id: format!("CVE-2024-{i:04}"),
                score: Some(9.8),
                severity: Severity::Critical,
                description: format!("Buffer overflow (remote) in the parser… caf\u{e9} \u{2014} {}", "x".repeat(300)),
                published: None,
                url: String::new(),
            })
            .collect();
        Report::new(
            "10.0.0.5",
            "1-1024",
            OffsetDateTime::UNIX_EPOCH,
            1500,
            vec![HostReport {
                ip: "10.0.0.5".into(),
                os: None,
                ports: vec![PortReport {
                    port: 22,
                    protocol: "tcp".into(),
                    state: STATE_OPEN.into(),
                    banner: Some("SSH-2.0-OpenSSH_8.4".into()),
                    service: Some(Service { name: "ssh".into(), product: Some("OpenSSH".into()), version: Some("8.4".into()), cpe: None }),
                    vulnerabilities: vulns,
                    lookup_error: None,
                }],
            }],
        )
    }

    #[test]
    fn literal_escapes_and_maps_to_winansi() {
        assert_eq!(literal("a(b)c\\"), "(a\\(b\\)c\\\\)");
        assert_eq!(literal("…"), "(\\205)");
        assert_eq!(literal("é"), "(\\351)");
        assert_eq!(literal("日"), "(?)");
    }

    #[test]
    fn wrap_never_exceeds_width() {
        let text = format!("{} {}", "word ".repeat(60), "u".repeat(200));
        for l in wrap(&text, 40, 4) {
            assert!(l.chars().count() <= 40, "{l:?}");
        }
    }

    #[test]
    fn structure_is_valid_and_xref_offsets_are_exact() {
        let pdf = render(&report(30));
        assert!(pdf.starts_with(b"%PDF-1.4"));
        assert!(pdf.ends_with(b"%%EOF\n"));
        // One char per byte, so char indices equal byte offsets.
        let chars: Vec<char> = pdf.iter().map(|&b| b as char).collect();
        let from = |off: usize| chars[off..].iter().collect::<String>();
        let whole = from(0);
        let start: usize = whole.rsplit("startxref\n").next().unwrap().lines().next().unwrap().parse().unwrap();
        let xref = from(start);
        assert!(xref.starts_with("xref\n"));
        let table: Vec<&str> = xref.lines().skip(3).take_while(|l| l.ends_with(" n ")).collect();
        assert!(table.len() >= 7);
        for (i, entry) in table.iter().enumerate() {
            let off: usize = entry[..10].parse().unwrap();
            assert!(from(off).starts_with(&format!("{} 0 obj", i + 1)), "object {}", i + 1);
        }
    }

    #[test]
    fn long_reports_paginate() {
        let pdf = render(&report(30));
        let text = String::from_utf8_lossy(&pdf);
        let pages = text.matches("/Type /Page ").count();
        assert!(pages >= 3, "{pages} pages");
        assert!(text.contains(&format!("page {pages} of {pages}")));
    }
}
