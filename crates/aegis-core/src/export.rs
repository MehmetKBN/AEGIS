use crate::contracts::DiscoveredDeviceRecord;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ExportFormat {
    Csv,
    Pdf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IspHealthSample {
    pub sampled_at_utc: String,
    pub gateway_latency_ms: Option<u32>,
    pub cloudflare_latency_ms: Option<u32>,
    pub quad9_latency_ms: Option<u32>,
    pub gateway_reachable: bool,
    pub upstream_reachable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IspOutageIncidentRecord {
    pub id: i64,
    pub started_at_utc: String,
    pub ended_at_utc: Option<String>,
    pub duration_seconds: u64,
    pub peak_loss_percent: u8,
    pub fault_scope: String,
    pub summary: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IspMonitorStatusSnapshot {
    pub is_running: bool,
    pub last_checked_at_utc: Option<String>,
    pub gateway_ipv4: Option<String>,
    pub gateway_latency_ms: Option<u32>,
    pub public_dns_latency_ms: Option<u32>,
    pub jitter_ms: u32,
    pub rolling_packet_loss_percent: u8,
    pub total_probes_sent: u32,
    pub total_probes_lost: u32,
    pub active_incident: Option<IspOutageIncidentRecord>,
    pub recent_samples: Vec<IspHealthSample>,
}

fn is_csv_ignorable_prefix_char(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || matches!(
            c,
            '\u{FEFF}' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}'
        )
}

pub fn sanitize_csv_cell(raw: &str) -> String {
    let single_line: String = raw
        .chars()
        .map(|c| {
            if matches!(c, '\r' | '\n' | '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                c
            }
        })
        .collect();

    let trimmed_leading = single_line.trim_start_matches(is_csv_ignorable_prefix_char);
    let starts_with_formula_char = single_line
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'))
        || trimmed_leading
            .chars()
            .next()
            .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r' | '|'));

    if starts_with_formula_char {
        let escaped_quotes = single_line.replace('"', "\"\"");
        return format!("\"'{escaped_quotes}\"");
    }

    if single_line.contains(',') || single_line.contains('"') || single_line.contains(';') {
        let escaped_quotes = single_line.replace('"', "\"\"");
        return format!("\"{escaped_quotes}\"");
    }

    single_line
}

pub fn redact_rfc1918_ipv4s_in_text(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut idx = 0usize;

    while idx < bytes.len() {
        if bytes[idx].is_ascii_digit() {
            let prev_ok =
                idx == 0 || (!bytes[idx - 1].is_ascii_alphanumeric() && bytes[idx - 1] != b'.');
            if prev_ok {
                let mut end = idx;
                while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
                    end += 1;
                }
                let mut token_end = end;
                while token_end > idx && bytes[token_end - 1] == b'.' {
                    token_end -= 1;
                }
                let next_ok =
                    token_end == bytes.len() || !bytes[token_end].is_ascii_alphanumeric();
                let candidate = &input[idx..token_end];
                if next_ok && candidate.bytes().filter(|&b| b == b'.').count() == 3 {
                    if let Ok(ip) = candidate.parse::<std::net::Ipv4Addr>() {
                        if ip.is_private() {
                            out.push_str(&mask_ipv4_address(&ip.to_string()));
                            idx = token_end;
                            continue;
                        }
                    }
                }
                out.push_str(&input[idx..end]);
                idx = end;
                continue;
            }
        }
        if let Some(ch) = input[idx..].chars().next() {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

pub fn mask_ipv4_address(ipv4: &str) -> String {
    let trimmed = ipv4.trim();
    if let Some(last_dot) = trimmed.rfind('.') {
        format!("{}.xxx", &trimmed[..last_dot])
    } else {
        "xxx.xxx.xxx.xxx".to_owned()
    }
}

pub fn mask_mac_address(mac: &str) -> String {
    let trimmed = mac.trim();
    if let Some(prefix) = trimmed.get(..8) {
        format!("{}:**:**:**", prefix.to_ascii_uppercase())
    } else {
        "**:**:**:**:**:**".to_owned()
    }
}

pub fn mask_optional_user_label(text: Option<&str>, mask_sensitive: bool) -> String {
    match text.map(str::trim).filter(|s| !s.is_empty()) {
        Some(_) if mask_sensitive => "[REDACTED]".to_owned(),
        Some(clean) => clean.to_owned(),
        None => String::new(),
    }
}

pub fn generate_devices_csv(
    devices: &[DiscoveredDeviceRecord],
    mask_sensitive: bool,
) -> String {
    let mut out = String::from(
        "DisplayName,IPv4Address,HardwareMAC,Manufacturer,Category,Status,LatencyMs,Nickname,RoomGroup,OpenPorts,LastSeenUtc\r\n",
    );

    for dev in devices {
        let display_name = if mask_sensitive {
            dev.upnp_model
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !crate::oui::is_generic_placeholder_name(s))
                .map(str::to_owned)
                .or_else(|| {
                    dev.vendor_oui
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "Masked Device".to_owned())
        } else {
            dev.display_name.clone()
        };
        let ip = if mask_sensitive {
            mask_ipv4_address(&dev.ipv4_address)
        } else {
            dev.ipv4_address.clone()
        };
        let mac = if mask_sensitive {
            mask_mac_address(&dev.mac_address)
        } else {
            dev.mac_address.clone()
        };
        let vendor = dev.vendor_oui.as_deref().unwrap_or("Unknown Vendor");
        let category = dev.effective_category.as_str();
        let status = if dev.is_online { "ONLINE" } else { "OFFLINE" };
        let latency = dev
            .latency_ms
            .map(|ms| ms.to_string())
            .unwrap_or_else(|| "N/A".to_owned());
        let nickname = mask_optional_user_label(dev.nickname.as_deref(), mask_sensitive);
        let room = mask_optional_user_label(dev.room_group.as_deref(), mask_sensitive);
        let ports_joined = if dev.open_ports.is_empty() {
            "None".to_owned()
        } else {
            dev.open_ports
                .iter()
                .map(|p| format!("{}/{}", p.port, p.service_name))
                .collect::<Vec<_>>()
                .join(" | ")
        };

        let row = [
            sanitize_csv_cell(&display_name),
            sanitize_csv_cell(&ip),
            sanitize_csv_cell(&mac),
            sanitize_csv_cell(vendor),
            sanitize_csv_cell(category),
            sanitize_csv_cell(status),
            sanitize_csv_cell(&latency),
            sanitize_csv_cell(&nickname),
            sanitize_csv_cell(&room),
            sanitize_csv_cell(&ports_joined),
            sanitize_csv_cell(&dev.last_seen_utc),
        ]
        .join(",");
        out.push_str(&row);
        out.push_str("\r\n");
    }

    out
}

pub fn generate_isp_incidents_csv(
    status: &IspMonitorStatusSnapshot,
    incidents: &[IspOutageIncidentRecord],
    mask_sensitive: bool,
) -> String {
    let mut out = String::from(
        "IncidentId,StartedAtUtc,EndedAtUtc,DurationSeconds,PeakLossPercent,FaultScope,GatewayIPv4,Summary\r\n",
    );

    let gateway_str = match status.gateway_ipv4.as_deref() {
        Some(ip) if mask_sensitive => mask_ipv4_address(ip),
        Some(ip) => ip.to_owned(),
        None => "N/A".to_owned(),
    };

    for inc in incidents {
        let ended = inc.ended_at_utc.as_deref().unwrap_or("ONGOING");
        let summary_text = if mask_sensitive {
            redact_rfc1918_ipv4s_in_text(&inc.summary)
        } else {
            inc.summary.clone()
        };

        let row = [
            sanitize_csv_cell(&inc.id.to_string()),
            sanitize_csv_cell(&inc.started_at_utc),
            sanitize_csv_cell(ended),
            sanitize_csv_cell(&inc.duration_seconds.to_string()),
            sanitize_csv_cell(&format!("{}%", inc.peak_loss_percent)),
            sanitize_csv_cell(&inc.fault_scope),
            sanitize_csv_cell(&gateway_str),
            sanitize_csv_cell(&summary_text),
        ]
        .join(",");
        out.push_str(&row);
        out.push_str("\r\n");
    }

    out
}

fn escape_pdf_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        if !ch.is_ascii() || ch.is_ascii_control() {
            continue;
        }
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            _ => out.push(ch),
        }
    }
    out
}

fn sanitize_ascii_printable(input: &str) -> String {
    input
        .chars()
        .map(|ch| {
            if ch == '\r' || ch == '\n' || ch == '\t' {
                ' '
            } else if ch.is_ascii() && !ch.is_ascii_control() {
                ch
            } else {
                '?'
            }
        })
        .collect()
}

pub fn wrap_text_to_width(raw: &str, max_chars: usize) -> Vec<String> {
    let limit = max_chars.max(12);
    let cleaned = sanitize_ascii_printable(raw);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return vec![String::new()];
    }

    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();

    for word in trimmed.split_whitespace() {
        let word_len = word.chars().count();
        if word_len > limit {
            if !current.is_empty() {
                lines.push(std::mem::take(&mut current));
            }
            let mut chunk = String::new();
            for ch in word.chars() {
                chunk.push(ch);
                if chunk.chars().count() >= limit {
                    lines.push(std::mem::take(&mut chunk));
                }
            }
            if !chunk.is_empty() {
                current = chunk;
            }
            continue;
        }

        if current.is_empty() {
            current.push_str(word);
        } else if current.chars().count() + 1 + word_len <= limit {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(std::mem::take(&mut current));
            current.push_str(word);
        }
    }

    if !current.is_empty() {
        lines.push(current);
    }

    if lines.is_empty() {
        lines.push(String::new());
    }

    lines
}

fn format_utc_for_report(raw_utc: &str) -> String {
    let trimmed = raw_utc.trim();
    if trimmed.as_bytes().get(10) == Some(&b'T') {
        if let (Some(date_part), Some(time_part)) = (trimmed.get(..10), trimmed.get(11..19)) {
            return format!("{date_part} {time_part} UTC");
        }
    }
    sanitize_ascii_printable(trimmed)
}

struct PdfPageBuilder {
    pages: Vec<String>,
    current: String,
    cursor_y: i32,
}

impl PdfPageBuilder {
    fn new(generated_display: &str, privacy_mode_label: &str) -> Self {
        let mut builder = Self {
            pages: Vec::new(),
            current: String::with_capacity(4096),
            cursor_y: 0,
        };
        builder.start_first_page(generated_display, privacy_mode_label);
        builder
    }

    fn start_first_page(&mut self, generated_display: &str, privacy_mode_label: &str) {
        self.current
            .push_str("0.04 0.06 0.08 rg 0 756 612 86 re f\n");
        self.current
            .push_str("0.00 0.90 1.00 rg 0 754 612 2 re f\n");

        self.current
            .push_str("BT\n/F1 15 Tf\n0.90 0.94 0.97 rg\n36 814 Td\n");
        self.current
            .push_str("(AEGIS // LAN - ISP ACCOUNTABILITY & OUTAGE REPORT) Tj\nET\n");

        self.current
            .push_str("BT\n/F2 8.5 Tf\n0.64 0.73 0.82 rg\n36 794 Td\n");
        self.current.push_str(&format!(
            "(Generated: {}) Tj\nET\n",
            escape_pdf_string(generated_display)
        ));

        self.current
            .push_str("BT\n/F2 8.5 Tf\n0.64 0.73 0.82 rg\n36 778 Td\n");
        self.current.push_str(&format!(
            "(Privacy Masking: {}) Tj\nET\n",
            escape_pdf_string(privacy_mode_label)
        ));

        self.cursor_y = 732;
    }

    fn start_continuation_page(&mut self) {
        self.finish_current_page_footer();
        let finished = std::mem::take(&mut self.current);
        self.pages.push(finished);

        self.current = String::with_capacity(4096);
        self.current
            .push_str("0.04 0.06 0.08 rg 0 792 612 50 re f\n");
        self.current
            .push_str("0.00 0.90 1.00 rg 0 790 612 2 re f\n");
        self.current
            .push_str("BT\n/F1 12 Tf\n0.90 0.94 0.97 rg\n36 812 Td\n");
        self.current.push_str(&format!(
            "(AEGIS // LAN - ISP ACCOUNTABILITY REPORT (PAGE {})) Tj\nET\n",
            self.pages.len() + 1
        ));
        self.cursor_y = 766;
    }

    fn ensure_vertical_space(&mut self, needed_pt: i32) {
        if self.cursor_y - needed_pt < 56 {
            self.start_continuation_page();
        }
    }

    fn write_section_heading(&mut self, title: &str) {
        self.ensure_vertical_space(28);
        self.current.push_str(&format!(
            "BT\n/F1 11 Tf\n0.08 0.12 0.16 rg\n36 {} Td\n({}) Tj\nET\n",
            self.cursor_y,
            escape_pdf_string(title)
        ));
        self.cursor_y -= 6;
        self.current.push_str(&format!(
            "0.75 0.80 0.85 rg 36 {} 540 1 re f\n",
            self.cursor_y
        ));
        self.cursor_y -= 16;
    }

    fn write_mono_line(&mut self, x: i32, font_size: &str, rgb: &str, text: &str, step_y: i32) {
        self.ensure_vertical_space(step_y + 4);
        self.current.push_str(&format!(
            "BT\n/F2 {} Tf\n{} rg\n{} {} Td\n({}) Tj\nET\n",
            font_size,
            rgb,
            x,
            self.cursor_y,
            escape_pdf_string(text)
        ));
        self.cursor_y -= step_y;
    }

    fn draw_divider(&mut self) {
        self.ensure_vertical_space(10);
        self.current.push_str(&format!(
            "0.86 0.89 0.92 rg 36 {} 540 0.6 re f\n",
            self.cursor_y + 4
        ));
        self.cursor_y -= 8;
    }

    fn finish_current_page_footer(&mut self) {
        self.current.push_str(
            "BT\n/F2 7.5 Tf\n0.42 0.50 0.58 rg\n36 28 Td\n(Generated locally by AEGIS // LAN. Distinguishes local Wi-Fi/gateway drops from upstream ISP line faults.) Tj\nET\n",
        );
    }

    fn into_pages(mut self) -> Vec<String> {
        self.finish_current_page_footer();
        self.pages.push(self.current);
        self.pages
    }
}

pub fn generate_isp_accountability_pdf(
    status: &IspMonitorStatusSnapshot,
    incidents: &[IspOutageIncidentRecord],
    gateway_ip: Option<&str>,
    network_name: Option<&str>,
    mask_sensitive: bool,
    generated_at_utc: &str,
) -> Vec<u8> {
    let display_gateway = match gateway_ip.or(status.gateway_ipv4.as_deref()) {
        Some(ip) if mask_sensitive => mask_ipv4_address(ip),
        Some(ip) => ip.to_owned(),
        None => "Not Reported".to_owned(),
    };
    let display_network = if mask_sensitive {
        "[REDACTED HOME PROFILE]".to_owned()
    } else {
        network_name.unwrap_or("Trusted Home LAN").to_owned()
    };
    let privacy_mode_label = if mask_sensitive {
        "ENABLED (Last IPv4 Octet, MAC Suffix & Custom Labels Masked)"
    } else {
        "DISABLED (Full Local Addresses Included)"
    };
    let generated_display = format_utc_for_report(generated_at_utc);

    let gw_rtt = status
        .gateway_latency_ms
        .map(|v| format!("{v} ms"))
        .unwrap_or_else(|| "N/A".to_owned());
    let dns_rtt = status
        .public_dns_latency_ms
        .map(|v| format!("{v} ms"))
        .unwrap_or_else(|| "N/A".to_owned());

    let mut builder = PdfPageBuilder::new(&generated_display, privacy_mode_label);

    builder.write_section_heading("1. TELEMETRY & LINE QUALITY SUMMARY");

    let summary_lines = [
        format!("Network Profile:      {display_network}"),
        format!("Local Gateway IPv4:   {display_gateway}"),
        format!("Gateway ICMP RTT:     {gw_rtt}"),
        format!("Upstream DNS RTT:     {dns_rtt} (Cloudflare 1.1.1.1 / Quad9 9.9.9.9)"),
        format!("Rolling Jitter:       {} ms", status.jitter_ms),
        format!(
            "Rolling Packet Loss:  {}%",
            status.rolling_packet_loss_percent
        ),
        format!(
            "Total ICMP Probes:    {} sent / {} lost",
            status.total_probes_sent, status.total_probes_lost
        ),
        format!("Recorded Outages:     {} incident(s)", incidents.len()),
    ];

    for raw_line in &summary_lines {
        for wrapped in wrap_text_to_width(raw_line, 92) {
            builder.write_mono_line(42, "9", "0.12 0.16 0.22", &wrapped, 14);
        }
    }

    builder.cursor_y -= 10;
    builder.write_section_heading("2. RECORDED OUTAGE & PACKET LOSS INCIDENTS");

    if incidents.is_empty() {
        builder.write_mono_line(
            42,
            "9",
            "0.20 0.28 0.36",
            "Zero ISP or gateway outage incidents recorded in the active retention window.",
            15,
        );
    } else {
        for inc in incidents {
            let started_disp = format_utc_for_report(&inc.started_at_utc);
            let ended_disp = match inc.ended_at_utc.as_deref() {
                Some(ended) => format!("Ended: {} ({}s)", format_utc_for_report(ended), inc.duration_seconds),
                None => format!("Status: ONGOING ({}s elapsed)", inc.duration_seconds),
            };
            let raw_summary = if mask_sensitive {
                redact_rfc1918_ipv4s_in_text(&inc.summary)
            } else {
                inc.summary.clone()
            };

            let scope_wrapped = wrap_text_to_width(&format!("Fault Scope: {}", inc.fault_scope), 94);
            let summary_wrapped = wrap_text_to_width(&raw_summary, 84);
            let estimated_height =
                14 + ((scope_wrapped.len() + summary_wrapped.len()) as i32 * 13) + 12;
            builder.ensure_vertical_space(estimated_height.min(240));

            let meta_header = format!(
                "Incident #{:<4} | Started: {} | {} | Peak Loss: {}%",
                inc.id, started_disp, ended_disp, inc.peak_loss_percent
            );
            for hdr_line in wrap_text_to_width(&meta_header, 96) {
                builder.write_mono_line(36, "8.5", "0.06 0.10 0.15", &hdr_line, 13);
            }
            for sc_line in scope_wrapped {
                builder.write_mono_line(46, "8.5", "0.16 0.24 0.32", &sc_line, 13);
            }
            for (idx, sum_line) in summary_wrapped.iter().enumerate() {
                let prefixed = if idx == 0 {
                    format!("Summary: {sum_line}")
                } else {
                    format!("         {sum_line}")
                };
                builder.write_mono_line(46, "8.5", "0.14 0.18 0.24", &prefixed, 13);
            }
            builder.draw_divider();
        }
    }

    let page_streams = builder.into_pages();
    let page_count = page_streams.len();

    let font_bold_id = 3usize;
    let font_mono_id = 4usize;
    let first_page_obj_id = 5usize;

    let mut page_ids = Vec::with_capacity(page_count);
    for idx in 0..page_count {
        page_ids.push(first_page_obj_id + idx * 2);
    }
    let kids_refs = page_ids
        .iter()
        .map(|id| format!("{id} 0 R"))
        .collect::<Vec<_>>()
        .join(" ");

    let mut objects: Vec<Vec<u8>> = Vec::with_capacity(4 + page_count * 2);
    objects.push(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_vec());
    objects.push(
        format!("2 0 obj\n<< /Type /Pages /Kids [{kids_refs}] /Count {page_count} >>\nendobj\n")
            .into_bytes(),
    );
    objects.push(
        format!(
            "{font_bold_id} 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n"
        )
        .into_bytes(),
    );
    objects.push(
        format!(
            "{font_mono_id} 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n"
        )
        .into_bytes(),
    );

    for (idx, stream_str) in page_streams.into_iter().enumerate() {
        let page_obj_id = first_page_obj_id + idx * 2;
        let content_obj_id = page_obj_id + 1;
        let stream_bytes = stream_str.into_bytes();

        let page_obj = format!(
            "{page_obj_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F1 {font_bold_id} 0 R /F2 {font_mono_id} 0 R >> >> /Contents {content_obj_id} 0 R >>\nendobj\n"
        )
        .into_bytes();

        let mut content_obj = format!(
            "{content_obj_id} 0 obj\n<< /Length {} >>\nstream\n",
            stream_bytes.len()
        )
        .into_bytes();
        content_obj.extend_from_slice(&stream_bytes);
        content_obj.extend_from_slice(b"\nendstream\nendobj\n");

        objects.push(page_obj);
        objects.push(content_obj);
    }

    let mut pdf = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());

    for obj in &objects {
        offsets.push(pdf.len());
        pdf.extend_from_slice(obj);
    }

    let xref_offset = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for off in offsets {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }

    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
            objects.len() + 1,
            xref_offset
        )
        .as_bytes(),
    );

    pdf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_formula_injection_sanitizer_neutralizes_all_leading_triggers_and_escapes_quotes() {
        assert_eq!(
            sanitize_csv_cell("=CMD|' /C calc'!A0"),
            "\"'=CMD|' /C calc'!A0\""
        );
        assert_eq!(sanitize_csv_cell("+SUM(1,2)"), "\"'+SUM(1,2)\"");
        assert_eq!(sanitize_csv_cell("-2+3+cmd"), "\"'-2+3+cmd\"");
        assert_eq!(sanitize_csv_cell("@SUM(A1:A2)"), "\"'@SUM(A1:A2)\"");
        assert_eq!(sanitize_csv_cell("\t=1+1"), "\"'\t=1+1\"");
        assert_eq!(
            sanitize_csv_cell("  =HYPERLINK(\"http://evil\")"),
            "\"'  =HYPERLINK(\"\"http://evil\"\")\""
        );
        assert_eq!(
            sanitize_csv_cell("\u{00A0}=SUM(1,2)"),
            "\"'\u{00A0}=SUM(1,2)\""
        );
        assert_eq!(
            sanitize_csv_cell("\u{FEFF}+CMD"),
            "\"'\u{FEFF}+CMD\""
        );
        assert_eq!(sanitize_csv_cell("Router X100"), "Router X100");
        assert_eq!(sanitize_csv_cell("Living Room, TV"), "\"Living Room, TV\"");
    }

    #[test]
    fn privacy_masking_and_pdf_generator_produce_valid_masked_documents_without_clipping() {
        assert_eq!(mask_ipv4_address("192.168.1.45"), "192.168.1.xxx");
        assert_eq!(mask_mac_address("30:1f:48:aa:bb:cc"), "30:1F:48:**:**:**");
        assert_eq!(
            mask_optional_user_label(Some("Lab Desktop"), true),
            "[REDACTED]"
        );

        let long_summary = "Gateway 192.168.1.1 and prior hop 10.20.30.1 reachable (1 ms), but upstream DNS probes 1.1.1.1 and 9.9.9.9 experienced sustained 100% packet loss across consecutive verification intervals.";
        let wrapped = wrap_text_to_width(long_summary, 84);
        assert!(wrapped.len() >= 2);
        for line in &wrapped {
            assert!(line.chars().count() <= 84);
        }
        assert_eq!(wrapped.join(" "), long_summary);

        let status = IspMonitorStatusSnapshot {
            is_running: true,
            last_checked_at_utc: Some("2026-11-29T12:00:00.123456789+00:00".to_owned()),
            gateway_ipv4: Some("192.168.1.1".to_owned()),
            gateway_latency_ms: Some(1),
            public_dns_latency_ms: Some(18),
            jitter_ms: 3,
            rolling_packet_loss_percent: 12,
            total_probes_sent: 100,
            total_probes_lost: 12,
            active_incident: None,
            recent_samples: Vec::new(),
        };
        let incidents = vec![IspOutageIncidentRecord {
            id: 1,
            started_at_utc: "2026-11-29T11:45:00.987654321+00:00".to_owned(),
            ended_at_utc: Some("2026-11-29T11:47:30.000000000+00:00".to_owned()),
            duration_seconds: 150,
            peak_loss_percent: 100,
            fault_scope: "Upstream ISP Line (Automation Rule Triggered)".to_owned(),
            summary: long_summary.to_owned(),
        }];

        let csv = generate_isp_incidents_csv(&status, &incidents, true);
        assert!(csv.contains("192.168.1.xxx"));
        assert!(csv.contains("10.20.30.xxx"));
        assert!(!csv.contains("192.168.1.1"));
        assert!(!csv.contains("10.20.30.1"));
        assert!(csv.contains("1.1.1.1"));

        let pdf = generate_isp_accountability_pdf(
            &status,
            &incidents,
            Some("192.168.1.1"),
            Some("SecretSSID"),
            true,
            "2026-11-29T12:00:00.123456789+00:00",
        );
        assert!(pdf.starts_with(b"%PDF-1.4\n"));
        assert!(pdf.ends_with(b"%%EOF\n"));
        let pdf_text = String::from_utf8_lossy(&pdf);
        assert!(pdf_text.contains("192.168.1.xxx"));
        assert!(pdf_text.contains("10.20.30.xxx"));
        assert!(!pdf_text.contains("10.20.30.1"));
        assert!(!pdf_text.contains("SecretSSID"));
        assert!(pdf_text.contains("Custom Labels Masked"));
        assert!(pdf_text.contains("Automation Rule Triggered"));
        assert!(pdf_text.contains("verification"));
        assert!(pdf_text.contains("intervals."));

        let unnicknamed_dev = DiscoveredDeviceRecord {
            id: "dev_1".to_owned(),
            network_id: "net_1".to_owned(),
            mac_address: "30:1F:48:AA:BB:CC".to_owned(),
            ipv4_address: "192.168.1.77".to_owned(),
            hostname: Some("Alice-Personal-Phone".to_owned()),
            vendor_oui: Some("Apple".to_owned()),
            auto_category: crate::contracts::DeviceCategory::Mobile,
            custom_category: None,
            effective_category: crate::contracts::DeviceCategory::Mobile,
            nickname: None,
            display_name: "Alice-Personal-Phone (192.168.1.77)".to_owned(),
            room_group: Some("Bedroom".to_owned()),
            notes: None,
            services: Vec::new(),
            upnp_model: None,
            open_ports: Vec::new(),
            is_online: true,
            is_gateway: false,
            is_this_host: false,
            is_newly_discovered: false,
            latency_ms: Some(4),
            first_seen_utc: "2026-11-29T12:00:00Z".to_owned(),
            last_seen_utc: "2026-11-29T12:05:00Z".to_owned(),
        };
        let dev_csv = generate_devices_csv(&[unnicknamed_dev], true);
        assert!(!dev_csv.contains("Alice-Personal-Phone"));
        assert!(!dev_csv.contains("192.168.1.77"));
        assert!(!dev_csv.contains("Bedroom"));
        assert!(dev_csv.contains("Apple,192.168.1.xxx,30:1F:48:**:**:**"));
    }
}
