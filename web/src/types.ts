// Mirrors the Rust report schema (crates/core/src/report.rs). Keep in sync.
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'unknown'

export interface Vulnerability {
  id: string
  score: number | null
  severity: Severity
  description: string
  published: string | null
  url: string
}

export interface Service {
  name: string
  product: string | null
  version: string | null
  cpe: string | null
}

export interface OsGuess {
  family: string
  confidence: 'low' | 'medium' | 'high'
  evidence: string[]
}

export interface PortReport {
  port: number
  protocol: string
  /** Absent in reports stored before UDP support: treat as 'open'. */
  state?: 'open' | 'open|filtered'
  banner: string | null
  service: Service | null
  vulnerabilities: Vulnerability[]
  lookup_error?: string
}

export interface HostReport {
  ip: string
  os?: OsGuess
  ports: PortReport[]
}

export interface Summary {
  hosts_with_open_ports: number
  open_ports: number
  open_filtered_ports?: number
  vulnerabilities: number
  by_severity: Record<Exclude<Severity, 'unknown'>, number> & { unknown: number }
  services: Record<string, number>
}

export interface Report {
  id?: string
  target: string
  ports: string
  started_at: string
  duration_ms: number
  hosts: HostReport[]
  summary: Summary
}

export interface ScanSummary {
  id: string
  target_id: string | null
  target: string
  started_at: string
  duration_ms: number
  open_ports: number
  vulnerabilities: number
  critical: number
  high: number
  medium: number
  low: number
}

export interface LabTarget {
  id: string
  label: string
  ports: string
}

// Live events streamed by GET /api/scans/:id/events
export type ScanEvent =
  | { type: 'started'; probes: number }
  | { type: 'progress'; done: number; total: number }
  | { type: 'port_open'; ip: string; port: number; protocol?: string }
  | { type: 'port_details'; ip: string; details: PortReport }

export interface PortRef {
  ip: string
  port: number
  protocol: string
  service: string
}

export interface VulnChange {
  ip: string
  port: number
  protocol: string
  id: string
  score: number | null
  severity: Severity
}

// Mirrors crates/core/src/diff.rs
export interface ScanDiff {
  old_target: string
  new_target: string
  same_scope: boolean
  opened: PortRef[]
  closed: PortRef[]
  changed: { ip: string; port: number; protocol: string; from: string; to: string }[]
  new_vulns: VulnChange[]
  resolved_vulns: VulnChange[]
  alert: boolean
}
