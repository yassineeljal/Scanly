import type { PortReport, Severity } from '../types'

export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: '#f43f5e',
  high: '#fb923c',
  medium: '#facc15',
  low: '#4ade80',
  unknown: '#64748b',
}

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'unknown']

export function topSeverity(p: PortReport): Severity | null {
  const found = SEVERITY_ORDER.find((s) => p.vulnerabilities.some((v) => v.severity === s))
  return found ?? null
}

export function productLabel(p: PortReport): string {
  const s = p.service
  if (!s) return '-'
  return [s.product ?? s.name, s.version].filter(Boolean).join(' ')
}

export function useDuration() {
  return (ms: number) => (ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`)
}
