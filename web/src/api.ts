import type { LabTarget, Report, ScanDiff, ScanSummary } from './types'

export const API = (import.meta.env.VITE_API_URL ?? '').replace(/\/$/, '')

export class ApiError extends Error {
  status: number
  retryAfter?: number
  constructor(status: number, message: string, retryAfter?: number) {
    super(message)
    this.status = status
    this.retryAfter = retryAfter
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API}${path}`, init)
  if (!res.ok) {
    const body = await res.json().catch(() => ({}))
    const retry = Number(res.headers.get('retry-after')) || undefined
    throw new ApiError(res.status, body.error ?? res.statusText, retry)
  }
  return res.json()
}

export const getTargets = () => request<LabTarget[]>('/api/targets')
export const getScans = () => request<ScanSummary[]>('/api/scans')
export interface RunningScan {
  id: string
  status: 'running'
}

export const getReport = (id: string) => request<Report | RunningScan>(`/api/scans/${id}`)
export const startScan = (targetId: string) =>
  request<{ id: string }>('/api/scans', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ target_id: targetId }),
  })
export const eventsUrl = (id: string) => `${API}/api/scans/${id}/events`
export const getDiff = (oldId: string, newId: string) => request<ScanDiff>(`/api/scans/${oldId}/diff/${newId}`)
export const pdfUrl = (id: string) => `${API}/api/scans/${id}/report.pdf`
