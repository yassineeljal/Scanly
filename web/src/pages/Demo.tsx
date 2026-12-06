import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { ApiError, eventsUrl, getTargets, startScan } from '../api'
import { PortsTable } from '../components/ui'
import { useI18n } from '../i18n'
import type { LabTarget, PortReport, Report, ScanEvent } from '../types'

interface Row {
  ip: string
  port: number
  details?: PortReport
}

type Phase = 'idle' | 'scanning' | 'done'

export default function Demo() {
  const { t } = useI18n()
  const [targets, setTargets] = useState<LabTarget[]>([])
  const [targetId, setTargetId] = useState('')
  const [phase, setPhase] = useState<Phase>('idle')
  const [progress, setProgress] = useState({ done: 0, total: 0 })
  const [rows, setRows] = useState<Row[]>([])
  const [report, setReport] = useState<Report | null>(null)
  const [error, setError] = useState('')
  const source = useRef<EventSource | null>(null)

  useEffect(() => {
    getTargets()
      .then((list) => {
        setTargets(list)
        setTargetId(list[0]?.id ?? '')
      })
      .catch(() => setError(t('demo.error.api')))
    return () => source.current?.close()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const run = async () => {
    setError('')
    setRows([])
    setReport(null)
    setProgress({ done: 0, total: 0 })
    setPhase('scanning')
    try {
      const { id } = await startScan(targetId)
      const es = new EventSource(eventsUrl(id))
      source.current = es

      const on = <T extends ScanEvent['type']>(type: T, fn: (e: Extract<ScanEvent, { type: T }>) => void) =>
        es.addEventListener(type, (m) => fn(JSON.parse((m as MessageEvent).data)))

      on('progress', (e) => setProgress({ done: e.done, total: e.total }))
      on('port_open', (e) =>
        setRows((r) => (r.some((x) => x.ip === e.ip && x.port === e.port) ? r : [...r, { ip: e.ip, port: e.port }])),
      )
      on('port_details', (e) =>
        setRows((r) => r.map((x) => (x.ip === e.ip && x.port === e.details.port ? { ...x, details: e.details } : x))),
      )
      es.addEventListener('done', (m) => {
        setReport(JSON.parse((m as MessageEvent).data))
        setPhase('done')
        es.close()
      })
      es.addEventListener('error', () => {
        // EventSource also fires `error` on normal close; only report when unfinished.
        if (es.readyState === EventSource.CLOSED) return
        es.close()
        setError(t('demo.error.generic'))
        setPhase('idle')
      })
    } catch (e) {
      setPhase('idle')
      if (e instanceof ApiError && e.status === 429) {
        setError(`${t('demo.error.rate')} ${e.retryAfter ? t('demo.retry', { n: e.retryAfter }) : ''}`)
      } else if (e instanceof ApiError && e.status === 503) setError(t('demo.error.busy'))
      else if (e instanceof ApiError) setError(e.message)
      else setError(t('demo.error.api'))
    }
  }

  const pct = progress.total ? Math.round((progress.done / progress.total) * 100) : 0
  const identifying = phase === 'scanning' && progress.total > 0 && progress.done === progress.total
  const busy = phase === 'scanning'

  return (
    <section className="page">
      <h1>{t('demo.title')}</h1>
      <p className="lead">{t('demo.lead')}</p>

      <div className="toolbar">
        <label>
          {t('demo.target')}
          <select value={targetId} onChange={(e) => setTargetId(e.target.value)} disabled={busy}>
            {targets.map((x) => (
              <option key={x.id} value={x.id}>
                {x.label} ({x.ports})
              </option>
            ))}
          </select>
        </label>
        <button className="btn primary" onClick={run} disabled={busy || !targetId}>
          {busy ? t('demo.running') : t('demo.launch')}
        </button>
      </div>

      {error && <p className="error" role="alert">{error}</p>}

      {phase !== 'idle' && (
        <div className="progress" aria-live="polite">
          <div className="bar">
            <div style={{ width: `${phase === 'done' ? 100 : pct}%` }} />
          </div>
          <span>
            {phase === 'done'
              ? t('demo.phase.done')
              : identifying
                ? t('demo.phase.identify')
                : `${t('demo.phase.scan')} · ${progress.done}/${progress.total} ${t('demo.probes')}`}
          </span>
        </div>
      )}

      {phase === 'idle' && !error && rows.length === 0 && <p className="muted">{t('demo.idle')}</p>}

      {report ? (
        <>
          {report.hosts.map((h) => (
            <PortsTable key={h.ip} ports={h.ports} />
          ))}
          {report.id && (
            <Link className="btn primary" to={`/report/${report.id}`}>
              {t('demo.viewReport')}
            </Link>
          )}
        </>
      ) : (
        rows.length > 0 && (
          <div className="table-wrap">
            <table>
              <tbody>
                {rows.map((r) => (
                  <tr key={`${r.ip}:${r.port}`} className="enter">
                    <td className="mono">{r.ip}:{r.port}</td>
                    <td>{r.details ? (r.details.service?.name ?? '-') : <span className="muted">{t('demo.waiting')}</span>}</td>
                    <td className="mono">
                      {r.details?.service?.product ? `${r.details.service.product} ${r.details.service.version ?? ''}` : ''}
                    </td>
                    <td>
                      <span className="badge" style={{ ['--c' as string]: '#34d399' }}>{t('demo.open')}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      )}
    </section>
  )
}
