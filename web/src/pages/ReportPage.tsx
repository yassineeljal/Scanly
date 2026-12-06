import { useEffect, useState } from 'react'
import { useParams } from 'react-router-dom'
import { getReport, pdfUrl } from '../api'
import { productLabel, useDuration } from '../components/severity'
import { SeverityBadge } from '../components/ui'
import { useI18n } from '../i18n'
import type { PortReport, Report } from '../types'

const MAX_CVES = 25

export default function ReportPage() {
  const { id = '' } = useParams()
  const { t, locale } = useI18n()
  const fmt = useDuration()
  const [report, setReport] = useState<Report | null>(null)
  const [state, setState] = useState<'loading' | 'running' | 'missing' | 'ok'>('loading')

  useEffect(() => {
    getReport(id)
      .then((r) => {
        if ('status' in r) setState('running')
        else {
          setReport(r)
          setState('ok')
        }
      })
      .catch(() => setState('missing'))
  }, [id])

  useEffect(() => {
    if (state === 'ok' && location.hash) document.querySelector(location.hash)?.scrollIntoView()
  }, [state])

  if (state === 'loading') return <section className="page"><p className="muted">{t('report.loading')}</p></section>
  if (state === 'running') return <section className="page"><p className="muted">{t('report.running')}</p></section>
  if (state === 'missing' || !report) return <section className="page"><p className="error">{t('report.notFound')}</p></section>

  return (
    <section className="page">
      <div className="title-row">
        <h1>{t('report.title')}</h1>
        <a className="btn" href={pdfUrl(report.id ?? id)} download>{t('report.pdf')}</a>
      </div>
      <dl className="meta">
        <div><dt>{t('report.target')}</dt><dd>{report.target}</dd></div>
        <div><dt>{t('report.ports')}</dt><dd className="mono">{report.ports}</dd></div>
        <div><dt>{t('report.started')}</dt><dd>{new Date(report.started_at).toLocaleString(locale)}</dd></div>
        <div><dt>{t('dash.duration')}</dt><dd>{fmt(report.duration_ms)}</dd></div>
      </dl>

      {report.hosts.length === 0 && <p className="muted">{t('report.noPorts')}</p>}
      {report.hosts.map((h) => (
        <div key={h.ip}>
          <h2 className="mono">{h.ip}</h2>
          {h.os && (
            <details className="card os">
              <summary>
                {t('report.os')}: <strong>{h.os.family}</strong>{' '}
                <span className="muted">({t('report.os.confidence', { level: t(`conf.${h.os.confidence}`) })})</span>
              </summary>
              <ul>
                {h.os.evidence.map((e) => (
                  <li key={e} className="mono">{e}</li>
                ))}
              </ul>
            </details>
          )}
          {h.ports.map((p) => <PortCard key={`${p.port}/${p.protocol}`} p={p} />)}
        </div>
      ))}
    </section>
  )
}

function PortCard({ p }: { p: PortReport }) {
  const { t } = useI18n()
  const shown = p.vulnerabilities.slice(0, MAX_CVES)
  return (
    <article className="card port" id={`port-${p.port}-${p.protocol}`}>
      <header>
        <h3 className="mono">{p.port}/{p.protocol}</h3>
        <span>{p.service?.name ?? 'unknown'} · {productLabel(p)}</span>
      </header>
      {p.banner && <pre className="banner" title={t('table.banner')}>{p.banner}</pre>}
      {p.lookup_error && <p className="error">{t('report.lookupFailed')}: {p.lookup_error}</p>}
      {!p.lookup_error && p.vulnerabilities.length === 0 && (
        <p className="muted">{p.service?.cpe ? t('report.noCves') : t('report.noVersion')}</p>
      )}
      {shown.length > 0 && (
        <div className="table-wrap">
          <table className="cves">
            <thead>
              <tr><th>CVE</th><th>{t('report.score')}</th><th>{t('table.risk')}</th><th /></tr>
            </thead>
            <tbody>
              {shown.map((v) => (
                <tr key={v.id}>
                  <td className="mono"><a href={v.url} target="_blank" rel="noreferrer">{v.id}</a></td>
                  <td className="mono">{v.score?.toFixed(1) ?? '-'}</td>
                  <td><SeverityBadge severity={v.severity} /></td>
                  <td className="desc">{v.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {p.vulnerabilities.length > shown.length && (
        <p className="muted">{t('report.more', { n: p.vulnerabilities.length - shown.length })}</p>
      )}
    </article>
  )
}
