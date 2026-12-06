import { useEffect, useState } from 'react'
import { getDiff, getScans } from '../api'
import { SeverityBadge } from '../components/ui'
import { useI18n } from '../i18n'
import type { PortRef, ScanDiff, ScanSummary } from '../types'

export default function Compare() {
  const { t, locale } = useI18n()
  const [scans, setScans] = useState<ScanSummary[] | null>(null)
  const [oldId, setOldId] = useState('')
  const [newId, setNewId] = useState('')
  const [result, setResult] = useState<{ key: string; diff: ScanDiff } | null>(null)
  const key = `${oldId}:${newId}`
  // Ignore a stale answer while the next one loads.
  const diff = result?.key === key ? result.diff : null

  useEffect(() => {
    getScans()
      .then((list) => {
        setScans(list)
        // The list is newest first: compare the latest scan to the one before it.
        setNewId(list[0]?.id ?? '')
        setOldId(list[1]?.id ?? '')
      })
      .catch(() => setScans([]))
  }, [])

  useEffect(() => {
    if (oldId && newId && oldId !== newId) {
      const k = `${oldId}:${newId}`
      getDiff(oldId, newId).then((d) => setResult({ key: k, diff: d })).catch(() => {})
    }
  }, [oldId, newId])

  if (scans === null) return <section className="page"><p className="muted">{t('report.loading')}</p></section>
  if (scans.length < 2)
    return (
      <section className="page">
        <h1>{t('cmp.title')}</h1>
        <p className="muted">{t('cmp.need')}</p>
      </section>
    )

  const label = (s: ScanSummary) => `${new Date(s.started_at).toLocaleString(locale)} · ${s.target}`
  const select = (value: string, set: (v: string) => void, title: string) => (
    <label>
      {title}
      <select value={value} onChange={(e) => set(e.target.value)}>
        {scans.map((s) => (
          <option key={s.id} value={s.id}>{label(s)}</option>
        ))}
      </select>
    </label>
  )

  const ports = (list: PortRef[]) => list.map((p) => `${p.ip}:${p.port}/${p.protocol}  ${p.service}`)
  const empty =
    diff &&
    !diff.opened.length && !diff.closed.length && !diff.changed.length &&
    !diff.new_vulns.length && !diff.resolved_vulns.length

  return (
    <section className="page">
      <h1>{t('cmp.title')}</h1>
      <p className="lead">{t('cmp.lead')}</p>
      <div className="toolbar">
        {select(oldId, setOldId, t('cmp.before'))}
        {select(newId, setNewId, t('cmp.after'))}
      </div>

      {oldId === newId && <p className="muted">{t('cmp.same')}</p>}
      {diff && (
        <>
          <p className={diff.alert ? 'alert' : 'okay'} role="status">{diff.alert ? t('cmp.alert') : t('cmp.ok')}</p>
          {!diff.same_scope && <p className="error">{t('cmp.scope')}</p>}
          {empty && <p className="muted">{t('cmp.none')}</p>}
          <Block title={t('cmp.opened')} lines={ports(diff.opened)} color="#f43f5e" sign="+" />
          <Block title={t('cmp.closed')} lines={ports(diff.closed)} color="#4ade80" sign="−" />
          <Block
            title={t('cmp.changed')}
            lines={diff.changed.map((c) => `${c.ip}:${c.port}/${c.protocol}  ${c.from} → ${c.to}`)}
            color="#facc15"
            sign="~"
          />
          <VulnBlock title={t('cmp.newVulns')} items={diff.new_vulns} sign="+" />
          <VulnBlock title={t('cmp.resolved')} items={diff.resolved_vulns} sign="−" />
        </>
      )}
    </section>
  )
}

function Block({ title, lines, color, sign }: { title: string; lines: string[]; color: string; sign: string }) {
  if (!lines.length) return null
  return (
    <div className="card diff" style={{ ['--c' as string]: color }}>
      <h3>{title}</h3>
      <ul>
        {lines.map((l) => (
          <li key={l} className="mono"><b>{sign}</b> {l}</li>
        ))}
      </ul>
    </div>
  )
}

function VulnBlock({ title, items, sign }: { title: string; items: ScanDiff['new_vulns']; sign: string }) {
  if (!items.length) return null
  return (
    <div className="card diff" style={{ ['--c' as string]: sign === '+' ? '#f43f5e' : '#4ade80' }}>
      <h3>{title} ({items.length})</h3>
      <ul>
        {items.slice(0, 50).map((v) => (
          <li key={`${v.ip}${v.port}${v.protocol}${v.id}`} className="mono">
            <b>{sign}</b> {v.ip}:{v.port}/{v.protocol} · <a href={`https://nvd.nist.gov/vuln/detail/${v.id}`} target="_blank" rel="noreferrer">{v.id}</a>{' '}
            <SeverityBadge severity={v.severity} />
          </li>
        ))}
      </ul>
    </div>
  )
}
