import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Bar, BarChart, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { getReport, getScans, pdfUrl } from '../api'
import { SEVERITY_COLOR, SEVERITY_ORDER, useDuration } from '../components/severity'
import { PortsTable } from '../components/ui'
import { useI18n } from '../i18n'
import type { Report, ScanSummary } from '../types'

const SERVICE_COLORS = ['#34d399', '#38bdf8', '#a78bfa', '#f472b6', '#fbbf24', '#94a3b8']

export default function Dashboard() {
  const { t, locale } = useI18n()
  const fmt = useDuration()
  const [scans, setScans] = useState<ScanSummary[] | null>(null)
  const [selected, setSelected] = useState<string>('')
  const [report, setReport] = useState<Report | null>(null)

  useEffect(() => {
    getScans()
      .then((list) => {
        setScans(list)
        setSelected(list[0]?.id ?? '')
      })
      .catch(() => setScans([]))
  }, [])

  useEffect(() => {
    if (!selected) return
    getReport(selected)
      .then((r) => setReport('status' in r ? null : r))
      .catch(() => setReport(null))
  }, [selected])

  if (scans === null) return <section className="page"><p className="muted">{t('report.loading')}</p></section>
  if (scans.length === 0)
    return (
      <section className="page">
        <h1>{t('dash.title')}</h1>
        <p className="muted">{t('dash.empty')}</p>
        <Link className="btn primary" to="/demo">{t('nav.demo')}</Link>
      </section>
    )

  const current = report?.id === selected ? report : null
  const severityData = current
    ? SEVERITY_ORDER.map((s) => ({ key: s, name: t(`sev.${s}`), value: current.summary.by_severity[s] }))
    : []
  const serviceData = current
    ? Object.entries(current.summary.services).map(([name, value]) => ({ name, value }))
    : []

  return (
    <section className="page">
      <h1>{t('dash.title')}</h1>

      <div className="toolbar">
        <label>
          {t('dash.scans')}
          <select value={selected} onChange={(e) => setSelected(e.target.value)}>
            {scans.map((s) => (
              <option key={s.id} value={s.id}>
                {new Date(s.started_at).toLocaleString(locale)} · {s.target}
              </option>
            ))}
          </select>
        </label>
        {current && <Link className="btn" to={`/report/${current.id}`}>{t('dash.fullReport')}</Link>}
        {current?.id && <a className="btn" href={pdfUrl(current.id)} download>{t('report.pdf')}</a>}
      </div>

      {current && (
        <>
          <div className="stats">
            <Stat label={t('dash.open')} value={current.summary.open_ports} />
            <Stat label={t('dash.vulns')} value={current.summary.vulnerabilities} />
            <Stat label={t('dash.critical')} value={current.summary.by_severity.critical} color={SEVERITY_COLOR.critical} />
            <Stat label={t('dash.duration')} value={fmt(current.duration_ms)} />
          </div>

          <div className="charts">
            <div className="card">
              <h3>{t('dash.bySeverity')}</h3>
              <ResponsiveContainer width="100%" height={240}>
                <BarChart data={severityData} margin={{ left: -16 }}>
                  <XAxis dataKey="name" stroke="#94a3b8" tickLine={false} />
                  <YAxis stroke="#94a3b8" allowDecimals={false} tickLine={false} axisLine={false} />
                  <Tooltip cursor={{ fill: 'rgba(148,163,184,.08)' }} contentStyle={tooltipStyle} />
                  <Bar dataKey="value" radius={[6, 6, 0, 0]} isAnimationActive={false}>
                    {severityData.map((d) => (
                      <Cell key={d.key} fill={SEVERITY_COLOR[d.key]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
            <div className="card">
              <h3>{t('dash.services')}</h3>
              <ResponsiveContainer width="100%" height={240}>
                <PieChart>
                  <Pie isAnimationActive={false} data={serviceData} dataKey="value" nameKey="name" innerRadius={55} outerRadius={90} paddingAngle={2} stroke="none" label={({ name }) => name}>
                    {serviceData.map((d, i) => (
                      <Cell key={d.name} fill={SERVICE_COLORS[i % SERVICE_COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={tooltipStyle} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          </div>

          <h2>{t('dash.list')}</h2>
          {current.hosts.map((h) => (
            <div key={h.ip}>
              <p className="mono muted">{h.ip}</p>
              <PortsTable ports={h.ports} reportId={current.id} />
            </div>
          ))}
        </>
      )}
    </section>
  )
}

const tooltipStyle = { background: '#0f172a', border: '1px solid #1e293b', borderRadius: 8, color: '#e2e8f0' }

function Stat({ label, value, color }: { label: string; value: string | number; color?: string }) {
  return (
    <div className="card stat">
      <span className="muted">{label}</span>
      <strong style={color ? { color } : undefined}>{value}</strong>
    </div>
  )
}
