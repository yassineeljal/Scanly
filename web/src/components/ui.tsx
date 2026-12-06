import { Link } from 'react-router-dom'
import { useI18n } from '../i18n'
import type { PortReport, Severity } from '../types'
import { SEVERITY_COLOR, productLabel, topSeverity } from './severity'

export function SeverityBadge({ severity }: { severity: Severity }) {
  const { t } = useI18n()
  return (
    <span className="badge" style={{ ['--c' as string]: SEVERITY_COLOR[severity] }}>
      {t(`sev.${severity}`)}
    </span>
  )
}

export function PortsTable({ ports, reportId }: { ports: PortReport[]; reportId?: string }) {
  const { t } = useI18n()
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{t('table.port')}</th>
            <th>{t('table.service')}</th>
            <th>{t('table.version')}</th>
            <th>{t('table.cves')}</th>
            <th>{t('table.risk')}</th>
          </tr>
        </thead>
        <tbody>
          {ports.map((p) => {
            const top = topSeverity(p)
            return (
              <tr key={`${p.port}/${p.protocol}`}>
                <td className="mono">
                  {reportId ? <Link to={`/report/${reportId}#port-${p.port}-${p.protocol}`}>{p.port}/{p.protocol}</Link> : `${p.port}/${p.protocol}`}
                </td>
                <td>
                  {p.service?.name ?? '-'}
                  {p.state && p.state !== 'open' && (
                    <span className="badge state" style={{ ['--c' as string]: '#94a3b8' }}>{p.state}</span>
                  )}
                </td>
                <td className="mono">{p.service?.product ? productLabel(p) : (p.service?.version ?? '-')}</td>
                <td className="mono">{p.vulnerabilities.length}</td>
                <td>{top ? <SeverityBadge severity={top} /> : '-'}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
