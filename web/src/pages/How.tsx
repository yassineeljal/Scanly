import { useI18n } from '../i18n'

export default function How() {
  const { t } = useI18n()
  return (
    <section className="page">
      <h1>{t('how.title')}</h1>
      <p className="lead">{t('how.lead')}</p>

      <h2>{t('how.arch')}</h2>
      <ArchitectureDiagram />

      <div className="features">
        {(['handshake', 'banner', 'cve', 'safe'] as const).map((k) => (
          <article key={k} className="card">
            <h3>{t(`how.${k}.title`)}</h3>
            <p>{t(`how.${k}.body`)}</p>
          </article>
        ))}
      </div>

      <HandshakeDiagram />
    </section>
  )
}

function Box({ x, y, w, label, sub, accent }: { x: number; y: number; w: number; label: string; sub?: string; accent?: boolean }) {
  return (
    <g>
      <rect x={x} y={y} width={w} height={54} rx={10} className={accent ? 'box accent' : 'box'} />
      <text x={x + w / 2} y={y + (sub ? 24 : 32)} textAnchor="middle" className="box-label">{label}</text>
      {sub && <text x={x + w / 2} y={y + 42} textAnchor="middle" className="box-sub">{sub}</text>}
    </g>
  )
}

function ArchitectureDiagram() {
  return (
    <svg viewBox="0 0 720 300" role="img" aria-label="Scanly architecture" className="diagram">
      <Box x={20} y={20} w={150} label="React site" sub="Vite · Recharts" />
      <Box x={285} y={20} w={150} label="scanly-api" sub="axum · SSE · SQLite" />
      <Box x={550} y={20} w={150} label="scanly-cli" sub="clap · indicatif" />
      <path d="M170 47h115M435 47h0M550 47H435" className="line" markerEnd="url(#a)" />
      <path d="M360 74v52M625 74V100H360" className="line" />
      <Box x={235} y={126} w={250} label="scanly-core" sub="the engine" accent />
      <path d="M270 180v36M360 180v36M450 180v36" className="line" markerEnd="url(#a)" />
      <Box x={150} y={216} w={130} label="scanner" sub="tokio TCP connect" />
      <Box x={295} y={216} w={130} label="fingerprint" sub="banner → CPE" />
      <Box x={440} y={216} w={130} label="cve" sub="NVD + cache" />
      <defs>
        <marker id="a" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
          <path d="M0 0L10 5L0 10z" fill="#475569" />
        </marker>
      </defs>
    </svg>
  )
}

function HandshakeDiagram() {
  const { t } = useI18n()
  const rows: [string, number, boolean][] = [
    [t('how.step.syn'), 70, true],
    [t('how.step.synack'), 120, false],
    [t('how.step.ack'), 170, true],
    [t('how.step.banner'), 220, false],
  ]
  return (
    <svg viewBox="0 0 520 260" role="img" aria-label={t('how.handshake.title')} className="diagram small">
      <text x={60} y={28} className="box-label" textAnchor="middle">scanly</text>
      <text x={460} y={28} className="box-label" textAnchor="middle">service</text>
      <path d="M60 40v200M460 40v200" className="line" />
      {rows.map(([label, y, right]) => (
        <g key={label}>
          <path d={right ? `M60 ${y}H452` : `M460 ${y}H68`} className="line strong" markerEnd="url(#b)" />
          <text x={260} y={y - 8} textAnchor="middle" className="box-sub mono">{label}</text>
        </g>
      ))}
      <defs>
        <marker id="b" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
          <path d="M0 0L10 5L0 10z" fill="#34d399" />
        </marker>
      </defs>
    </svg>
  )
}
