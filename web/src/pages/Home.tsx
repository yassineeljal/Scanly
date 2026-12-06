import { Link } from 'react-router-dom'
import { useI18n } from '../i18n'

const REPO = 'https://github.com/yassineeljal/Scanly'

export default function Home() {
  const { t } = useI18n()
  return (
    <>
      <section className="hero">
        <p className="eyebrow">{t('home.eyebrow')}</p>
        <h1>{t('home.title')}</h1>
        <p className="lead">{t('home.lead')}</p>
        <div className="cta">
          <Link to="/demo" className="btn primary">
            {t('home.cta.demo')}
          </Link>
          <a href={REPO} className="btn" target="_blank" rel="noreferrer">
            {t('home.cta.github')}
          </a>
        </div>
      </section>

      <section className="terminal" aria-label="Terminal example">
        <div className="terminal-bar">
          <i /> <i /> <i />
        </div>
        <pre>
          <span className="dim">$</span> scanly scan 127.0.0.1 -p 2121,2222,8081,8082{'\n\n'}
          {'PORT       SERVICE  PRODUCT       VERSION  CVEs  TOP RISK\n'}
          {'2121/tcp   ftp      ProFTPD       1.3.5a   13    '}
          <b className="c-critical">critical</b>
          {'\n2222/tcp   ssh      OpenSSH       8.4      35    '}
          <b className="c-critical">critical</b>
          {'\n8081/tcp   http     nginx         1.18.0   6     '}
          <b className="c-high">high</b>
          {'\n8082/tcp   http     Apache httpd  2.4.49   88    '}
          <b className="c-critical">critical</b>
        </pre>
        <p className="caption">{t('home.terminal.caption')}</p>
      </section>

      <section className="features">
        {(['f1', 'f2', 'f3'] as const).map((f) => (
          <article key={f} className="card">
            <h3>{t(`home.${f}.title`)}</h3>
            <p>{t(`home.${f}.body`)}</p>
          </article>
        ))}
      </section>
    </>
  )
}
