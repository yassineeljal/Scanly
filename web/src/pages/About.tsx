import { useI18n } from '../i18n'

export default function About() {
  const { t } = useI18n()
  return (
    <section className="page">
      <h1>{t('about.title')}</h1>
      <p className="lead">{t('about.body')}</p>
      <div className="features">
        <article className="card">
          <h3>{t('about.author')}</h3>
          <p>Yassine El Jal<br />{t('about.program')}</p>
        </article>
        <article className="card">
          <h3>{t('about.stack')}</h3>
          <p>{t('about.stack.body')}</p>
        </article>
        <article className="card">
          <h3>{t('about.links')}</h3>
          <p>
            <a href="https://github.com/yassineeljal/Scanly" target="_blank" rel="noreferrer">GitHub · Scanly</a>
            <br />
            <a href="https://www.linkedin.com/in/yassine-el-jal-6718b42b6/" target="_blank" rel="noreferrer">LinkedIn</a>
          </p>
        </article>
      </div>
      <article className="card warn">
        <h3>{t('about.legal.title')}</h3>
        <p>{t('about.legal.body')}</p>
      </article>
    </section>
  )
}
