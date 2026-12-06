import { NavLink, Outlet } from 'react-router-dom'
import { useI18n, type Key } from '../i18n'

const links: [string, Key][] = [
  ['/', 'nav.home'],
  ['/demo', 'nav.demo'],
  ['/dashboard', 'nav.dashboard'],
  ['/compare', 'nav.compare'],
  ['/how-it-works', 'nav.how'],
  ['/about', 'nav.about'],
]

export default function Layout() {
  const { t, lang, setLang } = useI18n()
  return (
    <>
      <div className="legal" role="note">
        {t('legal.banner')}
      </div>
      <header className="nav">
        <NavLink to="/" className="brand">
          <span className="brand-dot" aria-hidden />
          scanly
        </NavLink>
        <nav>
          {links.map(([to, key]) => (
            <NavLink key={to} to={to} end={to === '/'} className={({ isActive }) => (isActive ? 'active' : '')}>
              {t(key)}
            </NavLink>
          ))}
        </nav>
        <div className="lang" role="group" aria-label="Language">
          {(['en', 'fr'] as const).map((l) => (
            <button key={l} className={lang === l ? 'on' : ''} onClick={() => setLang(l)} aria-pressed={lang === l}>
              {l.toUpperCase()}
            </button>
          ))}
        </div>
      </header>
      <main>
        <Outlet />
      </main>
      <footer>{t('footer.text')}</footer>
    </>
  )
}
