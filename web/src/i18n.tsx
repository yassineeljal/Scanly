import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'

const en = {
  'nav.home': 'Home',
  'nav.demo': 'Live demo',
  'nav.dashboard': 'Dashboard',
  'nav.how': 'How it works',
  'nav.about': 'About',
  'nav.compare': 'Compare',
  'cmp.title': 'Compare scans',
  'cmp.lead': 'See what changed between two scans of the same target. A new open port or a new high or critical CVE raises an alert.',
  'cmp.before': 'Before',
  'cmp.after': 'After',
  'cmp.need': 'You need at least two stored scans to compare. Run two from the live demo.',
  'cmp.alert': 'Alert: something new and risky appeared.',
  'cmp.ok': 'No alert.',
  'cmp.scope': 'These scans do not cover the same target and ports: the comparison may be misleading.',
  'cmp.opened': 'Newly open ports',
  'cmp.closed': 'Closed ports',
  'cmp.changed': 'Service changes',
  'cmp.newVulns': 'New CVEs',
  'cmp.resolved': 'Resolved CVEs',
  'cmp.none': 'No changes.',
  'cmp.same': 'Pick two different scans.',
  'legal.banner':
    'Only scan machines you own or have written permission to test. This demo only scans local lab containers.',

  'home.eyebrow': 'Rust · tokio · axum',
  'home.title': 'Find open ports. Name the service. Match the CVEs.',
  'home.lead':
    'Scanly is a concurrent port scanner written in Rust. It reads service banners, works out the exact software version, and looks it up in the NIST vulnerability database.',
  'home.cta.demo': 'Watch a live scan',
  'home.cta.github': 'View on GitHub',
  'home.f1.title': 'Fast',
  'home.f1.body':
    'Async TCP connect scanning with a bounded connection pool: hundreds of probes in flight, a /24 swept without melting your file descriptors.',
  'home.f2.title': 'Knows versions',
  'home.f2.body':
    'Banner grabbing and fingerprinting turn "SSH-2.0-OpenSSH_8.4" into a product, a version and a CPE name.',
  'home.f3.title': 'Linked to CVEs',
  'home.f3.body':
    'Every identified version is matched against the NVD, scored with CVSS and sorted from critical to low. Answers are cached in SQLite.',
  'home.terminal.caption': 'Same engine behind the CLI, the API and this site.',

  'demo.title': 'Live demo',
  'demo.lead':
    'Pick one of the lab targets: deliberately outdated containers that run on the demo server. Ports appear as they are found.',
  'demo.target': 'Target',
  'demo.launch': 'Run scan',
  'demo.running': 'Scanning…',
  'demo.idle': 'No scan yet. Pick a target and press "Run scan".',
  'demo.probes': 'probes',
  'demo.phase.scan': 'Probing ports',
  'demo.phase.identify': 'Identifying services and looking up CVEs (the NVD is rate limited, this can take a few seconds per service)',
  'demo.phase.done': 'Done',
  'demo.open': 'open',
  'demo.waiting': 'identifying…',
  'demo.viewReport': 'Open the full report',
  'demo.error.rate': 'Slow down: one scan at a time per visitor.',
  'demo.error.busy': 'The server is busy. Try again in a moment.',
  'demo.error.generic': 'Something went wrong.',
  'demo.error.api': 'Cannot reach the Scanly API.',
  'demo.retry': 'Retry in {n}s.',

  'table.port': 'Port',
  'table.service': 'Service',
  'table.version': 'Version',
  'table.cves': 'CVEs',
  'table.risk': 'Top risk',
  'table.banner': 'Banner',

  'sev.critical': 'Critical',
  'sev.high': 'High',
  'sev.medium': 'Medium',
  'sev.low': 'Low',
  'sev.unknown': 'Unknown',

  'dash.title': 'Dashboard',
  'dash.empty': 'No scans stored yet. Run one from the live demo.',
  'dash.scans': 'Recent scans',
  'dash.open': 'Open ports',
  'dash.vulns': 'Vulnerabilities',
  'dash.critical': 'Critical',
  'dash.duration': 'Duration',
  'dash.bySeverity': 'Vulnerabilities by severity',
  'dash.services': 'Services found',
  'dash.list': 'Services and versions',
  'dash.fullReport': 'Full report',

  'report.title': 'Scan report',
  'report.target': 'Target',
  'report.ports': 'Ports',
  'report.started': 'Started',
  'report.noCves': 'No known CVE for this version.',
  'report.noVersion': 'No version detected, so no CVE lookup was possible.',
  'report.lookupFailed': 'CVE lookup failed',
  'report.more': '… and {n} more on the NVD',
  'report.noPorts': 'No open ports found.',
  'report.running': 'This scan is still running.',
  'report.notFound': 'Report not found.',
  'report.score': 'CVSS',
  'report.nvd': 'NVD entry',
  'report.loading': 'Loading…',
  'report.pdf': 'Download PDF',
  'report.os': 'OS guess',
  'report.os.confidence': '{level} confidence',
  'conf.low': 'low',
  'conf.medium': 'medium',
  'conf.high': 'high',

  'how.title': 'How it works',
  'how.lead': 'One engine, three front ends. The CLI and the API only call the core crate.',
  'how.arch': 'Architecture',
  'how.handshake.title': 'The TCP handshake',
  'how.handshake.body':
    'A connect scan asks the OS to open a normal TCP connection. If the server answers SYN-ACK, the port is open; a RST means closed; silence means filtered. It needs no special privileges, which is why Scanly uses it.',
  'how.banner.title': 'Banner grabbing',
  'how.banner.body':
    'Many services speak first: SSH, FTP, SMTP and MySQL greet you with their name and version. Scanly waits briefly for that greeting. When a port stays silent it sends an HTTP HEAD request and reads the Server header.',
  'how.cve.title': 'From banner to CVE',
  'how.cve.body':
    'A regex rule extracts product and version, and builds a CPE name such as cpe:2.3:a:openbsd:openssh:8.4. The NVD returns every CVE whose affected range covers that version, each with a CVSS score: below 4 is low, below 7 medium, below 9 high, otherwise critical.',
  'how.safe.title': 'Staying on the right side of the law',
  'how.safe.body':
    'The public API never accepts an IP address. Visitors choose a whitelisted target id and the server maps it to a local lab container. Scans are rate limited per visitor.',
  'how.step.syn': 'SYN',
  'how.step.synack': 'SYN-ACK',
  'how.step.ack': 'ACK',
  'how.step.banner': 'banner',

  'about.title': 'About',
  'about.body':
    'Scanly is a personal project to learn network programming, async Rust and vulnerability management by building a small, honest alternative to nmap\'s service detection.',
  'about.stack': 'Stack',
  'about.stack.body': 'Rust (tokio, axum, sqlx, clap), SQLite, React, Vite, TypeScript, Recharts.',
  'about.author': 'Author',
  'about.program': 'IT Engineering student',
  'about.links': 'Links',
  'about.legal.title': 'Responsible use',
  'about.legal.body':
    'Scanning systems you do not own can be illegal. Use Scanly on your own machines, on lab containers, or on targets that explicitly allow it (for example scanme.nmap.org).',

  'footer.text': 'Scanly · for educational use only',
} as const

type Key = keyof typeof en
export type Lang = 'en' | 'fr'

const fr: Record<Key, string> = {
  'nav.home': 'Accueil',
  'nav.demo': 'Démo en direct',
  'nav.dashboard': 'Tableau de bord',
  'nav.how': 'Comment ça marche',
  'nav.about': 'À propos',
  'nav.compare': 'Comparer',
  'cmp.title': 'Comparer des scans',
  'cmp.lead': 'Vois ce qui a changé entre deux scans de la même cible. Un nouveau port ouvert ou une nouvelle CVE élevée ou critique déclenche une alerte.',
  'cmp.before': 'Avant',
  'cmp.after': 'Après',
  'cmp.need': 'Il faut au moins deux scans enregistrés pour comparer. Lances-en deux depuis la démo en direct.',
  'cmp.alert': 'Alerte : quelque chose de nouveau et de risqué est apparu.',
  'cmp.ok': 'Aucune alerte.',
  'cmp.scope': 'Ces scans ne couvrent pas la même cible et les mêmes ports : la comparaison peut être trompeuse.',
  'cmp.opened': 'Nouveaux ports ouverts',
  'cmp.closed': 'Ports fermés',
  'cmp.changed': 'Services modifiés',
  'cmp.newVulns': 'Nouvelles CVE',
  'cmp.resolved': 'CVE résolues',
  'cmp.none': 'Aucun changement.',
  'cmp.same': 'Choisis deux scans différents.',
  'legal.banner':
    'Scanne uniquement des machines qui t\'appartiennent ou pour lesquelles tu as une autorisation écrite. Cette démo ne scanne que des conteneurs de laboratoire locaux.',

  'home.eyebrow': 'Rust · tokio · axum',
  'home.title': 'Trouve les ports ouverts. Nomme le service. Relie les CVE.',
  'home.lead':
    'Scanly est un scanner de ports concurrent écrit en Rust. Il lit les bannières des services, déduit la version exacte du logiciel et la cherche dans la base de vulnérabilités du NIST.',
  'home.cta.demo': 'Voir un scan en direct',
  'home.cta.github': 'Voir sur GitHub',
  'home.f1.title': 'Rapide',
  'home.f1.body':
    'Scan TCP connect asynchrone avec un nombre de connexions borné : des centaines de sondes en vol, un /24 balayé sans épuiser les descripteurs de fichiers.',
  'home.f2.title': 'Détecte les versions',
  'home.f2.body':
    'La lecture de bannières et le fingerprinting transforment « SSH-2.0-OpenSSH_8.4 » en produit, version et nom CPE.',
  'home.f3.title': 'Relié aux CVE',
  'home.f3.body':
    'Chaque version identifiée est comparée à la NVD, notée en CVSS et triée de critique à faible. Les réponses sont gardées en cache dans SQLite.',
  'home.terminal.caption': 'Le même moteur sert la CLI, l\'API et ce site.',

  'demo.title': 'Démo en direct',
  'demo.lead':
    'Choisis une cible du laboratoire : des conteneurs volontairement périmés qui tournent sur le serveur de démo. Les ports apparaissent au fur et à mesure.',
  'demo.target': 'Cible',
  'demo.launch': 'Lancer le scan',
  'demo.running': 'Scan en cours…',
  'demo.idle': 'Aucun scan pour l\'instant. Choisis une cible et clique sur « Lancer le scan ».',
  'demo.probes': 'sondes',
  'demo.phase.scan': 'Sondage des ports',
  'demo.phase.identify': 'Identification des services et recherche des CVE (la NVD limite le débit, compte quelques secondes par service)',
  'demo.phase.done': 'Terminé',
  'demo.open': 'ouvert',
  'demo.waiting': 'identification…',
  'demo.viewReport': 'Ouvrir le rapport complet',
  'demo.error.rate': 'Doucement : un seul scan à la fois par visiteur.',
  'demo.error.busy': 'Le serveur est occupé. Réessaie dans un instant.',
  'demo.error.generic': 'Une erreur est survenue.',
  'demo.error.api': 'Impossible de joindre l\'API Scanly.',
  'demo.retry': 'Réessaie dans {n} s.',

  'table.port': 'Port',
  'table.service': 'Service',
  'table.version': 'Version',
  'table.cves': 'CVE',
  'table.risk': 'Risque max',
  'table.banner': 'Bannière',

  'sev.critical': 'Critique',
  'sev.high': 'Élevé',
  'sev.medium': 'Moyen',
  'sev.low': 'Faible',
  'sev.unknown': 'Inconnu',

  'dash.title': 'Tableau de bord',
  'dash.empty': 'Aucun scan enregistré. Lance-en un depuis la démo en direct.',
  'dash.scans': 'Scans récents',
  'dash.open': 'Ports ouverts',
  'dash.vulns': 'Vulnérabilités',
  'dash.critical': 'Critiques',
  'dash.duration': 'Durée',
  'dash.bySeverity': 'Vulnérabilités par gravité',
  'dash.services': 'Services trouvés',
  'dash.list': 'Services et versions',
  'dash.fullReport': 'Rapport complet',

  'report.title': 'Rapport de scan',
  'report.target': 'Cible',
  'report.ports': 'Ports',
  'report.started': 'Début',
  'report.noCves': 'Aucune CVE connue pour cette version.',
  'report.noVersion': 'Aucune version détectée : recherche de CVE impossible.',
  'report.lookupFailed': 'La recherche de CVE a échoué',
  'report.more': '… et {n} autres sur la NVD',
  'report.noPorts': 'Aucun port ouvert.',
  'report.running': 'Ce scan est encore en cours.',
  'report.notFound': 'Rapport introuvable.',
  'report.score': 'CVSS',
  'report.nvd': 'Fiche NVD',
  'report.loading': 'Chargement…',
  'report.pdf': 'Télécharger le PDF',
  'report.os': 'Système estimé',
  'report.os.confidence': 'confiance {level}',
  'conf.low': 'faible',
  'conf.medium': 'moyenne',
  'conf.high': 'élevée',

  'how.title': 'Comment ça marche',
  'how.lead': 'Un seul moteur, trois façades. La CLI et l\'API ne font qu\'appeler la crate core.',
  'how.arch': 'Architecture',
  'how.handshake.title': 'Le handshake TCP',
  'how.handshake.body':
    'Un scan connect demande à l\'OS d\'ouvrir une connexion TCP normale. Si le serveur répond SYN-ACK, le port est ouvert ; un RST signifie fermé ; le silence signifie filtré. Aucun privilège spécial n\'est requis, c\'est pourquoi Scanly l\'utilise.',
  'how.banner.title': 'Lecture de bannières',
  'how.banner.body':
    'Beaucoup de services parlent en premier : SSH, FTP, SMTP et MySQL annoncent leur nom et leur version. Scanly attend brièvement ce message. Si le port reste muet, il envoie une requête HTTP HEAD et lit l\'en-tête Server.',
  'how.cve.title': 'De la bannière à la CVE',
  'how.cve.body':
    'Une règle regex extrait produit et version, puis construit un nom CPE comme cpe:2.3:a:openbsd:openssh:8.4. La NVD renvoie toutes les CVE dont la plage affectée couvre cette version, chacune avec un score CVSS : sous 4 faible, sous 7 moyen, sous 9 élevé, sinon critique.',
  'how.safe.title': 'Rester du bon côté de la loi',
  'how.safe.body':
    'L\'API publique n\'accepte jamais d\'adresse IP. Le visiteur choisit l\'identifiant d\'une cible autorisée et le serveur le traduit vers un conteneur de laboratoire local. Les scans sont limités par visiteur.',
  'how.step.syn': 'SYN',
  'how.step.synack': 'SYN-ACK',
  'how.step.ack': 'ACK',
  'how.step.banner': 'bannière',

  'about.title': 'À propos',
  'about.body':
    'Scanly est un projet personnel pour apprendre la programmation réseau, le Rust asynchrone et la gestion des vulnérabilités, en construisant une petite alternative honnête à la détection de services de nmap.',
  'about.stack': 'Technologies',
  'about.stack.body': 'Rust (tokio, axum, sqlx, clap), SQLite, React, Vite, TypeScript, Recharts.',
  'about.author': 'Auteur',
  'about.program': 'Étudiant en génie TI',
  'about.links': 'Liens',
  'about.legal.title': 'Usage responsable',
  'about.legal.body':
    'Scanner des systèmes qui ne t\'appartiennent pas peut être illégal. Utilise Scanly sur tes machines, sur des conteneurs de laboratoire ou sur des cibles qui l\'autorisent explicitement (par exemple scanme.nmap.org).',

  'footer.text': 'Scanly · usage éducatif uniquement',
}

const dicts: Record<Lang, Record<Key, string>> = { en, fr }

interface I18n {
  lang: Lang
  setLang: (l: Lang) => void
  t: (key: Key, vars?: Record<string, string | number>) => string
  locale: string
}

const Ctx = createContext<I18n | null>(null)

function initialLang(): Lang {
  const saved = localStorage.getItem('scanly.lang')
  if (saved === 'en' || saved === 'fr') return saved
  return navigator.language.toLowerCase().startsWith('fr') ? 'fr' : 'en'
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(initialLang)
  useEffect(() => {
    document.documentElement.lang = lang
  }, [lang])
  const value = useMemo<I18n>(() => {
    const setLang = (l: Lang) => {
      localStorage.setItem('scanly.lang', l)
      setLangState(l)
    }
    return {
      lang,
      setLang,
      locale: lang === 'fr' ? 'fr-CA' : 'en-CA',
      t: (key, vars) =>
        Object.entries(vars ?? {}).reduce(
          (s, [k, v]) => s.replaceAll(`{${k}}`, String(v)),
          dicts[lang][key],
        ),
    }
  }, [lang])
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

// eslint-disable-next-line react-refresh/only-export-components
export function useI18n(): I18n {
  const ctx = useContext(Ctx)
  if (!ctx) throw new Error('useI18n outside I18nProvider')
  return ctx
}

export type { Key }
