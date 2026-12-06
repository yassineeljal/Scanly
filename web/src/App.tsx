import { lazy, Suspense } from 'react'
import { Route, Routes } from 'react-router-dom'
import Layout from './components/Layout'
import About from './pages/About'
import Compare from './pages/Compare'
import Demo from './pages/Demo'
import Home from './pages/Home'
import How from './pages/How'
import ReportPage from './pages/ReportPage'

// Recharts is heavy: only load it when the dashboard is opened.
const Dashboard = lazy(() => import('./pages/Dashboard'))

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Home />} />
        <Route path="demo" element={<Demo />} />
        <Route path="dashboard" element={<Suspense fallback={null}><Dashboard /></Suspense>} />
        <Route path="compare" element={<Compare />} />
        <Route path="report/:id" element={<ReportPage />} />
        <Route path="how-it-works" element={<How />} />
        <Route path="about" element={<About />} />
        <Route path="*" element={<Home />} />
      </Route>
    </Routes>
  )
}
