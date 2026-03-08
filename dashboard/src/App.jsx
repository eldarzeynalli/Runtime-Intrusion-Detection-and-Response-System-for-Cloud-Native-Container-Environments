import { useState, useEffect, useCallback } from 'react'
import { Shield, Activity, Zap, MousePointerClick, AlertCircle, ShieldCheck } from 'lucide-react'
import Navbar       from './components/Navbar.jsx'
import StatCard     from './components/StatCard.jsx'
import SystemStatus from './components/SystemStatus.jsx'
import AlertChart   from './components/AlertChart.jsx'
import DonutChart   from './components/DonutChart.jsx'
import AlertTable       from './components/AlertTable.jsx'
import ActionBreakdown from './components/ActionBreakdown.jsx'

const REFRESH_MS = 10_000

const EMPTY_METRICS = { falco: 0, ml: 0, total: 0, actions: 0, errors: 0, normal: 0 }
const EMPTY_ALERTS  = { alerts: [], timeline: [], distribution: [] }

async function safeFetch(url) {
  try {
    const r = await fetch(url)
    if (!r.ok) throw new Error(r.statusText)
    return r.json()
  } catch {
    return null
  }
}

export default function App() {
  const [dark,        setDark]        = useState(true)
  const [metrics,     setMetrics]     = useState(null)
  const [alertData,   setAlertData]   = useState(null)
  const [health,      setHealth]      = useState(null)
  const [loading,     setLoading]     = useState(true)
  const [lastUpdated, setLastUpdated] = useState(null)
  const [countdown,   setCountdown]   = useState(REFRESH_MS / 1000)
  const [replicas,    setReplicas]    = useState(null)
  const [scaling,     setScaling]     = useState({})

  /* Apply / remove dark class on <html> */
  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark)
  }, [dark])

  const fetchAll = useCallback(async () => {
    const [m, a, h, rep] = await Promise.all([
      safeFetch('/api/metrics'),
      safeFetch('/api/alerts'),
      safeFetch('/api/health'),
      safeFetch('/api/services/replicas'),
    ])
    if (m) setMetrics(m)
    if (a) setAlertData(a)
    if (h) setHealth(h)
    if (rep) setReplicas(rep)
    setLastUpdated(new Date())
    setLoading(false)
    setCountdown(REFRESH_MS / 1000)
  }, [])

  const handleToggleService = useCallback(async (key, currentlyOn) => {
    setScaling(s => ({ ...s, [key]: true }))
    try {
      const r = await fetch(`/api/services/${key}/scale`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ replicas: currentlyOn ? 0 : 1 }),
      })
      if (r.ok) {
        // Immediately update replica state for responsive UI
        setReplicas(prev => ({ ...prev, [key]: currentlyOn ? 0 : 1 }))
        // Refresh health after a short delay to let K8s react
        setTimeout(fetchAll, 3000)
      }
    } catch { /* ignore */ }
    setScaling(s => ({ ...s, [key]: false }))
  }, [fetchAll])

  /* Initial fetch + polling */
  useEffect(() => {
    fetchAll()
    const poll = setInterval(fetchAll, REFRESH_MS)
    return () => clearInterval(poll)
  }, [fetchAll])

  /* Countdown ticker */
  useEffect(() => {
    const tick = setInterval(() => setCountdown(c => Math.max(0, c - 1)), 1000)
    return () => clearInterval(tick)
  }, [lastUpdated])

  const m = metrics ?? EMPTY_METRICS
  const a = alertData ?? EMPTY_ALERTS

  return (
    <div className="min-h-screen" style={{ backgroundColor: 'var(--bg)' }}>
      <Navbar
        dark={dark}
        onToggleDark={() => setDark(d => !d)}
        lastUpdated={lastUpdated}
        countdown={countdown}
        onRefresh={fetchAll}
      />

      <main className="p-4 space-y-4 max-w-screen-2xl mx-auto">
        {/* System status bar */}
        <SystemStatus
          health={health}
          loading={loading}
          replicas={replicas}
          onToggleService={handleToggleService}
          scaling={scaling}
        />

        {/* Stat cards */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4">
          <StatCard
            title="Total Alerts"
            value={m.total}
            icon={Shield}
            color="#5794f2"
            subtitle="all sources"
            loading={loading}
          />
          <StatCard
            title="Falco Alerts"
            value={m.falco}
            icon={Activity}
            color="#ff9830"
            subtitle="behavioral detection"
            loading={loading}
          />
          <StatCard
            title="ML Alerts"
            value={m.ml}
            icon={Zap}
            color="#b877d9"
            subtitle="network traffic"
            loading={loading}
          />
          <StatCard
            title="Normal Traffic"
            value={m.normal}
            icon={ShieldCheck}
            color="#73bf69"
            subtitle="classified safe"
            loading={loading}
          />
          <StatCard
            title="Actions Taken"
            value={m.actions}
            icon={MousePointerClick}
            color="#73bf69"
            subtitle="auto-responses"
            loading={loading}
          />
          <StatCard
            title="Errors"
            value={m.errors}
            icon={AlertCircle}
            color={m.errors > 0 ? '#f2495c' : '#73bf69'}
            subtitle="processing errors"
            loading={loading}
          />
        </div>

        {/* Charts row */}
        <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
          <div className="lg:col-span-2">
            <AlertChart data={a.timeline} loading={loading} />
          </div>
          <div>
            <DonutChart data={a.distribution} loading={loading} />
          </div>
          <div>
            <ActionBreakdown alerts={a.alerts} loading={loading} />
          </div>
        </div>

        {/* Alert table */}
        <AlertTable alerts={a.alerts} loading={loading} />
      </main>
    </div>
  )
}
