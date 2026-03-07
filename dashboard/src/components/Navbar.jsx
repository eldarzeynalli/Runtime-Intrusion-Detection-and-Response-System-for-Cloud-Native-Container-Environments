import { Moon, Sun, RefreshCw, ShieldAlert } from 'lucide-react'

export default function Navbar({ dark, onToggleDark, lastUpdated, countdown, onRefresh }) {
  return (
    <nav
      className="sticky top-0 z-50 flex items-center justify-between px-6 py-3"
      style={{
        backgroundColor: 'var(--header-bg)',
        borderBottom: '1px solid var(--border)',
        boxShadow: 'var(--shadow)',
      }}
    >
      {/* Left — logo + title */}
      <div className="flex items-center gap-3">
        <ShieldAlert size={22} style={{ color: '#5794f2' }} />
        <span className="font-bold text-base tracking-tight" style={{ color: 'var(--text)' }}>
          IDS Dashboard
        </span>
        {/* Live indicator */}
        <span className="flex items-center gap-1.5 text-xs px-2 py-0.5 rounded-full font-medium"
          style={{ backgroundColor: '#73bf6920', color: '#73bf69', border: '1px solid #73bf6940' }}>
          <span className="relative flex h-2 w-2">
            <span className="live-dot relative inline-flex h-2 w-2 rounded-full" style={{ color: '#73bf69', backgroundColor: '#73bf69' }} />
          </span>
          LIVE
        </span>
      </div>

      {/* Right — controls */}
      <div className="flex items-center gap-3">
        <span className="text-xs" style={{ color: 'var(--text-muted)' }}>
          {lastUpdated
            ? `Updated ${lastUpdated.toLocaleTimeString()}`
            : 'Connecting…'}
        </span>

        {/* Countdown chip */}
        <span
          className="font-mono text-xs px-2 py-1 rounded"
          style={{ backgroundColor: 'var(--bg-hover)', color: 'var(--text-muted)', border: '1px solid var(--border)' }}
        >
          ↺ {countdown}s
        </span>

        <button
          onClick={onRefresh}
          title="Refresh now"
          className="p-1.5 rounded transition-opacity hover:opacity-70"
          style={{ backgroundColor: 'var(--bg-hover)', border: '1px solid var(--border)' }}
        >
          <RefreshCw size={14} style={{ color: 'var(--text-muted)' }} />
        </button>

        <button
          onClick={onToggleDark}
          title="Toggle theme"
          className="p-1.5 rounded transition-opacity hover:opacity-70"
          style={{ backgroundColor: 'var(--bg-hover)', border: '1px solid var(--border)' }}
        >
          {dark
            ? <Sun size={14} style={{ color: '#fade2a' }} />
            : <Moon size={14} style={{ color: '#5794f2' }} />}
        </button>
      </div>
    </nav>
  )
}
