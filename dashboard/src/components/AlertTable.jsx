import { useState, useMemo } from 'react'
import { ChevronDown, ChevronUp, Search } from 'lucide-react'

/* ── Colour maps ─────────────────────────────────────────────────── */
const ACTION_COLOR  = { KILL: '#f2495c', ISOLATE: '#ff9830', LOG: '#73bf69' }
const SOURCE_COLOR  = { falco: '#ff9830', ml: '#5794f2' }
const TYPE_COLOR    = {
  dos: '#f2495c', probe: '#fade2a', r2l: '#ff9830',
  u2r: '#b877d9', behavioral: '#ff9830', unknown: '#8e8e8e',
}
const PRIORITY_COLOR = {
  emergency: '#b877d9', critical: '#f2495c', error: '#ff9830',
  warning: '#fade2a',   notice: '#5794f2',
}

/* ── Helpers ─────────────────────────────────────────────────────── */
function Badge({ label, color }) {
  if (!label || label === '-') return <span style={{ color: 'var(--text-muted)' }}>—</span>
  return (
    <span
      className="inline-block px-2 py-0.5 rounded text-xs font-mono font-bold uppercase"
      style={{
        backgroundColor: `${color}22`,
        color,
        border: `1px solid ${color}44`,
      }}
    >
      {label}
    </span>
  )
}

function timeAgo(ts) {
  if (!ts) return '—'
  const diff = (Date.now() - new Date(ts).getTime()) / 1000
  if (diff < 5)    return 'just now'
  if (diff < 60)   return `${Math.round(diff)}s ago`
  if (diff < 3600) return `${Math.round(diff / 60)}m ago`
  if (diff < 86400) return `${Math.round(diff / 3600)}h ago`
  return new Date(ts).toLocaleDateString()
}

/* ── Table ───────────────────────────────────────────────────────── */
const COLS = [
  { key: 'timestamp',   label: 'Time' },
  { key: 'source',      label: 'Source' },
  { key: 'attack_type', label: 'Type' },
  { key: 'action',      label: 'Action' },
  { key: 'pod',         label: 'Pod' },
  { key: 'namespace',   label: 'Namespace' },
]

export default function AlertTable({ alerts, loading }) {
  const [filter,  setFilter]  = useState('')
  const [sortKey, setSortKey] = useState('timestamp')
  const [sortDir, setSortDir] = useState('desc')

  const filtered = useMemo(() => {
    const q = filter.toLowerCase()
    return alerts
      .filter(a => !q || JSON.stringify(a).toLowerCase().includes(q))
      .sort((a, b) => {
        const va = String(a[sortKey] ?? '')
        const vb = String(b[sortKey] ?? '')
        return sortDir === 'asc' ? va.localeCompare(vb) : vb.localeCompare(va)
      })
  }, [alerts, filter, sortKey, sortDir])

  function toggleSort(key) {
    if (sortKey === key) setSortDir(d => d === 'asc' ? 'desc' : 'asc')
    else { setSortKey(key); setSortDir('desc') }
  }

  return (
    <div
      className="rounded-lg overflow-hidden"
      style={{
        backgroundColor: 'var(--bg-panel)',
        border: '1px solid var(--border)',
        boxShadow: 'var(--shadow)',
      }}
    >
      {/* Header */}
      <div
        className="flex items-center justify-between px-4 py-3"
        style={{ borderBottom: '1px solid var(--border)' }}
      >
        <div className="flex items-center gap-3">
          <p className="text-xs uppercase tracking-widest font-medium" style={{ color: 'var(--text-muted)' }}>
            Recent Alerts
          </p>
          <span
            className="font-mono text-xs px-2 py-0.5 rounded"
            style={{ backgroundColor: 'var(--bg)', color: 'var(--text-muted)', border: '1px solid var(--border)' }}
          >
            {filtered.length}
          </span>
        </div>

        {/* Search */}
        <div
          className="flex items-center gap-2 px-3 py-1.5 rounded"
          style={{ backgroundColor: 'var(--bg)', border: '1px solid var(--border)' }}
        >
          <Search size={12} style={{ color: 'var(--text-muted)', flexShrink: 0 }} />
          <input
            value={filter}
            onChange={e => setFilter(e.target.value)}
            placeholder="Filter alerts…"
            className="bg-transparent text-sm w-40"
            style={{ color: 'var(--text)' }}
          />
        </div>
      </div>

      {/* Table */}
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr style={{ borderBottom: '1px solid var(--border)' }}>
              {COLS.map(col => (
                <th
                  key={col.key}
                  className="px-4 py-2.5 text-left cursor-pointer select-none"
                  onClick={() => toggleSort(col.key)}
                >
                  <div className="flex items-center gap-1 text-xs uppercase tracking-wider" style={{ color: 'var(--text-muted)' }}>
                    {col.label}
                    {sortKey === col.key && (
                      sortDir === 'asc'
                        ? <ChevronUp size={11} />
                        : <ChevronDown size={11} />
                    )}
                  </div>
                </th>
              ))}
            </tr>
          </thead>

          <tbody>
            {loading ? (
              Array.from({ length: 5 }).map((_, i) => (
                <tr key={i} style={{ borderBottom: '1px solid var(--border)' }}>
                  {COLS.map(col => (
                    <td key={col.key} className="px-4 py-3">
                      <div className="skeleton h-4 rounded" style={{ width: col.key === 'timestamp' ? 64 : 80 }} />
                    </td>
                  ))}
                </tr>
              ))
            ) : filtered.length === 0 ? (
              <tr>
                <td colSpan={COLS.length} className="px-4 py-10 text-center text-sm" style={{ color: 'var(--text-muted)' }}>
                  {filter ? 'No alerts match the filter' : 'No alerts recorded yet'}
                </td>
              </tr>
            ) : (
              filtered.map((alert, i) => (
                <tr
                  key={i}
                  className="alert-row"
                  style={{ borderBottom: '1px solid var(--border)' }}
                >
                  <td className="px-4 py-2.5 font-mono text-xs" style={{ color: 'var(--text-muted)' }}>
                    {timeAgo(alert.timestamp)}
                  </td>
                  <td className="px-4 py-2.5">
                    <Badge label={alert.source?.toUpperCase()} color={SOURCE_COLOR[alert.source] ?? '#8e8e8e'} />
                  </td>
                  <td className="px-4 py-2.5">
                    <Badge label={alert.attack_type} color={TYPE_COLOR[alert.attack_type] ?? '#8e8e8e'} />
                  </td>
                  <td className="px-4 py-2.5">
                    <Badge label={alert.action} color={ACTION_COLOR[alert.action] ?? '#8e8e8e'} />
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs" style={{ color: 'var(--text)' }}>
                    {alert.pod || '—'}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs" style={{ color: 'var(--text-muted)' }}>
                    {alert.namespace || '—'}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}
