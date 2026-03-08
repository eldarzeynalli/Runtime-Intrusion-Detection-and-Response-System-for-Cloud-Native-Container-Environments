import { useState, useMemo, Fragment } from 'react'
import { ChevronDown, ChevronUp, ChevronRight, Search } from 'lucide-react'

/* ── Colour maps ─────────────────────────────────────────────────── */
const ACTION_COLOR  = { KILL: '#f2495c', ISOLATE: '#ff9830', LOG: '#73bf69' }
const SOURCE_COLOR  = { falco: '#ff9830', ml: '#5794f2' }
const TYPE_COLOR    = {
  dos: '#f2495c', probe: '#fade2a', r2l: '#ff9830',
  u2r: '#b877d9', behavioral: '#ff9830', unknown: '#8e8e8e',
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

/* ── Confidence bar (ML alerts only) ──────────────────────────────── */
function ConfidenceBar({ value }) {
  if (value == null || value === 0) return null
  const pct = Math.round(value * 100)
  const color = pct >= 90 ? '#f2495c' : pct >= 70 ? '#ff9830' : '#73bf69'
  return (
    <div className="alert-detail-item alert-detail-wide">
      <span className="alert-detail-label">ML Confidence</span>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginTop: 2 }}>
        <div style={{
          flex: 1,
          maxWidth: 260,
          height: 8,
          borderRadius: 4,
          backgroundColor: 'var(--border)',
          overflow: 'hidden',
        }}>
          <div style={{
            width: `${pct}%`,
            height: '100%',
            borderRadius: 4,
            backgroundColor: color,
            transition: 'width .3s ease',
          }} />
        </div>
        <span className="font-mono" style={{ fontSize: 13, fontWeight: 700, color }}>
          {pct.toFixed(0)}%
        </span>
      </div>
    </div>
  )
}

/* ── Detail panel (inline inside expanded row) ───────────────────── */
function AlertDetail({ alert }) {
  const isDryRun = alert.dry_run === true || alert.dry_run === 'true'
  const fullTime = alert.timestamp
    ? new Date(alert.timestamp).toLocaleString('en-GB', {
        year: 'numeric', month: 'short', day: '2-digit',
        hour: '2-digit', minute: '2-digit', second: '2-digit',
        timeZoneName: 'short',
      })
    : '—'

  const items = [
    { label: 'Reason',          value: alert.reason || '—', wide: true },
    { label: 'Action',          value: isDryRun ? `[DRY RUN] ${alert.action}` : alert.action },
    { label: 'Dry Run',         value: isDryRun ? 'YES' : 'NO', badge: true, badgeColor: isDryRun ? '#ff9830' : '#73bf69' },
    { label: 'Timestamp',       value: fullTime },
    { label: 'Source',          value: alert.source?.toUpperCase() || '—' },
    { label: 'Attack Type',     value: alert.attack_type?.toUpperCase() || '—' },
    { label: 'Pod',             value: alert.pod || '—' },
    { label: 'Namespace',       value: alert.namespace || '—' },
    { label: 'Container Image', value: alert.container_image || '—' },
    { label: 'Pod IP',          value: alert.pod_ip || '—' },
    { label: 'Node',            value: alert.host || '—' },
    { label: 'Log Level',       value: alert.level?.toUpperCase() || '—' },
    { label: 'Source Location',  value: alert.caller || '—' },
  ]

  return (
    <div className="alert-detail">
      {alert.source === 'ml' && <ConfidenceBar value={alert.ml_confidence} />}
      {items.map(({ label, value, wide, badge, badgeColor }) => (
        <div key={label} className={`alert-detail-item${wide ? ' alert-detail-wide' : ''}`}>
          <span className="alert-detail-label">{label}</span>
          {badge ? (
            <Badge label={value} color={badgeColor} />
          ) : (
            <span className="alert-detail-value">{value}</span>
          )}
        </div>
      ))}
    </div>
  )
}

/* ── Table ───────────────────────────────────────────────────────── */
const COLS = [
  { key: '_expand',     label: '' },
  { key: 'timestamp',   label: 'Time' },
  { key: 'source',      label: 'Source' },
  { key: 'attack_type', label: 'Type' },
  { key: 'action',      label: 'Action' },
  { key: 'pod',         label: 'Pod' },
  { key: 'namespace',   label: 'Namespace' },
]

export default function AlertTable({ alerts, loading }) {
  const [filter,      setFilter]      = useState('')
  const [sortKey,     setSortKey]     = useState('timestamp')
  const [sortDir,     setSortDir]     = useState('desc')
  const [expandedIdx, setExpandedIdx] = useState(null)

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
    if (key === '_expand') return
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
                  className={`px-4 py-2.5 text-left${col.key !== '_expand' ? ' cursor-pointer select-none' : ''}`}
                  style={col.key === '_expand' ? { width: 28, padding: '0 0 0 12px' } : undefined}
                  onClick={() => toggleSort(col.key)}
                >
                  {col.key !== '_expand' && (
                    <div className="flex items-center gap-1 text-xs uppercase tracking-wider" style={{ color: 'var(--text-muted)' }}>
                      {col.label}
                      {sortKey === col.key && (
                        sortDir === 'asc'
                          ? <ChevronUp size={11} />
                          : <ChevronDown size={11} />
                      )}
                    </div>
                  )}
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
                      {col.key === '_expand' ? null : (
                        <div className="skeleton h-4 rounded" style={{ width: col.key === 'timestamp' ? 64 : 80 }} />
                      )}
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
              filtered.map((alert, i) => {
                const isExpanded = expandedIdx === i
                return (
                  <Fragment key={i}>
                    <tr
                      className="alert-row"
                      style={{
                        borderBottom: isExpanded ? 'none' : '1px solid var(--border)',
                        borderLeft: `3px solid ${ACTION_COLOR[alert.action] || 'var(--border)'}`,
                        cursor: 'pointer',
                      }}
                      onClick={() => setExpandedIdx(isExpanded ? null : i)}
                    >
                      <td style={{ width: 28, padding: '0 0 0 12px' }}>
                        <ChevronRight
                          size={14}
                          style={{
                            color: 'var(--text-muted)',
                            transition: 'transform .15s',
                            transform: isExpanded ? 'rotate(90deg)' : 'rotate(0)',
                          }}
                        />
                      </td>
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

                    {isExpanded && (
                      <tr style={{
                        borderBottom: '1px solid var(--border)',
                        borderLeft: `3px solid ${ACTION_COLOR[alert.action] || 'var(--border)'}`,
                      }}>
                        <td colSpan={COLS.length} style={{ padding: 0 }}>
                          <AlertDetail alert={alert} />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                )
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}
