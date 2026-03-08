import { useMemo } from 'react'
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell, LabelList,
} from 'recharts'

const ACTION_COLORS = {
  KILL:    '#f2495c',
  ISOLATE: '#ff9830',
  LOG:     '#73bf69',
}

function CustomTooltip({ active, payload }) {
  if (!active || !payload?.length) return null
  const { name, value } = payload[0].payload
  const color = ACTION_COLORS[name] || 'var(--text)'
  return (
    <div style={{
      backgroundColor: 'var(--bg-panel)',
      border: '1px solid var(--border)',
      borderRadius: '6px',
      padding: '8px 12px',
      fontSize: '12px',
    }}>
      <span style={{ color }} className="font-mono font-bold">{name}</span>
      <span style={{ color: 'var(--text-muted)' }}> — {value} action{value !== 1 ? 's' : ''}</span>
    </div>
  )
}

export default function ActionBreakdown({ alerts, loading }) {
  const data = useMemo(() => {
    const counts = {}
    for (const a of alerts) {
      const action = (a.action || '').toUpperCase()
      if (action) counts[action] = (counts[action] || 0) + 1
    }
    // Fixed order: KILL first (most severe), then ISOLATE, then LOG
    return ['KILL', 'ISOLATE', 'LOG']
      .filter(k => counts[k])
      .map(k => ({ name: k, value: counts[k], color: ACTION_COLORS[k] || '#8e8e8e' }))
  }, [alerts])

  return (
    <div
      className="rounded-lg p-4"
      style={{
        backgroundColor: 'var(--bg-panel)',
        border: '1px solid var(--border)',
        boxShadow: 'var(--shadow)',
        height: '260px',
      }}
    >
      <p className="text-xs uppercase tracking-widest font-medium mb-4"
         style={{ color: 'var(--text-muted)' }}>
        Response Actions
      </p>

      {loading ? (
        <div className="flex items-center justify-center h-44">
          <div className="skeleton w-40 h-24 rounded" />
        </div>
      ) : data.length === 0 ? (
        <div className="flex items-center justify-center h-44 text-sm"
             style={{ color: 'var(--text-muted)' }}>
          No actions yet
        </div>
      ) : (
        <ResponsiveContainer width="100%" height="85%">
          <BarChart data={data} layout="vertical" margin={{ top: 0, right: 40, bottom: 0, left: 4 }}>
            <XAxis type="number" hide />
            <YAxis
              type="category"
              dataKey="name"
              width={62}
              tick={{ fill: 'var(--text)', fontSize: 12, fontFamily: 'JetBrains Mono, monospace', fontWeight: 600 }}
              axisLine={false}
              tickLine={false}
            />
            <Tooltip content={<CustomTooltip />} cursor={{ fill: 'var(--bg-hover)' }} />
            <Bar dataKey="value" radius={[0, 4, 4, 0]} barSize={28}>
              {data.map((entry, i) => (
                <Cell key={i} fill={entry.color} />
              ))}
              <LabelList
                dataKey="value"
                position="right"
                style={{
                  fill: 'var(--text)',
                  fontSize: 13,
                  fontFamily: 'JetBrains Mono, monospace',
                  fontWeight: 700,
                }}
              />
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      )}
    </div>
  )
}
