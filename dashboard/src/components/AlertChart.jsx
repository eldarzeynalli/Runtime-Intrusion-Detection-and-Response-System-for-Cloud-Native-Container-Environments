import {
  AreaChart, Area, XAxis, YAxis, Tooltip,
  ResponsiveContainer, CartesianGrid,
} from 'recharts'

function CustomTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null
  return (
    <div
      style={{
        backgroundColor: 'var(--bg-panel)',
        border: '1px solid var(--border)',
        borderRadius: '6px',
        padding: '8px 12px',
        fontSize: '12px',
      }}
    >
      <p style={{ color: 'var(--text-muted)', marginBottom: 4 }}>{label}</p>
      {payload.map(p => (
        <p key={p.dataKey} style={{ color: p.color }} className="font-mono">
          {p.name}: <strong>{p.value}</strong>
        </p>
      ))}
    </div>
  )
}

export default function AlertChart({ data, loading }) {
  const hasData = data && data.some(d => d.count > 0)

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
      <p className="text-xs uppercase tracking-widest font-medium mb-4" style={{ color: 'var(--text-muted)' }}>
        Alert Rate — Last Hour
      </p>

      {loading ? (
        <div className="flex flex-col gap-3 mt-4">
          <div className="skeleton h-3 rounded w-full" />
          <div className="skeleton h-3 rounded w-5/6" />
          <div className="skeleton h-3 rounded w-4/6" />
        </div>
      ) : !hasData ? (
        <div className="flex items-center justify-center h-40 text-sm" style={{ color: 'var(--text-muted)' }}>
          No alerts in the last hour
        </div>
      ) : (
        <ResponsiveContainer width="100%" height="85%">
          <AreaChart data={data} margin={{ top: 4, right: 4, bottom: 0, left: -20 }}>
            <defs>
              <linearGradient id="alertGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%"  stopColor="#5794f2" stopOpacity={0.35} />
                <stop offset="95%" stopColor="#5794f2" stopOpacity={0} />
              </linearGradient>
            </defs>

            <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />

            <XAxis
              dataKey="time"
              tick={{ fill: 'var(--text-muted)', fontSize: 11 }}
              axisLine={false}
              tickLine={false}
            />
            <YAxis
              tick={{ fill: 'var(--text-muted)', fontSize: 11 }}
              axisLine={false}
              tickLine={false}
              allowDecimals={false}
            />

            <Tooltip content={<CustomTooltip />} />

            <Area
              type="monotone"
              dataKey="count"
              name="Alerts"
              stroke="#5794f2"
              strokeWidth={2}
              fill="url(#alertGrad)"
              dot={false}
              activeDot={{ r: 4, fill: '#5794f2', stroke: 'var(--bg-panel)', strokeWidth: 2 }}
            />
          </AreaChart>
        </ResponsiveContainer>
      )}
    </div>
  )
}
