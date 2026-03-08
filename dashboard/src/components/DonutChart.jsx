import { PieChart, Pie, Cell, Tooltip, ResponsiveContainer, Legend } from 'recharts'

const RADIAN = Math.PI / 180

function CustomLabel({ cx, cy, midAngle, innerRadius, outerRadius, percent }) {
  if (percent < 0.06) return null
  const r = innerRadius + (outerRadius - innerRadius) * 0.5
  const x = cx + r * Math.cos(-midAngle * RADIAN)
  const y = cy + r * Math.sin(-midAngle * RADIAN)
  return (
    <text
      x={x} y={y}
      fill="white"
      textAnchor="middle"
      dominantBaseline="central"
      fontSize={11}
      fontWeight="700"
      fontFamily="JetBrains Mono, monospace"
    >
      {`${(percent * 100).toFixed(0)}%`}
    </text>
  )
}

function CustomTooltip({ active, payload }) {
  if (!active || !payload?.length) return null
  const { name, value, payload: { color } } = payload[0]
  return (
    <div style={{
      backgroundColor: 'var(--bg-panel)',
      border: '1px solid var(--border)',
      borderRadius: '6px',
      padding: '8px 12px',
      fontSize: '12px',
    }}>
      <span style={{ color }} className="font-mono font-bold">{name}</span>
      <span style={{ color: 'var(--text-muted)' }}> — {value} alert{value !== 1 ? 's' : ''}</span>
    </div>
  )
}

export default function DonutChart({ data, loading }) {
  const total = data.reduce((s, d) => s + d.value, 0)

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
        Attack Distribution
      </p>

      {loading ? (
        <div className="flex items-center justify-center h-44">
          <div className="skeleton w-32 h-32 rounded-full" />
        </div>
      ) : data.length === 0 ? (
        <div className="flex items-center justify-center h-44 text-sm" style={{ color: 'var(--text-muted)' }}>
          No alerts yet
        </div>
      ) : (
        <ResponsiveContainer width="100%" height="88%">
          <PieChart>
            <Pie
              data={data}
              cx="50%"
              cy="46%"
              innerRadius="52%"
              outerRadius="78%"
              dataKey="value"
              labelLine={false}
              label={CustomLabel}
            >
              {data.map((entry, i) => (
                <Cell key={i} fill={entry.color} strokeWidth={0} />
              ))}
            </Pie>

            <Tooltip content={<CustomTooltip />} />

            <Legend
              iconType="circle"
              iconSize={8}
              formatter={(value, { payload }) => (
                <span style={{ color: 'var(--text)', fontSize: 11 }}>
                  {value} <span className="font-mono" style={{ color: payload.color }}>({payload.value})</span>
                </span>
              )}
            />

            {/* Center label */}
            <text
              x="50%" y="46%"
              dy={-8}
              textAnchor="middle"
              dominantBaseline="central"
              fontSize={22}
              fontWeight="700"
              fontFamily="JetBrains Mono, monospace"
              fill="var(--text)"
            >
              {total}
            </text>
            <text
              x="50%" y="46%"
              dy={12}
              textAnchor="middle"
              dominantBaseline="central"
              fontSize={10}
              fill="var(--text-muted)"
            >
              total
            </text>
          </PieChart>
        </ResponsiveContainer>
      )}
    </div>
  )
}
