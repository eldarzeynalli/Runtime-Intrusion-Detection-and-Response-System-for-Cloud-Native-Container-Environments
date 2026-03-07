export default function StatCard({ title, value, icon: Icon, color, subtitle, loading }) {
  return (
    <div
      className="rounded-lg p-4 flex flex-col gap-2 relative overflow-hidden"
      style={{
        backgroundColor: 'var(--bg-panel)',
        border: '1px solid var(--border)',
        borderLeftWidth: '3px',
        borderLeftColor: color,
        boxShadow: 'var(--shadow)',
      }}
    >
      {/* Top row */}
      <div className="flex items-start justify-between">
        <p
          className="text-xs uppercase tracking-widest font-medium"
          style={{ color: 'var(--text-muted)' }}
        >
          {title}
        </p>
        <Icon size={20} style={{ color, opacity: 0.5 }} />
      </div>

      {/* Value */}
      {loading ? (
        <div className="skeleton h-9 w-20 rounded" />
      ) : (
        <p
          className="font-mono text-4xl font-bold leading-none"
          style={{ color }}
        >
          {value}
        </p>
      )}

      {/* Subtitle */}
      <p className="text-xs" style={{ color: 'var(--text-muted)' }}>
        {subtitle}
      </p>

      {/* Decorative glow */}
      <div
        className="absolute -bottom-4 -right-4 w-20 h-20 rounded-full opacity-5"
        style={{ backgroundColor: color }}
      />
    </div>
  )
}
