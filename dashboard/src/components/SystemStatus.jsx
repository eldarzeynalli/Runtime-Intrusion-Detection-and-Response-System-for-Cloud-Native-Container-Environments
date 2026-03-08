const SERVICES = [
  { key: 'ml_service',      label: 'ML Service',       port: ':8098' },
  { key: 'response_engine', label: 'Response Engine',  port: ':9099' },
  { key: 'elasticsearch',   label: 'Elasticsearch',    port: ':9200' },
]

export default function SystemStatus({ health, loading, replicas, onToggleService, scaling }) {
  return (
    <div
      className="flex flex-wrap items-center gap-x-6 gap-y-2 px-4 py-2.5 rounded-lg text-sm"
      style={{
        backgroundColor: 'var(--bg-panel)',
        border: '1px solid var(--border)',
        boxShadow: 'var(--shadow)',
      }}
    >
      <span
        className="text-xs uppercase tracking-widest font-medium"
        style={{ color: 'var(--text-muted)' }}
      >
        Services
      </span>

      {SERVICES.map(({ key, label, port }) => {
        const svc = health?.[key]
        const up = svc?.up ?? null
        const rep = replicas?.[key]
        const isOn = rep != null ? rep > 0 : up !== false
        const isScaling = scaling?.[key] ?? false

        return (
          <div key={key} className="flex items-center gap-2">
            {/* Toggle switch */}
            <button
              className={`svc-toggle ${isOn ? 'active' : ''}`}
              disabled={isScaling}
              onClick={() => onToggleService?.(key, isOn)}
              title={isOn ? `Turn off ${label}` : `Turn on ${label}`}
            />

            {/* Status dot */}
            {loading || up === null ? (
              <span className="w-2 h-2 rounded-full skeleton" />
            ) : (
              <span
                className="w-2 h-2 rounded-full flex-shrink-0"
                style={{ backgroundColor: up ? '#73bf69' : '#f2495c' }}
              />
            )}

            <span style={{ color: 'var(--text)' }}>{label}</span>
            <span className="font-mono text-xs" style={{ color: 'var(--text-muted)' }}>{port}</span>

            {svc?.latency_ms != null && (
              <span
                className="font-mono text-xs px-1.5 py-0.5 rounded"
                style={{
                  backgroundColor: svc.latency_ms < 20 ? '#73bf6920' : '#fade2a20',
                  color: svc.latency_ms < 20 ? '#73bf69' : '#fade2a',
                }}
              >
                {svc.latency_ms}ms
              </span>
            )}

            {isScaling && (
              <span
                className="text-xs font-mono"
                style={{ color: '#fade2a' }}
              >
                scaling...
              </span>
            )}
          </div>
        )
      })}
    </div>
  )
}
