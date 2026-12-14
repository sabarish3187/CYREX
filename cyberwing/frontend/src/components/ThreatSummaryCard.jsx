/**
 * Threat summary card rendered after analysis.
 * Prominent risk score hero, IOC counts, attack phases, laws.
 */
export default function ThreatSummaryCard({ steps }) {
    if (!steps || steps.length === 0) return null

    let metrics = {
        files: 0,
        events: 0,
        iocs: 0,
        riskScore: null,
        riskSeverity: null,
        attackPhases: [],
        laws: [],
        bruteForce: [],
        exfilBytes: null,
        killChain: '',
    }

    for (const s of steps) {
        const c = String(s.content || '')

        // Parse from observe JSON
        if (s.type === 'observe' && c.trim().startsWith('{')) {
            try {
                const data = JSON.parse(c)
                if (typeof data.files === 'number') metrics.files = Math.max(metrics.files, data.files)
                if (typeof data.total_events === 'number') metrics.events = Math.max(metrics.events, data.total_events)
                if (typeof data.total === 'number') metrics.iocs = Math.max(metrics.iocs, data.total)
                if (typeof data.score === 'number') {
                    metrics.riskScore = data.score
                    metrics.riskSeverity = data.severity || 'UNKNOWN'
                }
                if (Array.isArray(data.attack_phases_detected)) {
                    metrics.attackPhases = [...new Set([...metrics.attackPhases, ...data.attack_phases_detected])]
                }
                if (Array.isArray(data.applicable_laws)) {
                    const titles = data.applicable_laws.map(l => l?.title).filter(Boolean)
                    metrics.laws = [...new Set([...metrics.laws, ...titles])]
                }
                if (data.kill_chain_summary) metrics.killChain = data.kill_chain_summary
                if (data.total_exfil_bytes) metrics.exfilBytes = data.total_exfil_bytes
            } catch { /* ignore */ }
        }

        // Also parse risk from text content
        const riskMatch = c.match(/Risk(?:\s+Score)?:?\s*(\d+)\/100\s*[(\u2014\-]\s*(\w+)/i)
        if (riskMatch) {
            metrics.riskScore = parseInt(riskMatch[1], 10)
            metrics.riskSeverity = riskMatch[2] || 'Unknown'
        }
    }

    const hasRisk = metrics.riskScore !== null
    const hasIOCs = metrics.iocs > 0
    const hasPhases = metrics.attackPhases.length > 0
    const hasLaws = metrics.laws.length > 0

    if (!hasRisk && !hasIOCs) return null

    const riskColor = metrics.riskSeverity === 'CRITICAL' ? 'var(--critical)'
        : metrics.riskSeverity === 'HIGH' ? 'var(--high)'
            : metrics.riskSeverity === 'MEDIUM' ? 'var(--medium)'
                : 'var(--low)'

    const isCritical = metrics.riskSeverity === 'CRITICAL'
    const isHigh = metrics.riskSeverity === 'HIGH'

    const formatBytes = (bytes) => {
        if (!bytes) return null
        if (bytes >= 1048576) return `${(bytes / 1048576).toFixed(1)} MB`
        if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`
        return `${bytes} B`
    }

    return (
        <div className={`threat-card ${isCritical ? 'threat-critical' : isHigh ? 'threat-high' : ''}`}>
            {/* Risk Score Hero Section */}
            {hasRisk && (
                <div className="threat-risk-hero" style={{ '--risk-color': riskColor }}>
                    <div className={`threat-risk-score-big ${isCritical ? 'pulse-critical' : ''}`} style={{ color: riskColor }}>
                        {metrics.riskScore}
                    </div>
                    <div className="threat-risk-meta">
                        <div className="threat-risk-label-big" style={{ color: riskColor }}>
                            {metrics.riskSeverity}
                        </div>
                        <div className="threat-risk-sublabel">Risk Score /100</div>
                    </div>
                    <div className="threat-risk-bar-hero">
                        <div className="threat-risk-bar">
                            <div
                                className={`threat-risk-fill ${isCritical ? 'pulse-bar' : ''}`}
                                style={{
                                    width: `${Math.min(100, metrics.riskScore)}%`,
                                    background: riskColor
                                }}
                            />
                        </div>
                    </div>
                </div>
            )}

            {/* Stats Row */}
            <div className="threat-stats-row">
                <div className="threat-stat">
                    <span className="threat-stat-value">{metrics.files}</span>
                    <span className="threat-stat-label">files</span>
                </div>
                <div className="threat-stat">
                    <span className="threat-stat-value">{metrics.events}</span>
                    <span className="threat-stat-label">events</span>
                </div>
                <div className="threat-stat">
                    <span className="threat-stat-value">{metrics.iocs}</span>
                    <span className="threat-stat-label">IOCs</span>
                </div>
                {metrics.exfilBytes && (
                    <div className="threat-stat">
                        <span className="threat-stat-value" style={{ color: 'var(--critical)' }}>{formatBytes(metrics.exfilBytes)}</span>
                        <span className="threat-stat-label">exfil</span>
                    </div>
                )}
            </div>

            {/* Kill Chain Summary */}
            {metrics.killChain && (
                <div className="threat-section">
                    <div className="threat-section-label">Kill Chain</div>
                    <div className="threat-kill-chain">{metrics.killChain}</div>
                </div>
            )}

            {/* Attack Phases */}
            {hasPhases && (
                <div className="threat-section">
                    <div className="threat-section-label">Attack Phases ({metrics.attackPhases.length})</div>
                    <div className="threat-tags">
                        {metrics.attackPhases.map((p, i) => (
                            <span key={i} className="threat-tag">{p}</span>
                        ))}
                    </div>
                </div>
            )}

            {/* Laws */}
            {hasLaws && (
                <div className="threat-section">
                    <div className="threat-section-label">Applicable Laws</div>
                    <div className="threat-laws">
                        {metrics.laws.slice(0, 5).map((l, i) => (
                            <div key={i} className="threat-law-item">{l}</div>
                        ))}
                    </div>
                </div>
            )}
        </div>
    )
}
