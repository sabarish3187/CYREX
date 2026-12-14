import { useState } from 'react'

const LABELS = {
    think: 'Reasoning',
    act: 'Tool Call',
    observe: 'Observation',
    error: 'Error',
    report: 'Report',
}

function cleanStepText(step) {
    const raw = String(step?.content || '')
    if (step?.type === 'act') {
        return raw.replace(/^Python\s*(?:->|-)\s*/i, '')
    }
    return raw
}

export default function AgentThoughtBlock({ steps, isLive = false }) {
    const [isExpanded, setIsExpanded] = useState(true)

    if (!steps || steps.length === 0) return null

    const liveLabel = isLive ? 'Live Agent Trace' : 'Agent Trace'
    const tail = steps.slice(-30)

    return (
        <div className="thought-block-container">
            <button
                className={`thought-header ${isExpanded ? 'expanded' : ''}`}
                onClick={() => setIsExpanded(!isExpanded)}
            >
                <div className="thought-header-left">
                    <svg
                        className={`chevron-icon ${isExpanded ? 'rotated' : ''}`}
                        width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                        strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"
                    >
                        <polyline points="9 18 15 12 9 6"></polyline>
                    </svg>
                    <span className="thought-title">{liveLabel} ({steps.length} steps)</span>
                </div>
                {isLive && <span className="step-badge step-badge--think">running</span>}
            </button>

            {isExpanded && (
                <div className="thought-content">
                    <div className="thought-content-inner">
                        {tail.map((step, idx) => {
                            const kind = step?.type || 'think'
                            const mapped = ['act', 'observe', 'error', 'think'].includes(kind) ? kind : 'think'
                            const badgeClass = `step-badge step-badge--${mapped}`
                            const body = cleanStepText(step)
                            return (
                                <div key={idx} className="thought-item">
                                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
                                        <span className={badgeClass}>{LABELS[kind] || kind}</span>
                                        <span className="text-muted font-mono">#{step?.step ?? '-'}</span>
                                    </div>
                                    <div className="thought-item-body">{body}</div>
                                </div>
                            )
                        })}
                    </div>
                </div>
            )}
        </div>
    )
}
