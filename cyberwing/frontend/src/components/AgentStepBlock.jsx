import { useState, useEffect } from 'react'

const STEP_META = {
    think:        { label: 'thinking',  prefix: '◆', color: 'var(--text-3)' },
    act:          { label: 'tool call', prefix: '▶', color: 'var(--amber-1)' },
    observe:      { label: 'result',    prefix: '◀', color: 'var(--green-1)' },
    error:        { label: 'error',     prefix: '✕', color: 'var(--red-1)'   },
    section_done: { label: 'section',   prefix: '✓', color: 'var(--blue-1)'  },
}

function isJsonMetrics(text) {
    if (!text || !text.trim().startsWith('{')) return false
    try { const d = JSON.parse(text); return typeof d === 'object' && d !== null }
    catch { return false }
}

function formatJsonMetrics(text) {
    try {
        const d = JSON.parse(text)
        const parts = []
        if (d.files != null)        parts.push(`${d.files} file${d.files !== 1 ? 's' : ''}`)
        if (d.total_events != null) parts.push(`${d.total_events} events`)
        if (d.total != null)        parts.push(`${d.total} IOCs`)
        if (d.score != null)        parts.push(`Risk ${d.score}/100 — ${d.severity || ''}`)
        if (d.attack_phases_detected?.length)
            parts.push(`Phases: ${d.attack_phases_detected.slice(0, 4).join(' → ')}`)
        return parts.join('  ·  ') || text.slice(0, 160)
    } catch { return text.slice(0, 160) }
}

function StepLine({ step }) {
    const [expanded, setExpanded] = useState(false)
    const meta = STEP_META[step.type] || STEP_META.think

    let content = step.content || ''
    const isJson = isJsonMetrics(content)
    const display = isJson ? formatJsonMetrics(content) : content.replace(/\n/g, ' ').trim()
    const isLong = display.length > 200

    return (
        <div className={`step-line step-${step.type}`} onClick={isLong ? () => setExpanded(e => !e) : undefined}
            style={isLong ? { cursor: 'pointer' } : {}}>
            <span className="step-prefix" style={{ color: meta.color }}>{meta.prefix}</span>
            <span className="step-label" style={{ color: meta.color }}>{meta.label}</span>
            <span className="step-content">
                {expanded ? display : (isLong ? display.slice(0, 200) + '…' : display)}
                {isLong && <span className="step-expand-hint">{expanded ? ' ▲' : ' ▼'}</span>}
            </span>
        </div>
    )
}

export default function AgentStepBlock({ steps, isLoading }) {
    const [expanded, setExpanded] = useState(false)

    if (!steps || steps.length === 0) return null

    const meaningful = steps.filter(s =>
        s.type && ['think', 'act', 'observe', 'error', 'section_done'].includes(s.type)
    )
    if (meaningful.length === 0) return null

    const actCount     = meaningful.filter(s => s.type === 'act').length
    const observeCount = meaningful.filter(s => s.type === 'observe').length
    const errorCount   = meaningful.filter(s => s.type === 'error').length
    const currentStep = meaningful[meaningful.length - 1]
    const currentMeta = STEP_META[currentStep?.type] || STEP_META.think
    const currentText = isJsonMetrics(currentStep?.content || '')
        ? formatJsonMetrics(currentStep.content)
        : String(currentStep?.content || 'Preparing the next local step…').replace(/\n/g, ' ').trim()

    const summaryText = isLoading
        ? `${actCount + observeCount} steps completed`
        : `${actCount} tools · ${observeCount} results${errorCount > 0 ? ` · ${errorCount} errors` : ''}`

    return (
        <div className={`step-block-wrap agent-run-card ${isLoading ? 'is-running' : ''}`}>
            <div className={`step-block ${isLoading ? 'step-block-active' : ''}`}>
                <button
                    className={`step-block-toggle ${expanded ? 'expanded' : ''}`}
                    onClick={() => setExpanded(!expanded)}
                >
                    <span className={`agent-run-indicator ${isLoading ? 'live' : ''}`} aria-hidden />
                    <span className="agent-run-copy">
                        <span className="agent-run-label">{isLoading ? 'Cyrex is working' : 'Agent activity'}</span>
                        <span className="agent-run-current" title={currentText}>
                            <span className="agent-run-kind" style={{ color: currentMeta.color }}>{currentMeta.label}</span>
                            {currentText}
                        </span>
                    </span>
                    <span className="step-summary">{summaryText}</span>
                    <span className="step-chevron">{expanded ? '⌃' : '⌄'}</span>
                </button>

                {expanded && (
                    <div className="step-block-list">
                        {meaningful.slice(-8).map((step, i) => (
                            <StepLine key={`${step.step || 'step'}-${i}`} step={step} />
                        ))}
                    </div>
                )}
            </div>
        </div>
    )
}
