import { useMemo, useState } from 'react'
import AttackTimeline from './AttackTimeline'
import AttackHeatmap from './AttackHeatmap'
import IOCGraph from './IOCGraph'
import MoneyTrailMap from './MoneyTrailMap'
import FIRModal from './FIRModal'
import { api } from '../api/client'

/** Circular donut risk gauge */
function RiskGauge({ score, severity, color }) {
    const r = 34
    const circ = 2 * Math.PI * r
    const filled = ((score ?? 0) / 100) * circ

    return (
        <div className="ldv2-gauge">
            <svg viewBox="0 0 88 88" width="88" height="88" style={{ overflow: 'visible' }}>
                <circle cx="44" cy="44" r={r} stroke="rgba(255,255,255,0.07)" strokeWidth="7" fill="none" />
                <circle
                    cx="44" cy="44" r={r}
                    stroke={color}
                    strokeWidth="7"
                    fill="none"
                    strokeDasharray={`${filled} ${circ}`}
                    strokeLinecap="round"
                    transform="rotate(-90 44 44)"
                    style={{ transition: 'stroke-dasharray 0.7s cubic-bezier(0.4,0,0.2,1)' }}
                />
            </svg>
            <div className="ldv2-gauge-center">
                <span className="ldv2-gauge-score" style={{ color }}>{score ?? 0}</span>
                <span className="ldv2-gauge-sev">{severity ?? 'LOW'}</span>
            </div>
        </div>
    )
}

export default function LiveDashboard({ steps, isLoading, reportPaths, onSend, sessionId, perFileData, focusedFileIndex, onPreviewReport }) {
    const [intelTab, setIntelTab] = useState('graph') // 'graph' | 'trail'
    const [firOpen, setFirOpen] = useState(false)
    const metrics = useMemo(() => {
        const m = {
            filesAnalyzed: 0,
            totalEvents: 0,
            iocsFound: 0,
            confirmedIocs: 0,
            riskScore: null,
            riskSeverity: null,
            attackPhases: [],
            laws: [],
            brute: [],
            currentStep: '',
            pipelineSteps: [],
            stepCounts: { think: 0, act: 0, observe: 0, error: 0, report: 0, final: 0, section_done: 0 },
            sectionsCompleted: 0,
        }

        const seenPipeline = new Set()
        for (const s of steps || []) {
            const c = String(s.content || '')
            const t = String(s.type || '')
            if (Object.prototype.hasOwnProperty.call(m.stepCounts, t)) m.stepCounts[t] += 1
            if (t === 'section_done') m.sectionsCompleted += 1

            if (s.type === 'act') {
                m.currentStep = c
                const label = c.replace('Python -> ', '').trim() || 'Running'
                if (!seenPipeline.has(label)) {
                    seenPipeline.add(label)
                    m.pipelineSteps.push({ label, done: false })
                }
            }
            if (s.type === 'observe' && m.pipelineSteps.length > 0) {
                m.pipelineSteps[m.pipelineSteps.length - 1].done = true
            }

            const riskMatch = c.match(/Risk(?:\s+Score)?:?\s*(\d+)\/100\s*[(\u2014\-]\s*(\w+)/i)
            if (riskMatch) {
                m.riskScore = parseInt(riskMatch[1], 10)
                m.riskSeverity = riskMatch[2] || 'Unknown'
            }

            if (s.type === 'observe') {
                if (c.trim().startsWith('{')) {
                    try {
                        const data = JSON.parse(c)
                        if (typeof data.files === 'number') m.filesAnalyzed = Math.max(m.filesAnalyzed, data.files)
                        if (typeof data.total_events === 'number') m.totalEvents = Math.max(m.totalEvents, data.total_events)
                        if (typeof data.total === 'number') m.iocsFound = Math.max(m.iocsFound, data.total)
                        if (typeof data.confirmed_iocs === 'number') m.confirmedIocs = Math.max(m.confirmedIocs, data.confirmed_iocs)
                        if (typeof data.score === 'number') {
                            m.riskScore = data.score
                            m.riskSeverity = data.severity || m.riskSeverity
                        }
                        if (Array.isArray(data.attack_phases_detected)) {
                            m.attackPhases = [...new Set([...m.attackPhases, ...data.attack_phases_detected])]
                        }
                        if (Array.isArray(data.applicable_laws)) {
                            const lawTitles = data.applicable_laws.map(l => l?.title).filter(Boolean)
                            m.laws = [...new Set([...m.laws, ...lawTitles])]
                        }
                        if (Array.isArray(data.events) && data.events.length > 0) {
                            m.filesAnalyzed = Math.max(m.filesAnalyzed, 1)
                        }
                    } catch { /* ignore */ }
                }

                const evMatch = c.match(/Total events?:?\s*(\d+)/i)
                if (evMatch) { m.totalEvents = parseInt(evMatch[1], 10); m.filesAnalyzed = Math.max(1, m.filesAnalyzed) }

                const iocMatch = c.match(/IOCs? found:?\s*(\d+)/i)
                if (iocMatch) m.iocsFound = parseInt(iocMatch[1], 10)

                const phaseMatch = c.match(/Phases:\s*(.+)/)
                if (phaseMatch && phaseMatch[1] !== 'Unknown') {
                    m.attackPhases = phaseMatch[1].split(',').map(p => p.trim()).filter(Boolean)
                }

                const lawMatches = [...c.matchAll(/-\s*(Section\s+\S+|IT Act[^\n]*)/g)]
                if (lawMatches.length) m.laws = lawMatches.map(l => l[1].trim())

                if (c.includes('BRUTE FORCE')) {
                    const ipMatch = c.match(/BRUTE FORCE IPs:\s*\{([^}]+)\}/)
                    if (ipMatch) {
                        const pairs = ipMatch[1].match(/'([^']+)':\s*(\d+)/g)
                        if (pairs) {
                            m.brute = pairs.map(p => {
                                const mm = p.match(/'([^']+)':\s*(\d+)/)
                                return { ip: mm?.[1] || '', count: parseInt(mm?.[2] || '0', 10) }
                            })
                        }
                    }
                }
            }
        }
        return m
    }, [steps])

    const hasData = (steps || []).length > 0

    // Per-file focus: when perFileData is available, show focused file's specific stats
    const focusedFile = (perFileData && perFileData.length > 0)
        ? (perFileData[focusedFileIndex ?? 0] || perFileData[0])
        : null
    const totalFiles = perFileData?.length || metrics.filesAnalyzed

    // Functional risk colors: red → orange → yellow → green
    const riskColor = metrics.riskSeverity === 'CRITICAL' ? 'var(--critical)'
        : metrics.riskSeverity === 'HIGH' ? 'var(--high)'
            : metrics.riskSeverity === 'MEDIUM' ? 'var(--medium)'
                : 'var(--low)'
    const riskScore = metrics.riskScore ?? 0
    const riskSeverity = metrics.riskSeverity ?? 'LOW'

    const recentSteps = metrics.pipelineSteps.slice(-3)
    const activeStepLabel = metrics.currentStep
        ? metrics.currentStep.replace('Python -> ', '').trim()
        : (isLoading ? 'Initializing investigation…' : 'Awaiting evidence')

    return (
        <div className="ldv2">
            {/* ── Status card ── */}
            <div className="ldv2-card">
                <div className="ldv2-header-row">
                    <div className="ldv2-header-label">LIVE INVESTIGATION</div>
                    {focusedFile && totalFiles > 1 && (
                        <div className="ldv2-file-nav">
                            <span className="ldv2-file-nav-label">
                                {(focusedFileIndex ?? 0) + 1}/{totalFiles}
                            </span>
                            <span className="ldv2-file-nav-name" title={focusedFile.file_name}>
                                {focusedFile.file_name?.length > 16
                                    ? focusedFile.file_name.slice(0, 15) + '…'
                                    : focusedFile.file_name}
                            </span>
                        </div>
                    )}
                </div>

                <div className="ldv2-status-row">
                    <div className="ldv2-status-left">
                        <div className="ldv2-status-heading">
                            <span className={`ldv2-dot ${isLoading ? 'active' : hasData ? 'done' : 'idle'}`} />
                            {isLoading ? 'Live Analysis' : hasData ? 'Analysis Complete' : 'Ready'}
                        </div>
                        <div className="ldv2-status-desc">
                            {focusedFile
                                ? `${focusedFile.file_name} — ${focusedFile.event_count} events`
                                : hasData
                                    ? (metrics.currentStep
                                        ? metrics.currentStep.replace('Python -> ', '').trim()
                                        : 'Investigation pipeline complete.')
                                    : 'Upload evidence to begin.'}
                        </div>

                        <div className="ldv2-pills">
                            <div className="ldv2-pill">
                                <span className="ldv2-pill-label">FILES</span>
                                <span className="ldv2-pill-value">{totalFiles} source{totalFiles !== 1 ? 's' : ''}</span>
                            </div>
                            <div className="ldv2-pill">
                                <span className="ldv2-pill-label">IOCs</span>
                                <span className="ldv2-pill-value">{metrics.iocsFound} found</span>
                            </div>
                        </div>
                    </div>

                    <RiskGauge score={riskScore} severity={riskSeverity} color={riskColor} />
                </div>
            </div>

            {/* ── 2×2 stat grid ── */}
            <div className="ldv2-stat-grid">
                {[
                    { lbl: 'EVENTS', val: focusedFile ? focusedFile.event_count : metrics.totalEvents },
                    { lbl: 'IOCS', val: metrics.iocsFound },
                    { lbl: 'PHASES', val: focusedFile ? (focusedFile.attack_phases?.length || metrics.attackPhases.length) : metrics.attackPhases.length },
                    { lbl: 'SECTIONS', val: metrics.sectionsCompleted },
                ].map(({ lbl, val }) => (
                    <div key={lbl} className="ldv2-stat-card">
                        <span className="ldv2-stat-lbl">{lbl}</span>
                        <span className="ldv2-stat-num">{val}</span>
                    </div>
                ))}
            </div>

            {/* ── Investigation focus card ── */}
            <div className="ldv2-card ldv2-focus-outer">
                <div className="ldv2-focus-hd">
                    <div>
                        <div className="ldv2-header-label">INVESTIGATION FOCUS</div>
                        <div className="ldv2-focus-title">Active Pattern Context</div>
                    </div>
                    <span className="ldv2-focus-badge" style={{ color: riskColor, borderColor: `${riskColor}55` }}>
                        {riskSeverity}
                    </span>
                </div>

                <div className="ldv2-focus-body">
                    <div className="ldv2-focus-inner">
                        <div className="ldv2-header-label" style={{ marginBottom: 6 }}>ACTIVE PATTERN</div>
                        <div className="ldv2-focus-pattern">{activeStepLabel}</div>
                        {metrics.laws.length > 0 && (
                            <div className="ldv2-focus-laws">
                                {metrics.laws.slice(0, 2).map((l, i) => (
                                    <span key={i} className="ldv2-law-chip">§ {l}</span>
                                ))}
                            </div>
                        )}
                    </div>

                    <div className="ldv2-focus-bullets">
                        {recentSteps.length > 0 ? recentSteps.map((ps, i) => (
                            <div key={i} className="ldv2-focus-bullet">
                                <span className={`ldv2-bullet-dot ${ps.done ? 'done' : 'active'}`} />
                                <span>{ps.label}</span>
                            </div>
                        )) : (
                            <>
                                <div className="ldv2-focus-bullet">
                                    <span className="ldv2-bullet-dot idle" />
                                    <span>Parsing and normalizing uploaded evidence.</span>
                                </div>
                                <div className="ldv2-focus-bullet">
                                    <span className="ldv2-bullet-dot idle" />
                                    <span>Correlating indicators, events, and risk context.</span>
                                </div>
                            </>
                        )}
                        {isLoading && (
                            <div className="ldv2-focus-bullet">
                                <span className="ldv2-bullet-dot active" />
                                <span style={{ opacity: 0.55 }}>Running…</span>
                            </div>
                        )}
                    </div>
                </div>
            </div>

            {/* ── MITRE ATT&CK heatmap ── */}
            {metrics.attackPhases.length > 0 && (
                <div style={{ marginTop: 8 }}>
                    <AttackHeatmap
                        attackPhases={focusedFile?.attack_phases?.length > 0 ? focusedFile.attack_phases : metrics.attackPhases}
                    />
                </div>
            )}

            {/* ── IOC confidence breakdown ── */}
            {metrics.iocsFound > 0 && metrics.confirmedIocs > 0 && (
                <div className="ldv2-confidence-row">
                    <span className="ldv2-conf-badge confirmed">✓ {metrics.confirmedIocs} CONFIRMED</span>
                    <span className="ldv2-conf-badge medium">{metrics.iocsFound - metrics.confirmedIocs} INFERRED</span>
                </div>
            )}

            {/* ── Attack timeline — only when timeline data is available ── */}
            {(steps || []).some(s => s.type === 'timeline') && (
                <div style={{ marginTop: 10 }}>
                    <AttackTimeline steps={steps} />
                </div>
            )}

            {/* ── Report preview + download ── */}
            {reportPaths && (reportPaths.pdf_filename || reportPaths.docx_filename) && (
                <div className="ldv2-card ldv2-report-section">
                    <div className="ldv2-header-label" style={{ marginBottom: 10 }}>REPORT</div>
                    <div className="ldv2-report-btns">
                        {reportPaths.pdf_filename && onPreviewReport && (
                            <button
                                type="button"
                                className="ldv2-dl-btn ldv2-dl-btn--primary"
                                onClick={() => onPreviewReport(reportPaths)}
                            >Preview</button>
                        )}
                        {reportPaths.pdf_filename && (
                            <a href={api.reportUrl(reportPaths.pdf_filename)} className="ldv2-dl-btn" download>PDF</a>
                        )}
                        {reportPaths.docx_filename && (
                            <a href={api.reportUrl(reportPaths.docx_filename)} className="ldv2-dl-btn" download>DOCX</a>
                        )}
                    </div>
                </div>
            )}

            {/* ── Intelligence Panel ── */}
            <div className="ldv2-card intel-panel">
                <div className="intel-panel-hd">
                    <div className="intel-tabs">
                        <button
                            className={`intel-tab ${intelTab === 'graph' ? 'active' : ''}`}
                            onClick={() => setIntelTab('graph')}
                        >
                            🕸 IOC Graph
                        </button>
                        <button
                            className={`intel-tab ${intelTab === 'trail' ? 'active' : ''}`}
                            onClick={() => setIntelTab('trail')}
                        >
                            💰 Money Trail
                        </button>
                    </div>
                    <button
                        className="fir-trigger-btn"
                        onClick={() => setFirOpen(true)}
                        disabled={!sessionId}
                        title="Auto-generate FIR from investigation findings"
                    >
                        ⚖ FIR Draft
                    </button>
                </div>

                {intelTab === 'graph' && <IOCGraph sessionId={sessionId} />}
                {intelTab === 'trail' && <MoneyTrailMap sessionId={sessionId} />}
            </div>

            {firOpen && (
                <FIRModal sessionId={sessionId} onClose={() => setFirOpen(false)} />
            )}
        </div>
    )
}
