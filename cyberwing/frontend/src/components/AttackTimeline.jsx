import { useEffect, useMemo, useState, useRef } from 'react'
import { toonDecode } from '../utils/toon.js'

const SEV_COLOR = {
    CRITICAL: '#ff7070',
    HIGH:     '#ffb06e',
    MEDIUM:   '#ffd580',
    LOW:      '#7fd4af',
    INFO:     '#c8c8cc',
}

const SEV_GLOW = {
    CRITICAL: 'rgba(255, 112, 112, 0.35)',
    HIGH:     'rgba(255, 176, 110, 0.30)',
    MEDIUM:   'rgba(255, 213, 128, 0.25)',
    LOW:      'rgba(127, 212, 175, 0.25)',
    INFO:     'rgba(200, 200, 204, 0.20)',
}

const PHASE_WEIGHTS = {
    Impact: 26, Exfiltration: 22, 'Command and Control': 18,
    'Privilege Escalation': 16, 'Credential Access': 14,
    'Lateral Movement': 12, Persistence: 10, Execution: 8,
    Collection: 7, Reconnaissance: 3,
}

function normalizePayload(value) {
    try { return typeof value === 'string' ? toonDecode(value) : value } catch { return null }
}

function severityValue(severity) {
    const v = String(severity || 'INFO').toUpperCase()
    if (v === 'CRITICAL') return 94
    if (v === 'HIGH') return 74
    if (v === 'MEDIUM') return 54
    if (v === 'LOW') return 34
    return 18
}

function parseTimestamp(value) {
    if (!value) return null
    const d = new Date(value)
    return isNaN(d.getTime()) ? null : d
}

function formatTime(value, includeDate = false) {
    if (!value) return 'Pending'
    const d = value instanceof Date ? value : new Date(value)
    if (isNaN(d.getTime())) return String(value).slice(0, 19)
    return new Intl.DateTimeFormat('en-US', {
        ...(includeDate ? { month: 'short', day: 'numeric' } : {}),
        hour: '2-digit', minute: '2-digit', hour12: false,
    }).format(d)
}

function formatAxisTick(value, bucketMode) {
    if (!value) return ''
    const d = value instanceof Date ? value : new Date(value)
    if (isNaN(d.getTime())) return ''
    return bucketMode === 'day'
        ? new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric' }).format(d)
        : new Intl.DateTimeFormat('en-US', { hour: '2-digit', minute: '2-digit', hour12: false }).format(d)
}

function startOfBucket(date, mode) {
    const c = new Date(date)
    c.setMinutes(0, 0, 0)
    if (mode === 'day') c.setHours(0, 0, 0, 0)
    return c
}

function eventLabel(ev) {
    if (!ev) return 'Security Event'
    const title = ev.title && ev.title !== 'Unknown' ? ev.title : null
    const phase = ev.mitre_phase && ev.mitre_phase !== 'Unknown' ? ev.mitre_phase : null
    const msg = ev.message ? String(ev.message).slice(0, 60) : null
    const ip = ev.source_ip ? `${ev.source_ip}` : null
    return title || phase || msg || ip || 'Security Event'
}

function buildEventPrompt(event) {
    return [
        'Focus only on this specific timeline event.',
        'Explain what this event means, why it matters, and the next best action in 3 short bullets.',
        '',
        `Timestamp: ${event.timestamp || 'Unknown'}`,
        `Severity: ${event.severity || 'INFO'}`,
        `Title: ${eventLabel(event)}`,
        `Message: ${event.message || 'No message provided'}`,
        event.mitre_phase && event.mitre_phase !== 'Unknown' ? `MITRE phase: ${event.mitre_phase}` : '',
        event.source_ip ? `Source IP: ${event.source_ip}` : '',
        event.dest_ip ? `Dest IP: ${event.dest_ip}` : '',
        event.user ? `User: ${event.user}` : '',
    ].filter(Boolean).join('\n')
}

function smoothPath(pts) {
    if (!pts.length) return ''
    if (pts.length === 1) return `M ${pts[0].x} ${pts[0].y}`
    let p = `M ${pts[0].x} ${pts[0].y}`
    for (let i = 0; i < pts.length - 1; i++) {
        const cur = pts[i], nxt = pts[i + 1]
        const cx = (cur.x + nxt.x) / 2
        p += ` C ${cx} ${cur.y}, ${cx} ${nxt.y}, ${nxt.x} ${nxt.y}`
    }
    return p
}

function buildTicks(start, end, mode) {
    if (!start || !end) return []
    const s = start.getTime(), e = end.getTime()
    if (e <= s) return [{ x: 52, label: formatAxisTick(start, mode) }]
    return Array.from({ length: 5 }, (_, i) => ({
        x: 52 + (i / 4) * 332,
        label: formatAxisTick(new Date(s + (e - s) * (i / 4)), mode),
    }))
}

export default function AttackTimeline({ steps, onAskEvent, isLoading }) {
    const [expanded, setExpanded] = useState(true)
    const [activeIdx, setActiveIdx] = useState(0)
    const [tooltipOpen, setTooltipOpen] = useState(true)
    const [animated, setAnimated] = useState(false)
    const animRef = useRef(null)

    const model = useMemo(() => {
        const state = { keyEvents: [], phaseDistribution: {}, killChainSummary: '' }
        for (const step of steps || []) {
            if (step?.type !== 'observe' && step?.type !== 'timeline') continue
            const p = normalizePayload(step.content)
            if (!p || typeof p !== 'object') continue
            if (Array.isArray(p.key_events) && p.key_events.length > 0) state.keyEvents = p.key_events
            if (p.phase_distribution) state.phaseDistribution = p.phase_distribution
            if (typeof p.kill_chain_summary === 'string' && p.kill_chain_summary.trim())
                state.killChainSummary = p.kill_chain_summary.trim()
        }
        return state
    }, [steps])

    const chart = useMemo(() => {
        const events = model.keyEvents
            .map((ev, i) => {
                const time = parseTimestamp(ev?.timestamp)
                const phase = String(ev?.mitre_phase || ev?.title || '').trim()
                return { ...ev, _i: i, _time: time, _ms: time?.getTime() ?? null,
                    pressureBase: Math.min(100, severityValue(ev?.severity) + (PHASE_WEIGHTS[phase] || 0)) }
            })
            .sort((a, b) => {
                if (a._ms == null && b._ms == null) return a._i - b._i
                if (a._ms == null) return 1
                if (b._ms == null) return -1
                return a._ms - b._ms
            })

        const dated = events.filter(e => e._time)
        const start = dated[0]?._time || null
        const end = dated[dated.length - 1]?._time || null
        const spanMs = start && end ? Math.max(end.getTime() - start.getTime(), 1) : 1
        const bucketMode = spanMs >= 36 * 60 * 60 * 1000 ? 'day' : 'hour'
        const buckets = new Map()

        for (const ev of events) {
            const bt = ev._time ? startOfBucket(ev._time, bucketMode) : null
            const key = bt ? bt.toISOString() : `ev-${ev._i}`
            const b = buckets.get(key) || {
                key, bucketTime: bt, events: [], totalPressure: 0,
                peakPressure: 0, topEvent: ev,
                color: SEV_COLOR[String(ev.severity || 'INFO').toUpperCase()] || SEV_COLOR.INFO,
            }
            b.events.push(ev)
            b.totalPressure += ev.pressureBase
            b.peakPressure = Math.max(b.peakPressure, ev.pressureBase)
            if (ev.pressureBase >= (b.topEvent?.pressureBase || 0)) { b.topEvent = ev; b.color = SEV_COLOR[String(ev.severity || 'INFO').toUpperCase()] || SEV_COLOR.INFO }
            buckets.set(key, b)
        }

        const bucketList = Array.from(buckets.values())
            .map((b, i) => {
                const lift = Math.min(16, Math.max(0, b.events.length - 1) * 2.5)
                return { ...b, index: i, pressure: Math.min(100, Math.round(Math.max(b.peakPressure, b.totalPressure / Math.max(b.events.length, 1) + lift))),
                    volH: Math.max(14, Math.min(64, 10 + b.events.length * 6)) }
            })
            .sort((a, b) => (a.bucketTime?.getTime() || a.index) - (b.bucketTime?.getTime() || b.index))

        const bStart = bucketList[0]?.bucketTime || start
        const bEnd = bucketList[bucketList.length - 1]?.bucketTime || end
        const ticks = buildTicks(bStart, bEnd, bucketMode)

        const points = bucketList.map((b, i, arr) => {
            const ratio = b.bucketTime && bStart && bEnd
                ? (b.bucketTime.getTime() - bStart.getTime()) / Math.max(bEnd.getTime() - bStart.getTime(), 1)
                : arr.length <= 1 ? 0.5 : i / (arr.length - 1)
            const x = 52 + ratio * 332
            const y = Math.max(44, Math.min(194, 194 - ((b.pressure - 10) / 90) * 126))
            return { ...b, x, y }
        })

        return { points, ticks, bucketMode, topPressure: Math.max(...points.map(p => p.pressure), 0) }
    }, [model.keyEvents])

    // Trigger entry animation when timeline first renders
    useEffect(() => {
        clearTimeout(animRef.current)
        setAnimated(false)
        animRef.current = setTimeout(() => setAnimated(true), 80)
        return () => clearTimeout(animRef.current)
    }, [chart.points.length])

    useEffect(() => {
        if (activeIdx >= chart.points.length) setActiveIdx(0)
    }, [activeIdx, chart.points.length])

    useEffect(() => { setTooltipOpen(true) }, [activeIdx])

    if (!chart.points.length) return null

    const active = chart.points[activeIdx] || chart.points[0]
    const areaPath = `${smoothPath(chart.points)} L ${chart.points[chart.points.length - 1].x} 208 L ${chart.points[0].x} 208 Z`
    const linePath = smoothPath(chart.points)
    const topPhases = Object.entries(model.phaseDistribution || {})
        .sort(([, a], [, b]) => Number(b) - Number(a)).slice(0, 3)
    const activeColor = active.color || SEV_COLOR.INFO
    const activeGlow = SEV_GLOW[String(active.topEvent?.severity || 'INFO').toUpperCase()] || SEV_GLOW.INFO

    // Animate line path using stroke-dasharray trick
    const lineLen = 2000 // overestimate

    return (
        <div className="cw-timeline">
            <button className="cw-timeline-header" onClick={() => setExpanded(p => !p)}>
                <div>
                    <div className="cw-timeline-eyebrow">Incident Timeline</div>
                    <div className="cw-timeline-title">Attack Pressure Curve</div>
                </div>
                <div className="cw-timeline-header-meta">
                    <span style={{ color: activeColor, fontWeight: 600 }}>{chart.points.length} window{chart.points.length !== 1 ? 's' : ''}</span>
                    <span className={`cw-timeline-chevron ${expanded ? 'open' : ''}`}>⌄</span>
                </div>
            </button>

            {expanded && (
                <div className="cw-timeline-body polished-only">
                    <section className="cw-area-chart-shell">
                        {/* Top header row */}
                        <div className="cw-area-chart-topline">
                            <div>
                                <div className="cw-area-chart-kicker">Live Pressure Analysis</div>
                                <div className="cw-area-chart-heading">
                                    {chart.bucketMode === 'day' ? 'Threat Intensity by Day' : 'Threat Intensity by Hour'}
                                </div>
                            </div>
                            <div className="cw-area-chart-badge" style={{ borderColor: `${activeColor}44` }}>
                                <span>Peak</span>
                                <strong style={{ color: activeColor }}>{active.pressure}</strong>
                            </div>
                        </div>

                        {/* SVG chart */}
                        <svg viewBox="0 0 430 260" className="cw-area-chart" aria-hidden="true">
                            <defs>
                                <linearGradient id="cwAreaFill" x1="0%" y1="0%" x2="0%" y2="100%">
                                    <stop offset="0%" stopColor={activeColor} stopOpacity="0.28" />
                                    <stop offset="55%" stopColor={activeColor} stopOpacity="0.10" />
                                    <stop offset="100%" stopColor={activeColor} stopOpacity="0.01" />
                                </linearGradient>
                                <filter id="cwGlow">
                                    <feGaussianBlur stdDeviation="3" result="blur" />
                                    <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
                                </filter>
                                <filter id="cwLineGlow">
                                    <feGaussianBlur stdDeviation="2.5" result="blur" />
                                    <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
                                </filter>
                            </defs>

                            {/* Grid lines */}
                            {[25, 50, 75, 100].map(level => {
                                const y = 194 - ((level - 10) / 90) * 126
                                return <line key={level} x1="52" x2="384" y1={y} y2={y} className="cw-area-grid-line" />
                            })}
                            {chart.ticks.map(tick => (
                                <line key={tick.x} x1={tick.x} x2={tick.x} y1="42" y2="208" className="cw-area-grid-vertical" />
                            ))}

                            {/* Volume bars */}
                            {chart.points.map((pt, i) => (
                                <rect key={`v-${pt.key || i}`}
                                    x={pt.x - 9} y={208 - pt.volH} width="18" height={pt.volH} rx="9"
                                    className={`cw-area-volume ${activeIdx === i ? 'active' : ''}`}
                                    style={activeIdx === i ? { fill: `${activeColor}22`, stroke: `${activeColor}44` } : {}}
                                />
                            ))}

                            {/* Area fill */}
                            {areaPath && (
                                <path d={areaPath} className="cw-area-fill"
                                    style={{ opacity: animated ? 1 : 0, transition: 'opacity 0.8s ease' }} />
                            )}

                            {/* Animated line */}
                            {linePath && (
                                <path d={linePath} className="cw-area-line"
                                    stroke={activeColor}
                                    style={{
                                        filter: `drop-shadow(0 0 8px ${activeGlow})`,
                                        strokeDasharray: lineLen,
                                        strokeDashoffset: animated ? 0 : lineLen,
                                        transition: 'stroke-dashoffset 1.2s cubic-bezier(0.4, 0, 0.2, 1), stroke 0.4s ease',
                                    }}
                                />
                            )}

                            {/* Crosshairs on active */}
                            {active && (
                                <>
                                    <line x1={active.x} x2={active.x} y1="42" y2="208"
                                        className="cw-area-crosshair"
                                        style={{ stroke: `${activeColor}44` }} />
                                    <line x1="52" x2="384" y1={active.y} y2={active.y}
                                        className="cw-area-crosshair horizontal"
                                        style={{ stroke: `${activeColor}22` }} />
                                </>
                            )}

                            {/* Data points */}
                            {chart.points.map((pt, i) => {
                                const ptColor = pt.color || SEV_COLOR.INFO
                                const isActive = activeIdx === i
                                return (
                                    <g key={`pt-${pt.key || i}`}>
                                        <circle cx={pt.x} cy={pt.y}
                                            r={isActive ? 14 : 10}
                                            fill={isActive ? `${ptColor}22` : `${ptColor}11`}
                                            style={{ transition: 'r 0.2s ease, fill 0.2s ease' }}
                                        />
                                        <circle cx={pt.x} cy={pt.y}
                                            r={isActive ? 5 : 3.5}
                                            fill={isActive ? ptColor : `${ptColor}cc`}
                                            stroke={isActive ? '#fff' : `${ptColor}80`}
                                            strokeWidth={isActive ? 1.5 : 1}
                                            className={`cw-area-point ${isActive ? 'active' : ''}`}
                                            style={{ cursor: 'pointer', transition: 'all 0.2s ease',
                                                filter: isActive ? `drop-shadow(0 0 6px ${ptColor})` : 'none' }}
                                            onMouseEnter={() => { setActiveIdx(i); setTooltipOpen(true) }}
                                            onClick={() => { setActiveIdx(i); setTooltipOpen(true) }}
                                        />
                                    </g>
                                )
                            })}

                            {/* Axis labels */}
                            {chart.ticks.map(tick => (
                                <text key={`tx-${tick.x}`} x={tick.x} y="230"
                                    textAnchor="middle" className="cw-area-axis-text">{tick.label}</text>
                            ))}
                            {[100, 75, 50, 25].map(level => {
                                const y = 198 - ((level - 10) / 90) * 126
                                return <text key={`ty-${level}`} x="30" y={y} textAnchor="end" className="cw-area-axis-text y">{level}</text>
                            })}
                        </svg>

                        {/* Floating tooltip */}
                        {tooltipOpen && (
                            <div className="cw-area-tooltip"
                                style={{
                                    left: `${Math.max(110, Math.min(320, active.x))}px`,
                                    borderColor: `${activeColor}33`,
                                    boxShadow: `0 18px 38px rgba(0,0,0,0.4), 0 0 0 1px ${activeColor}22, inset 0 1px 0 rgba(255,255,255,0.06)`,
                                }}>
                                <div className="cw-area-tooltip-top">
                                    <span className={`cw-live-severity sev-${String(active.topEvent?.severity || 'info').toLowerCase()}`}>
                                        {active.topEvent?.severity || 'INFO'}
                                    </span>
                                    <div className="cw-area-tooltip-actions">
                                        <span>{formatTime(active.bucketTime || active.topEvent?.timestamp, chart.bucketMode === 'day')}</span>
                                        <button type="button" className="cw-area-tooltip-close"
                                            onClick={e => { e.stopPropagation(); setTooltipOpen(false) }}>×</button>
                                    </div>
                                </div>
                                <div className="cw-area-tooltip-title">
                                    {eventLabel(active.topEvent)}
                                </div>
                                {active.topEvent?.message && active.topEvent.message !== eventLabel(active.topEvent) && (
                                    <div className="cw-area-tooltip-msg">{String(active.topEvent.message).slice(0, 80)}</div>
                                )}
                                {(active.topEvent?.source_ip || active.topEvent?.dest_ip) && (
                                    <div className="cw-area-tooltip-ips">
                                        {active.topEvent.source_ip && <span>src: {active.topEvent.source_ip}</span>}
                                        {active.topEvent.dest_ip && <span>dst: {active.topEvent.dest_ip}</span>}
                                    </div>
                                )}
                                <div className="cw-area-tooltip-meta">
                                    <span>{active.events.length} evt{active.events.length !== 1 ? 's' : ''}</span>
                                    <span style={{ color: activeColor, fontWeight: 600 }}>{active.pressure}/100</span>
                                </div>
                                <button className="cw-timeline-enter-btn floating compact"
                                    style={{ marginTop: 8, borderColor: `${activeColor}44`, color: activeColor }}
                                    onClick={() => onAskEvent?.(buildEventPrompt(active.topEvent))}
                                    disabled={isLoading}>
                                    Ask AI →
                                </button>
                            </div>
                        )}
                    </section>

                    {/* Phase + summary footer */}
                    {(topPhases.length > 0 || model.killChainSummary) && (
                        <section className="cw-area-chart-footer">
                            {topPhases.length > 0 && (
                                <div className="cw-area-phase-row">
                                    {topPhases.map(([phase, count]) => (
                                        <span key={phase} className="cw-area-phase-pill">{phase} <strong>{count}</strong></span>
                                    ))}
                                </div>
                            )}
                            {model.killChainSummary && (
                                <div className="cw-area-summary">{model.killChainSummary}</div>
                            )}
                        </section>
                    )}

                    {/* Event list strip below chart */}
                    <div className="cw-atl-event-strip">
                        {chart.points.map((pt, i) => {
                            const ev = pt.topEvent
                            const ptColor = pt.color || SEV_COLOR.INFO
                            const isActive = activeIdx === i
                            return (
                                <button key={`strip-${pt.key || i}`}
                                    className={`cw-atl-strip-item ${isActive ? 'active' : ''}`}
                                    style={isActive ? { borderColor: `${ptColor}55`, background: `${ptColor}12` } : {}}
                                    onClick={() => { setActiveIdx(i); setTooltipOpen(true) }}>
                                    <span className="cw-atl-strip-dot" style={{ background: ptColor, boxShadow: isActive ? `0 0 8px ${ptColor}` : 'none' }} />
                                    <span className="cw-atl-strip-label">{eventLabel(ev)}</span>
                                    <span className="cw-atl-strip-score" style={{ color: ptColor }}>{pt.pressure}</span>
                                </button>
                            )
                        })}
                    </div>
                </div>
            )}
        </div>
    )
}
