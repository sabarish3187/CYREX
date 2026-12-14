import { useEffect, useRef, useState, useCallback } from 'react'

const CANVAS_W = 560
const CANVAS_H = 300

const TYPE_COLOR = {
    ipv4:             '#ff8787',
    ipv6:             '#ffa8a8',
    domain:           '#ffa94d',
    url:              '#ffc078',
    email:            '#74c0fc',
    md5:              '#a9e34b',
    sha1:             '#a9e34b',
    sha256:           '#a9e34b',
    cve:              '#f783ac',
    bitcoin_address:  '#ffd43b',
    mac_address:      '#e599f7',
    phone_india:      '#69db7c',
    upi_id:           '#cc5de8',
    ifsc_code:        '#22d3ee',
    aadhaar:          '#ff922b',
    imei:             '#94d82d',
    registry_key:     '#748ffc',
    file_path_windows:'#adb5bd',
}

function typeColor(t) { return TYPE_COLOR[t] || '#adb5bd' }
function nodeR(sev) {
    if (sev === 'CRITICAL') return 9
    if (sev === 'HIGH') return 7
    if (sev === 'MEDIUM') return 5
    return 4
}

export default function IOCGraph({ sessionId }) {
    const canvasRef  = useRef(null)
    const simRef     = useRef({ nodes: [], edges: [], nodeMap: {}, running: false, raf: null })
    const transformRef = useRef({ scale: 1, tx: 0, ty: 0 })
    const dragRef    = useRef(null)
    const panRef     = useRef(null)

    const [graphData, setGraphData]   = useState(null)
    const [loading,   setLoading]     = useState(false)
    const [error,     setError]       = useState('')
    const [tooltip,   setTooltip]     = useState(null)   // { x, y, node }
    const [typeCounts, setTypeCounts] = useState({})

    // ── fetch graph data ────────────────────────────────────
    const loadGraph = useCallback(async () => {
        if (!sessionId) return
        setLoading(true)
        setError('')
        try {
            const r = await fetch(`/api/session/${sessionId}/ioc-graph`)
            if (!r.ok) throw new Error(`Server error ${r.status}`)
            const data = await r.json()
            setGraphData(data)
            const counts = {}
            for (const n of data.nodes || []) counts[n.type] = (counts[n.type] || 0) + 1
            setTypeCounts(counts)
        } catch (e) {
            setError(e.message)
        } finally {
            setLoading(false)
        }
    }, [sessionId])

    // ── run force simulation ────────────────────────────────
    useEffect(() => {
        if (!graphData?.nodes?.length) return
        const canvas = canvasRef.current
        if (!canvas) return
        const ctx = canvas.getContext('2d')

        const W = CANVAS_W, H = CANVAS_H
        const cx = W / 2, cy = H / 2

        const nodes = graphData.nodes.map(n => ({
            ...n,
            x: cx + (Math.random() - 0.5) * W * 0.6,
            y: cy + (Math.random() - 0.5) * H * 0.6,
            vx: 0, vy: 0,
        }))
        const nodeMap = {}
        for (const n of nodes) nodeMap[n.id] = n

        const edges = (graphData.edges || [])
            .map(e => ({ ...e, s: nodeMap[e.source], t: nodeMap[e.target] }))
            .filter(e => e.s && e.t)

        simRef.current = { nodes, edges, nodeMap, running: true, raf: null }

        let tick = 0
        function step() {
            const { nodes, edges, running } = simRef.current
            if (!running) return

            // repulsion
            for (let i = 0; i < nodes.length; i++) {
                for (let j = i + 1; j < nodes.length; j++) {
                    const a = nodes[i], b = nodes[j]
                    const dx = a.x - b.x, dy = a.y - b.y
                    const d2 = dx * dx + dy * dy || 0.01
                    const d  = Math.sqrt(d2)
                    const f  = Math.min(8000 / d2, 120)
                    const fx = (dx / d) * f, fy = (dy / d) * f
                    a.vx += fx; a.vy += fy
                    b.vx -= fx; b.vy -= fy
                }
            }

            // spring along edges
            for (const e of edges) {
                if (!e.s || !e.t) continue
                const dx = e.t.x - e.s.x, dy = e.t.y - e.s.y
                const d  = Math.sqrt(dx * dx + dy * dy) || 0.01
                const f  = (d - 110) * 0.05
                const fx = (dx / d) * f, fy = (dy / d) * f
                e.s.vx += fx; e.s.vy += fy
                e.t.vx -= fx; e.t.vy -= fy
            }

            // gravity toward center
            for (const n of nodes) {
                n.vx += (cx - n.x) * 0.003
                n.vy += (cy - n.y) * 0.003
            }

            // integrate + dampen + clamp
            const damp = tick < 80 ? 0.65 : 0.8
            for (const n of nodes) {
                n.vx *= damp; n.vy *= damp
                n.x = Math.max(14, Math.min(W - 14, n.x + n.vx))
                n.y = Math.max(14, Math.min(H - 14, n.y + n.vy))
            }

            draw(ctx, simRef.current, transformRef.current, W, H)
            tick++
            simRef.current.raf = requestAnimationFrame(step)
        }

        step()
        return () => {
            simRef.current.running = false
            if (simRef.current.raf) cancelAnimationFrame(simRef.current.raf)
        }
    }, [graphData])

    // ── draw ────────────────────────────────────────────────
    function draw(ctx, sim, t, W, H) {
        ctx.clearRect(0, 0, W, H)
        ctx.save()
        ctx.translate(t.tx, t.ty)
        ctx.scale(t.scale, t.scale)

        // edges
        ctx.globalAlpha = 0.18
        ctx.strokeStyle = 'rgba(255,255,255,0.5)'
        ctx.lineWidth = 1
        for (const e of sim.edges) {
            if (!e.s || !e.t) continue
            const mx = (e.s.x + e.t.x) / 2 + (e.t.y - e.s.y) * 0.15
            const my = (e.s.y + e.t.y) / 2 - (e.t.x - e.s.x) * 0.15
            ctx.beginPath()
            ctx.moveTo(e.s.x, e.s.y)
            ctx.quadraticCurveTo(mx, my, e.t.x, e.t.y)
            ctx.stroke()
        }
        ctx.globalAlpha = 1

        // nodes
        for (const n of sim.nodes) {
            const r   = nodeR(n.severity)
            const col = typeColor(n.type)

            // glow for high severity
            if (n.severity === 'CRITICAL' || n.severity === 'HIGH') {
                ctx.beginPath()
                ctx.arc(n.x, n.y, r + 4, 0, Math.PI * 2)
                ctx.fillStyle = col + '22'
                ctx.fill()
            }

            ctx.beginPath()
            ctx.arc(n.x, n.y, r, 0, Math.PI * 2)
            ctx.fillStyle = col
            ctx.fill()
        }
        ctx.restore()
    }

    // ── hit-test helper ─────────────────────────────────────
    const hitNode = useCallback((mx, my) => {
        const t = transformRef.current
        const wx = (mx - t.tx) / t.scale
        const wy = (my - t.ty) / t.scale
        for (let i = simRef.current.nodes.length - 1; i >= 0; i--) {
            const n = simRef.current.nodes[i]
            const r = nodeR(n.severity) + 5
            if ((n.x - wx) ** 2 + (n.y - wy) ** 2 <= r * r) return n
        }
        return null
    }, [])

    // ── pointer events ──────────────────────────────────────
    const onPointerMove = useCallback((e) => {
        const rect = canvasRef.current?.getBoundingClientRect()
        if (!rect) return
        const mx = e.clientX - rect.left
        const my = e.clientY - rect.top

        if (dragRef.current) {
            const n = dragRef.current
            const t = transformRef.current
            n.x = (mx - t.tx) / t.scale
            n.y = (my - t.ty) / t.scale
            n.vx = 0; n.vy = 0
            return
        }
        if (panRef.current) {
            transformRef.current.tx += mx - panRef.current.x
            transformRef.current.ty += my - panRef.current.y
            panRef.current = { x: mx, y: my }
            return
        }

        const n = hitNode(mx, my)
        if (n) {
            // keep tooltip within viewport
            const tx = Math.min(e.clientX + 14, window.innerWidth - 290)
            const ty = Math.max(e.clientY - 50, 8)
            setTooltip({ x: tx, y: ty, node: n })
        } else {
            setTooltip(null)
        }
    }, [hitNode])

    const onPointerDown = useCallback((e) => {
        const rect = canvasRef.current?.getBoundingClientRect()
        if (!rect) return
        const mx = e.clientX - rect.left
        const my = e.clientY - rect.top
        const n = hitNode(mx, my)
        if (n) dragRef.current = n
        else panRef.current = { x: mx, y: my }
    }, [hitNode])

    const onPointerUp = useCallback(() => {
        dragRef.current = null
        panRef.current = null
    }, [])

    useEffect(() => {
        const c = canvasRef.current
        if (!c) return
        const onWheel = (e) => {
            e.preventDefault()
            const t = transformRef.current
            t.scale = Math.max(0.3, Math.min(5, t.scale * (e.deltaY < 0 ? 1.1 : 0.9)))
        }
        c.addEventListener('wheel', onWheel, { passive: false })
        return () => c.removeEventListener('wheel', onWheel)
    }, [])

    const topTypes = Object.entries(typeCounts).sort((a, b) => b[1] - a[1]).slice(0, 9)

    return (
        <div className="intel-content">
            <div className="intel-content-hd">
                <div style={{ fontSize: 11, color: 'var(--text-3)' }}>
                    {graphData
                        ? `${graphData.nodes?.length || 0} nodes · ${graphData.edges?.length || 0} edges — drag · scroll zoom · pan`
                        : 'Visual link analysis of all IOCs across evidence files'}
                </div>
                <button className="intel-action-btn" onClick={loadGraph} disabled={loading || !sessionId}>
                    {loading ? 'Analysing…' : graphData ? '↻ Refresh' : 'Build Graph'}
                </button>
            </div>

            {error && <div className="intel-error">{error}</div>}

            {!graphData && !loading && (
                <div className="intel-empty">
                    <div className="intel-empty-icon">🕸</div>
                    <div>Run an investigation, then click <strong>Build Graph</strong></div>
                    <div className="intel-empty-sub">Connects every IOC extracted from your evidence</div>
                </div>
            )}

            {graphData && (
                <>
                    {topTypes.length > 0 && (
                        <div className="ioc-legend">
                            {topTypes.map(([type, count]) => (
                                <span key={type} className="ioc-legend-pill">
                                    <span className="ioc-legend-dot" style={{ background: typeColor(type) }} />
                                    {type.replace(/_/g, ' ')}
                                    <span className="ioc-legend-n">{count}</span>
                                </span>
                            ))}
                        </div>
                    )}
                    <canvas
                        ref={canvasRef}
                        width={CANVAS_W}
                        height={CANVAS_H}
                        className="ioc-canvas"
                        onMouseMove={onPointerMove}
                        onMouseDown={onPointerDown}
                        onMouseUp={onPointerUp}
                        onMouseLeave={() => { onPointerUp(); setTooltip(null) }}
                    />
                </>
            )}

            {tooltip && (
                <div className="ioc-tooltip" style={{ left: tooltip.x, top: tooltip.y }}>
                    <div className="ioc-tt-type" style={{ color: typeColor(tooltip.node.type) }}>
                        {tooltip.node.type.replace(/_/g, ' ').toUpperCase()}
                    </div>
                    <div className="ioc-tt-value">{tooltip.node.value}</div>
                    <div className="ioc-tt-badges">
                        <span className={`ioc-tt-badge sev-${(tooltip.node.severity || '').toLowerCase()}`}>
                            {tooltip.node.severity}
                        </span>
                        <span className="ioc-tt-badge">{tooltip.node.confidence}</span>
                    </div>
                    {tooltip.node.files?.length > 0 && (
                        <div className="ioc-tt-files">in: {tooltip.node.files.slice(0, 2).join(', ')}</div>
                    )}
                </div>
            )}
        </div>
    )
}
