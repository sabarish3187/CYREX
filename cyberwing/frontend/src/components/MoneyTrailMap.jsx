import { useState, useCallback } from 'react'

const FIN_TYPES = ['phone_india', 'upi_id', 'ifsc_code', 'bitcoin_address']

const TYPE_META = {
    phone_india:      { label: 'Phone',      icon: '📱', col: '#69db7c', bg: 'rgba(105,219,124,0.10)', layer: 0 },
    upi_id:           { label: 'UPI ID',     icon: '💸', col: '#cc5de8', bg: 'rgba(204,93,232,0.10)',  layer: 1 },
    ifsc_code:        { label: 'Bank/IFSC',  icon: '🏦', col: '#22d3ee', bg: 'rgba(34,211,238,0.10)',  layer: 2 },
    bitcoin_address:  { label: 'Crypto',     icon: '₿',  col: '#ffd43b', bg: 'rgba(255,212,59,0.10)',  layer: 2 },
}

const LAYER_LABEL = ['ATTACKER COMMS', 'PAYMENT COLLECT', 'MONEY DEST']
const NODE_H = 44, NODE_W = 116, MARGIN_Y = 10, PAD_TOP = 32

export default function MoneyTrailMap({ sessionId }) {
    const [nodes,   setNodes]   = useState([])
    const [fetched, setFetched] = useState(false)
    const [loading, setLoading] = useState(false)
    const [error,   setError]   = useState('')
    const [hovered, setHovered] = useState(null)

    const loadTrail = useCallback(async () => {
        if (!sessionId) return
        setLoading(true)
        setError('')
        try {
            const r = await fetch(`/api/session/${sessionId}/ioc-graph`)
            if (!r.ok) throw new Error(`Server error ${r.status}`)
            const data = await r.json()
            const fin = (data.nodes || []).filter(n => FIN_TYPES.includes(n.type))
            setNodes(fin)
            setFetched(true)
        } catch (e) {
            setError(e.message)
        } finally {
            setLoading(false)
        }
    }, [sessionId])

    // Group into 3 layers
    const layers = [[], [], []]
    for (const n of nodes) {
        const meta = TYPE_META[n.type]
        if (meta) layers[meta.layer].push(n)
    }

    const maxInLayer = Math.max(...layers.map(l => l.length), 1)
    const svgH = PAD_TOP + maxInLayer * (NODE_H + MARGIN_Y) + MARGIN_Y + 10
    const SVG_W = 560

    // Layer X centres
    const LAYER_CX = [NODE_W / 2 + 16, SVG_W / 2, SVG_W - NODE_W / 2 - 16]

    function nodeX(li) { return LAYER_CX[li] - NODE_W / 2 }
    function nodeY(li, idx) {
        const count = layers[li].length
        const totalH = count * (NODE_H + MARGIN_Y) - MARGIN_Y
        const startY = PAD_TOP + (maxInLayer * (NODE_H + MARGIN_Y) - totalH) / 2
        return startY + idx * (NODE_H + MARGIN_Y)
    }
    function nodeCX(li) { return LAYER_CX[li] }
    function nodeCY(li, idx) { return nodeY(li, idx) + NODE_H / 2 }

    // Build edges between adjacent layers (or 0→2 if layer 1 empty)
    const paths = []
    if (layers[0].length) {
        const targetLayer = layers[1].length ? 1 : 2
        for (let si = 0; si < layers[0].length; si++) {
            for (let ti = 0; ti < layers[targetLayer].length; ti++) {
                paths.push({ fromL: 0, fromI: si, toL: targetLayer, toI: ti })
            }
        }
    }
    if (layers[1].length && layers[2].length) {
        for (let si = 0; si < layers[1].length; si++) {
            for (let ti = 0; ti < layers[2].length; ti++) {
                paths.push({ fromL: 1, fromI: si, toL: 2, toI: ti })
            }
        }
    }

    const hasData = nodes.length > 0

    return (
        <div className="intel-content">
            <div className="intel-content-hd">
                <div style={{ fontSize: 11, color: 'var(--text-3)' }}>
                    {hasData
                        ? `${nodes.length} financial IOC${nodes.length !== 1 ? 's' : ''} — phone → UPI → bank`
                        : 'Traces financial IOCs from evidence into a money flow diagram'}
                </div>
                <button className="intel-action-btn" onClick={loadTrail} disabled={loading || !sessionId}>
                    {loading ? 'Loading…' : fetched ? '↻ Refresh' : 'Build Trail'}
                </button>
            </div>

            {error && <div className="intel-error">{error}</div>}

            {!fetched && !loading && (
                <div className="intel-empty">
                    <div className="intel-empty-icon">💰</div>
                    <div>Click <strong>Build Trail</strong> to trace the money flow</div>
                    <div className="intel-empty-sub">Extracts phone numbers, UPI IDs, IFSC codes from evidence</div>
                </div>
            )}

            {fetched && !hasData && (
                <div className="intel-empty">
                    <div className="intel-empty-icon">🔍</div>
                    <div>No financial IOCs detected in this session</div>
                    <div className="intel-empty-sub">Upload UPI transaction logs, bank statements, or chat screenshots</div>
                </div>
            )}

            {hasData && (
                <div style={{ overflowX: 'auto' }}>
                    <svg
                        width={SVG_W}
                        height={svgH}
                        style={{ display: 'block', maxWidth: '100%' }}
                    >
                        <defs>
                            <marker id="mt-arr" markerWidth="7" markerHeight="7" refX="5" refY="3.5" orient="auto">
                                <path d="M0,1 L0,6 L6,3.5 z" fill="rgba(255,255,255,0.25)" />
                            </marker>
                        </defs>

                        {/* Layer column labels */}
                        {LAYER_LABEL.map((lbl, li) => (
                            layers[li].length > 0 && (
                                <text
                                    key={li}
                                    x={LAYER_CX[li]}
                                    y={18}
                                    textAnchor="middle"
                                    fill="rgba(255,255,255,0.25)"
                                    fontSize="8"
                                    fontFamily="Inter, system-ui, sans-serif"
                                    letterSpacing="1"
                                    fontWeight="600"
                                >
                                    {lbl}
                                </text>
                            )
                        ))}

                        {/* Connection paths */}
                        {paths.slice(0, 30).map((p, i) => {
                            const x1 = nodeCX(p.fromL, p.fromI) + NODE_W / 2
                            const y1 = nodeCY(p.fromL, p.fromI)
                            const x2 = nodeX(p.toL)
                            const y2 = nodeCY(p.toL, p.toI)
                            const mx = (x1 + x2) / 2
                            return (
                                <path
                                    key={i}
                                    d={`M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`}
                                    fill="none"
                                    stroke="rgba(255,255,255,0.12)"
                                    strokeWidth="1.5"
                                    markerEnd="url(#mt-arr)"
                                />
                            )
                        })}

                        {/* Nodes */}
                        {layers.map((layer, li) =>
                            layer.map((node, ni) => {
                                const meta = TYPE_META[node.type]
                                const x = nodeX(li)
                                const y = nodeY(li, ni)
                                const isHov = hovered === node.id
                                const isCrit = node.severity === 'CRITICAL'
                                const isHigh = node.severity === 'HIGH'
                                return (
                                    <g
                                        key={node.id}
                                        onMouseEnter={() => setHovered(node.id)}
                                        onMouseLeave={() => setHovered(null)}
                                        style={{ cursor: 'default' }}
                                    >
                                        <rect
                                            x={x} y={y}
                                            width={NODE_W} height={NODE_H}
                                            rx={8}
                                            fill={isHov ? meta.bg.replace('0.10', '0.20') : meta.bg}
                                            stroke={meta.col}
                                            strokeWidth={isHov ? 1.2 : 0.6}
                                            strokeOpacity={isHov ? 0.9 : 0.5}
                                        />

                                        {/* Icon */}
                                        <text
                                            x={x + 16} y={y + NODE_H / 2 + 5}
                                            fontSize="14"
                                            textAnchor="middle"
                                        >
                                            {meta.icon}
                                        </text>

                                        {/* Type label */}
                                        <text
                                            x={x + 28} y={y + 16}
                                            fill={meta.col}
                                            fontSize="7"
                                            fontFamily="Inter, system-ui, sans-serif"
                                            fontWeight="700"
                                            letterSpacing="0.6"
                                        >
                                            {meta.label.toUpperCase()}
                                        </text>

                                        {/* Value */}
                                        <text
                                            x={x + 28} y={y + 30}
                                            fill="rgba(243,245,247,0.85)"
                                            fontSize="9.5"
                                            fontFamily="'SF Mono', 'Fira Code', monospace"
                                        >
                                            {node.value.length > 15 ? node.value.slice(0, 14) + '…' : node.value}
                                        </text>

                                        {/* Severity dot */}
                                        {(isCrit || isHigh) && (
                                            <circle
                                                cx={x + NODE_W - 8} cy={y + 8} r={4}
                                                fill={isCrit ? 'var(--critical)' : 'var(--high)'}
                                            />
                                        )}
                                    </g>
                                )
                            })
                        )}
                    </svg>
                </div>
            )}
        </div>
    )
}
