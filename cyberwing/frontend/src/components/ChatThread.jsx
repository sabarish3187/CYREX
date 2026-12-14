import { useEffect, useRef } from 'react'
import ReportDownloadCard from './ReportDownloadCard'
import TypingIndicator from './TypingIndicator'
import AgentStepBlock from './AgentStepBlock'
import EvidenceFileCard from './EvidenceFileCard'
import Logo from './Logo'

/**
 * Inline IOC badge — only for clearly technical indicators.
 * Click to copy.
 */
function IOCBadge({ value }) {
    const handleCopy = () => navigator.clipboard?.writeText(value)
    return (
        <span className="ioc-inline" title="Click to copy" onClick={handleCopy}>
            {value}
        </span>
    )
}

/**
 * Converts a single line of text into a React node with IOC badges injected.
 */
function renderLineWithIOCs(text) {
    if (!text) return null
    const iocPattern = /(\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b|CVE-\d{4}-\d{4,7})/g
    const parts = text.split(iocPattern)
    if (parts.length <= 1) return text

    iocPattern.lastIndex = 0
    return parts.map((part, i) => {
        iocPattern.lastIndex = 0
        if (iocPattern.test(part)) return <IOCBadge key={i} value={part} />
        iocPattern.lastIndex = 0
        return <span key={i}>{part}</span>
    })
}

/**
 * Preprocess raw LLM markdown text so heading/bullet markers are always
 * on their own lines (LLMs often emit them inline without newlines).
 * Mirrors the Python _preprocess_markdown logic in report_generator.py.
 */
function preprocessMarkdown(text) {
    if (!text) return text
    // Normalize line endings + expand literal \n escape sequences
    let t = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n')
    if (t.includes('\\n')) t = t.replace(/\\n/g, '\n')

    // Insert newlines before ATX heading markers (##/###/etc.) that appear mid-line
    // Use non-lookbehind form for Safari compatibility
    t = t.replace(/([^\n]) {1,4}(#{1,4} )/g, '$1\n$2')
    t = t.replace(/([a-zA-Z0-9.!?,;:)]) *(#{1,4} )/g, '$1\n$2')

    // For each heading line that has body prose running on the same line,
    // split after the heading title (1-3 words) when a strong sentence-starter follows.
    const BODY_STARTERS = new Set([
        'the','a','an','this','these','that','those',
        'it','its','they','their','we','our',
        'is','are','was','were','has','have','had',
        'will','can','may','should','would','could',
        'provides','aims','shows','includes','contains','describes',
        'presents','indicates','suggests','reveals','demonstrates',
        'outlines','discusses','examines','identifies','highlights',
        'reports','details','summarizes','covers','analyzes',
        'however','therefore','thus','hence','nevertheless',
        'furthermore','additionally','moreover','consequently',
        'during','while','although','since','because','when',
        'multiple','several','various','numerous','many','some',
        'following','based','according','note','notably',
    ])
    const TITLE_CONTINUERS = new Set([
        'of','in','on','for','by','with','from','and','or','to','at',
    ])

    t = t.replace(/(#{1,4} )([^\n]+)/g, (_, hashes, rest) => {
        const words = rest.trim().split(/\s+/)
        if (words.length <= 4 || rest.length < 40) return hashes + rest
        const headingWords = []
        let bodyStart = -1
        for (let i = 0; i < words.length; i++) {
            const w = words[i].replace(/[^a-zA-Z]/g, '').toLowerCase()
            if (i > 0 && BODY_STARTERS.has(w)) { bodyStart = i; break }
            headingWords.push(words[i])
            if (i >= 2) {
                const remaining = words.slice(i + 1).join(' ')
                if (remaining.length > 60) {
                    const firstW = (words[i + 1] || '').replace(/[^a-zA-Z]/g, '').toLowerCase()
                    if (!TITLE_CONTINUERS.has(firstW)) { bodyStart = i + 1 }
                }
                break
            }
        }
        if (bodyStart > 0) {
            const heading = headingWords.join(' ')
            const body = words.slice(bodyStart).join(' ')
            if (body.length > 15) return `${hashes}${heading}\n${body}`
        }
        return hashes + rest
    })

    // Insert newlines before bullet markers after sentence-ending punctuation
    t = t.replace(/([.!?:])\s+([-*•] )/g, '$1\n$2')
    // Handle "- Item - Item" chains only after sentence-ending punctuation to avoid false positives
    t = t.replace(/([.!?]) +(- (?=[A-Z*`]))/g, '$1\n$2')

    // Convert long inline " - " separated lists into bullet lists
    // Only when: line not already a bullet/heading, has 4+ segments, each segment ≤ 70 chars
    t = t.replace(/^(?![-*•#\d>])(.+)$/gm, (line) => {
        // Skip short lines and lines with < 3 dashes
        if (line.length < 40 || !line.includes(' - ')) return line
        const segs = line.split(/ - (?=[A-Za-z("])/)
        if (segs.length >= 4 && segs.every(s => s.trim().length > 2 && s.trim().length <= 75)) {
            return segs.map(s => `- ${s.trim()}`).join('\n')
        }
        return line
    })

    // Collapse 3+ blank lines
    t = t.replace(/\n{3,}/g, '\n\n')
    return t
}

/**
 * Strip any residual raw markdown syntax characters from a plain-text line
 * that the block-level parser didn't consume (e.g. stray # or _ in prose).
 */
function stripResidualMarkdown(text) {
    return text
        // Remove leading # characters with space (heading markers in prose)
        .replace(/^#+\s+/, '')
        // Remove remaining # that appear mid-line (e.g. #tag or stray ##)
        .replace(/#+/g, '')
        // Remove standalone _ or __ that aren't wrapping content
        .replace(/(?<!\w)_{1,2}(?!\w)/g, '')
        .replace(/(?<=\s)_{1,2}(?=\s|$)/g, '')
}

/**
 * Clean, conversational message renderer.
 * - Renders markdown-like bold/italic inline (no raw ** or _ shown)
 * - Renders bullet/numbered lists (no raw - or * shown)
 * - Headings rendered as styled elements (no raw # shown)
 * - IOC badges only on clearly technical lines (IP, hash, CVE)
 * - Normal prose renders as plain readable paragraphs
 */
function ConversationalMessage({ content }) {
    if (!content) return null
    // Preprocess to fix inline heading/bullet markers before rendering
    const raw = preprocessMarkdown(String(content))

    // Split into blocks separated by blank lines
    const blocks = raw.split(/\n{2,}/)

    const renderInline = (text) => {
        // Strip any residual stray markdown chars first
        const cleaned = stripResidualMarkdown(text)
        // Bold: **text** or __text__
        const parts = cleaned.split(/(\*\*[^*]+\*\*|__[^_]+__|`[^`]+`|\*[^*]+\*|_[^_]+_|\[S\d+\])/)
        return parts.map((p, i) => {
            if (/^\*\*(.+)\*\*$/.test(p) || /^__(.+)__$/.test(p)) {
                const inner = p.replace(/^\*\*|\*\*$|^__|__$/g, '')
                return <strong key={i}>{renderLineWithIOCs(inner)}</strong>
            }
            if (/^`([^`]+)`$/.test(p)) {
                return <code key={i} className="inline-code">{p.slice(1, -1)}</code>
            }
            if (/^\[S\d+\]$/.test(p)) {
                return <span key={i} className="evidence-citation" title="Retrieved local document source">{p}</span>
            }
            if (/^\*([^*]+)\*$/.test(p) || /^_([^_]+)_$/.test(p)) {
                const inner = p.replace(/^\*|\*$|^_|_$/g, '')
                return <em key={i}>{inner}</em>
            }
            return <span key={i}>{renderLineWithIOCs(p)}</span>
        })
    }

    const rendered = []

    for (let bi = 0; bi < blocks.length; bi++) {
        const block = blocks[bi].trim()
        if (!block) continue

        // Code fence block: ```...```
        if (block.startsWith('```')) {
            const inner = block.replace(/^```[^\n]*\n?/, '').replace(/```$/, '').trim()
            rendered.push(
                <pre key={`code-${bi}`} className="answer-code-block">
                    <code>{inner}</code>
                </pre>
            )
            continue
        }

        const lines = block.split('\n')

        // Detect if entire block is a uniform list
        const isBulletList = lines.every(l => /^\s*[-*•]\s/.test(l.trim()) || !l.trim())
        const isNumberedList = lines.every(l => /^\s*\d+[.)]\s/.test(l.trim()) || !l.trim())

        if (isBulletList && lines.length > 1) {
            rendered.push(
                <ul key={`ul-${bi}`} className="answer-list">
                    {lines.filter(l => l.trim()).map((l, i) => (
                        <li key={i} className="answer-list-item">
                            {renderInline(l.replace(/^\s*[-*•]\s+/, ''))}
                        </li>
                    ))}
                </ul>
            )
            continue
        }

        if (isNumberedList && lines.length > 1) {
            rendered.push(
                <ol key={`ol-${bi}`} className="answer-list">
                    {lines.filter(l => l.trim()).map((l, i) => (
                        <li key={i} className="answer-list-item">
                            {renderInline(l.replace(/^\s*\d+[.)]\s+/, ''))}
                        </li>
                    ))}
                </ol>
            )
            continue
        }

        // Line-by-line rendering within the block
        const lineNodes = []
        for (let li = 0; li < lines.length; li++) {
            const line = lines[li]
            const trimmed = line.trim()
            if (!trimmed) continue

            // ATX heading: # ## ###  — strip the # and render as styled heading
            const headingMatch = trimmed.match(/^(#{1,4})\s+(.+)/)
            if (headingMatch) {
                const level = headingMatch[1].length
                const Tag = level <= 2 ? 'h3' : 'h4'
                lineNodes.push(
                    <Tag key={`h-${li}`} className={`answer-heading answer-h${level}`}>
                        {renderInline(headingMatch[2])}
                    </Tag>
                )
                continue
            }

            // Section marker: §Title§
            const sectionMatch = trimmed.match(/^§(.+?)§$/)
            if (sectionMatch) {
                lineNodes.push(
                    <div key={`sec-${li}`} className="answer-section-title">{sectionMatch[1]}</div>
                )
                continue
            }

            // Bullet list item (- * •)  — strip the marker, show as styled bullet
            if (/^\s*[-*•]\s/.test(line)) {
                lineNodes.push(
                    <div key={`b-${li}`} className="answer-bullet">
                        <span className="answer-item-content">{renderInline(trimmed.replace(/^[-*•]\s+/, ''))}</span>
                    </div>
                )
                continue
            }

            // Numbered list item
            if (/^\s*\d+[.)]\s/.test(line)) {
                const numMatch = trimmed.match(/^(\d+)[.)]\s+(.+)/)
                lineNodes.push(
                    <div key={`n-${li}`} className="answer-numbered">
                        <span className="answer-num-marker">{numMatch ? numMatch[1] + '.' : ''}</span>
                        <span className="answer-item-content">{renderInline(numMatch ? numMatch[2] : trimmed.replace(/^\d+[.)]\s+/, ''))}</span>
                    </div>
                )
                continue
            }

            // Normal prose
            lineNodes.push(
                <span key={`t-${li}`}>
                    {renderInline(trimmed)}
                    {li < lines.length - 1 ? ' ' : ''}
                </span>
            )
        }

        if (lineNodes.length) {
            // Uses a <div> (not <p>) because lineNodes may contain block-level
            // <div> items (bullets/numbered/section titles); a <div> inside a
            // <p> is invalid HTML and triggers React DOM-nesting warnings.
            rendered.push(
                <div key={`p-${bi}`} className="answer-prose">
                    {lineNodes}
                </div>
            )
        }
    }

    return <div className="agent-answer">{rendered}</div>
}

export default function ChatThread({ messages, isLoading, onSuggestion, streamingMessage = '', liveSteps = [], onPreviewReport, reportPaths = null }) {
    const bottomRef = useRef()
    const prevStreamLen = useRef(0)

    // Show a persistent report card when the session has a generated report but
    // the conversation doesn't already contain a live report message. This keeps
    // the report reachable (preview/download) after a page reload.
    const hasInlineReport = messages.some(m => (m.role === 'report' || m.type === 'report'))
    const showTrailingReport = !hasInlineReport && !streamingMessage &&
        reportPaths && (reportPaths.pdf_filename || reportPaths.docx_filename)

    useEffect(() => {
        // Fast scroll while streaming (no lag); smooth scroll for completed messages
        const isStreaming = streamingMessage.length > prevStreamLen.current
        prevStreamLen.current = streamingMessage.length
        bottomRef.current?.scrollIntoView({ behavior: isStreaming ? 'instant' : 'smooth' })
    }, [messages, isLoading, streamingMessage, liveSteps])

    if (messages.length === 0 && !isLoading) {
        return (
            <div className="chat-thread">
                <div className="empty-state">
                    <div className="hero-logo-wrap">
                        <Logo size="16vmax" style={{
                            filter: 'drop-shadow(0 0 32px rgba(255,255,255,0.18))'
                        }} />
                    </div>

                    <div className="hero-name-row">
                        <span className="hero-name">Cyrex</span>
                        <span className="hero-badge">AI</span>
                    </div>

                    <p className="hero-tagline">
                        Your local cybersecurity analyst. Upload evidence or ask anything — I'll investigate for you.
                    </p>

                    <div className="hero-divider" />

                    <div className="suggestion-chips">
                        {[
                            "What can you help me with?",
                            "Analyze my uploaded logs",
                            "Explain what an IOC is",
                            "What's a brute force attack?"
                        ].map(s => (
                            <button key={s} className="suggestion-chip" onClick={() => onSuggestion?.(s)}>{s}</button>
                        ))}
                    </div>
                </div>
            </div>
        )
    }

    return (
        <div className="chat-thread">
            <div className="thread-inner">
                {messages.map((msg, si) => {
                    if (msg.role === 'user') {
                        const isWhatsapp = msg?.metadata?.source === 'whatsapp'

                        const uploadMatch = String(msg.content || '').match(/^Evidence uploaded:\s*(.+)$/i)
                        if (uploadMatch) {
                            const fileName = uploadMatch[1].trim()
                            return (
                                <div key={si} className="message-row user">
                                    <div className="message-avatar user">U</div>
                                    <div className="message-bubble user file-upload-bubble">
                                        <EvidenceFileCard fileName={fileName} fileType="log" fileSize={0} />
                                    </div>
                                </div>
                            )
                        }

                        return (
                            <div key={si} className="message-row user">
                                <div className="message-avatar user">{isWhatsapp ? 'WA' : 'U'}</div>
                                <div className="message-bubble user">
                                    {isWhatsapp && <div className="message-source-chip">WhatsApp</div>}
                                    {msg.content}
                                </div>
                            </div>
                        )
                    }

                    if (msg.role === 'report' || msg.type === 'report') {
                        let parsedReport = null
                        try {
                            parsedReport = typeof msg.content === 'string' ? JSON.parse(msg.content) : msg.reportData || msg.content
                        } catch {
                            parsedReport = null
                        }
                        if (!parsedReport) return null
                        return (
                            <div key={si} style={{ marginLeft: 52, marginBottom: 12 }}>
                                <ReportDownloadCard reportData={parsedReport} onPreview={onPreviewReport} />
                            </div>
                        )
                    }

                    if (msg.role === 'doc_edit') {
                        return (
                            <div key={si} style={{ marginLeft: 52, marginBottom: 16 }}>
                                <div style={{
                                    background: 'linear-gradient(135deg, rgba(16, 185, 129, 0.12), rgba(5, 150, 105, 0.07))',
                                    border: '1px solid rgba(16, 185, 129, 0.3)',
                                    borderRadius: 12,
                                    padding: '14px 18px',
                                    display: 'flex',
                                    flexDirection: 'column',
                                    gap: 10,
                                }}>
                                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                                        <span style={{ fontSize: 18 }}>✅</span>
                                        <span style={{ fontWeight: 700, color: '#10b981', fontSize: 14 }}>Document Updated</span>
                                    </div>
                                    <p style={{ color: 'rgba(255,255,255,0.75)', fontSize: 13, margin: 0, lineHeight: 1.5 }}>
                                        {msg.content}
                                    </p>
                                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 4 }}>
                                        {msg.docx_filename && (
                                            <a
                                                href={`/api/report/${msg.docx_filename}`}
                                                download={msg.docx_filename}
                                                style={{
                                                    display: 'inline-flex', alignItems: 'center', gap: 6,
                                                    background: 'rgba(16,185,129,0.2)', border: '1px solid rgba(16,185,129,0.4)',
                                                    borderRadius: 8, padding: '6px 14px', color: '#10b981',
                                                    fontSize: 12, fontWeight: 600, textDecoration: 'none',
                                                    transition: 'background 0.2s',
                                                }}
                                            >
                                                📄 Download DOCX
                                            </a>
                                        )}
                                        {msg.pdf_filename && (
                                            <a
                                                href={`/api/report/${msg.pdf_filename}`}
                                                download={msg.pdf_filename}
                                                style={{
                                                    display: 'inline-flex', alignItems: 'center', gap: 6,
                                                    background: 'rgba(16,185,129,0.2)', border: '1px solid rgba(16,185,129,0.4)',
                                                    borderRadius: 8, padding: '6px 14px', color: '#10b981',
                                                    fontSize: 12, fontWeight: 600, textDecoration: 'none',
                                                    transition: 'background 0.2s',
                                                }}
                                            >
                                                📑 Download PDF
                                            </a>
                                        )}
                                    </div>
                                </div>
                            </div>
                        )
                    }

                    return (
                        <div key={si} className="message-row">
                            <div className="message-avatar agent">
                                <Logo size={18} />
                            </div>
                            <div className="message-bubble agent">
                                <ConversationalMessage content={msg.content} />
                            </div>
                        </div>
                    )
                })}

                {/* Agent step block — shown during streaming */}
                {liveSteps.length > 0 && (
                    <div className="message-row">
                        <div className="message-avatar agent">
                            <Logo size={18} />
                        </div>
                        <div className="step-block-wrap">
                            <AgentStepBlock steps={liveSteps} isLoading={isLoading} />
                        </div>
                    </div>
                )}

                {/* Streaming message — live AI typing with blinking cursor */}
                {streamingMessage && (
                    <div className="message-row">
                        <div className="message-avatar agent">
                            <Logo size={18} />
                        </div>
                        <div className="message-bubble agent streaming-bubble">
                            <ConversationalMessage content={streamingMessage} />
                            <span className="streaming-cursor" aria-hidden>▌</span>
                        </div>
                    </div>
                )}

                {/* Persistent report card — survives reloads (rendered from reportPaths state) */}
                {showTrailingReport && (
                    <div className="message-row">
                        <div className="message-avatar agent">
                            <Logo size={18} />
                        </div>
                        <div style={{ flex: 1, minWidth: 0 }}>
                            <ReportDownloadCard reportData={reportPaths} onPreview={onPreviewReport} />
                        </div>
                    </div>
                )}

                {isLoading && !streamingMessage && liveSteps.length === 0 && <TypingIndicator />}
                <div ref={bottomRef} />
            </div>
        </div>
    )
}
