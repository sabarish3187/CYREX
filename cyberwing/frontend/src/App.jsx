import { useState, useCallback, useEffect, useMemo, useRef } from 'react'
import './styles/global.css'
import Sidebar from './components/Sidebar'
import ChatThread from './components/ChatThread'
import ChatInput from './components/ChatInput'
import { api, connectSSE } from './api/client'
import Logo from './components/Logo'
import StartupScreen from './components/StartupScreen'
import ToolsHelpModal from './components/ToolsHelpModal'
import ReportPreviewPanel from './components/ReportPreviewPanel'
import ReviewPanel from './components/ReviewPanel'
import { toonDecode, toonEncode } from './utils/toon.js'

export default function App() {
    const [backendReady, setBackendReady] = useState(false)
    const [sessionId, setSessionId] = useState(() => localStorage.getItem('cw_sid'))
    const [messages, setMessages] = useState([])
    const [isLoading, setIsLoading] = useState(false)
    const [chatMode, setChatMode] = useState('agent')
    const [analysisStyle, setAnalysisStyle] = useState('quick')
    const liveStream = true
    const [liveSteps, setLiveSteps] = useState([])
    const [reportPaths, setReportPaths] = useState(null)
    const [sessionTitle, setSessionTitle] = useState('New Investigation')
    const [streamingMessage, setStreamingMessage] = useState('')
    const [sidebarWidth, setSidebarWidth] = useState(300)
    const [isDragging, setIsDragging] = useState(false)
    const [pendingSuggestion, setPendingSuggestion] = useState('')
    const [perFileData, setPerFileData] = useState([])
    const [focusedFileIndex, setFocusedFileIndex] = useState(0)
    const [previewReport, setPreviewReport] = useState(null)
    const [reviewRequest, setReviewRequest] = useState(null)

    const streamCloserRef = useRef(null)
    const activeStreamSessionRef = useRef(null)
    const sessionLoadTokenRef = useRef(0)
    const lastHistorySignatureRef = useRef('')
    const lastSessionPollRef = useRef(0)
    const liveStepsRef = useRef([])

    const closeActiveStream = useCallback(() => {
        if (streamCloserRef.current) {
            try { streamCloserRef.current() } catch { }
        }
        streamCloserRef.current = null
        activeStreamSessionRef.current = null
    }, [])

    const normalizeHistory = useCallback((history) => {
        if (!Array.isArray(history)) return []
        return history
            .filter(m => m && m.content !== undefined && m.content !== null)
            .map(m => ({
                role: m.role === 'assistant' ? 'agent' : m.role,
                content: typeof m.content === 'string' ? m.content : toonEncode(m.content),
                timestamp: m.timestamp,
                metadata: m.metadata || {},
            }))
    }, [])

    const historySignature = useCallback((history) => {
        if (!Array.isArray(history) || history.length === 0) return '0:none'
        const last = history[history.length - 1]
        return `${history.length}:${last?.timestamp || ''}:${String(last?.content || '').slice(0, 40)}`
    }, [])

    const appendMessage = useCallback((msg) => {
        setMessages(prev => {
            const next = [...prev, msg]
            lastHistorySignatureRef.current = historySignature(next)
            return next
        })
    }, [historySignature])

    const dashboardSteps = useMemo(() => {
        if (liveSteps.length > 0) return liveSteps

        for (let i = messages.length - 1; i >= 0; i -= 1) {
            const msg = messages[i]
            const stepsFromMetadata = Array.isArray(msg?.metadata?.steps) ? msg.metadata.steps : null
            if (stepsFromMetadata && stepsFromMetadata.length > 0) {
                return stepsFromMetadata
            }
            const traceSteps = Array.isArray(msg?.steps) ? msg.steps : null
            if (msg?.role === 'trace' && traceSteps && traceSteps.length > 0) {
                return traceSteps
            }
        }

        return []
    }, [liveSteps, messages])

    useEffect(() => {
        if (sessionId) localStorage.setItem('cw_sid', sessionId)
        else localStorage.removeItem('cw_sid')
    }, [sessionId])

    const handleSessionSelect = useCallback(async (sid) => {
        closeActiveStream()
        const token = ++sessionLoadTokenRef.current
        setIsLoading(true)
        try {
            const result = await api.session(sid)
            if (token !== sessionLoadTokenRef.current) return

            setSessionId(sid)
            setSessionTitle(result.title || 'New Investigation')
            const normalized = normalizeHistory(result.history)
            setMessages(normalized)
            lastHistorySignatureRef.current = historySignature(normalized)
            setReportPaths(result.report_paths || null)
            setLiveSteps([])
            liveStepsRef.current = []
            setStreamingMessage('')
        } catch (err) {
            appendMessage({ role: 'agent', content: `[Error] Failed to load session: ${err.message}` })
        } finally {
            if (token === sessionLoadTokenRef.current) setIsLoading(false)
        }
    }, [appendMessage, closeActiveStream, normalizeHistory, historySignature])

    useEffect(() => {
        if (sessionId && messages.length === 0) {
            handleSessionSelect(sessionId)
        }
    }, [])

    // On app open, jump to the latest WhatsApp-updated session so bridge messages are visible.
    useEffect(() => {
        let mounted = true
        const openLatestWhatsappSession = async () => {
            try {
                const res = await api.sessions()
                const latest = Array.isArray(res?.sessions) && res.sessions.length > 0 ? res.sessions[0] : null
                if (!latest) return
                if (latest.last_message_source !== 'whatsapp') return
                if (!mounted) return
                if (sessionId && sessionId === latest.id) return
                await handleSessionSelect(latest.id)
            } catch {
                // Ignore bootstrap sync errors.
            }
        }
        openLatestWhatsappSession()
        return () => { mounted = false }
    }, [])

    useEffect(() => {
        return () => closeActiveStream()
    }, [closeActiveStream])

    // Pull external updates (e.g., WhatsApp bridge) for current open session.
    useEffect(() => {
        if (!sessionId) return
        const interval = setInterval(async () => {
            if (document.hidden || isLoading || activeStreamSessionRef.current) return

            const now = Date.now()
            const shouldRefreshSessions = now - lastSessionPollRef.current >= 12000

            try {
                if (shouldRefreshSessions) {
                    lastSessionPollRef.current = now
                    const sessionsRes = await api.sessions()
                    const latest = Array.isArray(sessionsRes?.sessions) && sessionsRes.sessions.length > 0 ? sessionsRes.sessions[0] : null
                    if (latest && latest.id !== sessionId && latest.last_message_source === 'whatsapp') {
                        await handleSessionSelect(latest.id)
                        return
                    }
                }

                const result = await api.session(sessionId)
                const normalized = normalizeHistory(result.history)
                const sig = historySignature(normalized)
                if (sig !== lastHistorySignatureRef.current) {
                    setMessages(normalized)
                    lastHistorySignatureRef.current = sig
                }
                setSessionTitle(result.title || 'New Investigation')
                setReportPaths(result.report_paths || null)
            } catch {
                // Ignore polling errors.
            }
        }, 8000)
        return () => clearInterval(interval)
    }, [sessionId, isLoading, normalizeHistory, historySignature, handleSessionSelect])

    const handleFileUpload = useCallback(async (file, sidOverride = null) => {
        try {
            const targetSid = sidOverride || sessionId
            const result = await api.upload(file, targetSid)
            setSessionId(result.session_id)

            const serverPath = result.file?.path || 'unknown path'
            const fileType = result.file?.type || 'unknown'

            // The backend now adds a message to chat_history on upload, 
            // so we don't need to append a local one here; polling or the return 
            // result will provide the confirmation correctly.
            return result
        } catch (err) {
            appendMessage({ role: 'agent', content: `[Error] Upload failed: ${err.message}` })
            return null
        }
    }, [sessionId, appendMessage])

    const handleSend = useCallback(async (text, sidOverride = null, modelOverride = null, modeOverride = null) => {
        closeActiveStream()

        appendMessage({ role: 'user', content: text })
        if (!sessionTitle || sessionTitle === 'New Investigation') {
            const normalized = String(text || '').trim().replace(/\s+/g, ' ')
            if (normalized) setSessionTitle(normalized.slice(0, 60) + (normalized.length > 60 ? '...' : ''))
        }

        setIsLoading(true)
        setLiveSteps([])
        liveStepsRef.current = []
        setReportPaths(null)
        setReviewRequest(null)
        setStreamingMessage('')
        setPerFileData([])
        setFocusedFileIndex(0)

        const activeSid = sidOverride || sessionId

        try {
            const effectiveMode = modeOverride || chatMode
            const effectiveModel = modelOverride || 'qwen2.5'
            const result = await api.chat(text, activeSid, false, effectiveMode, liveStream, analysisStyle, 'ui', effectiveModel)
            setSessionId(result.session_id)
            setStreamingMessage('')

            if (result.stream_url) {
                activeStreamSessionRef.current = result.session_id
                const closeSSE = connectSSE(
                    result.session_id,
                    (step) => {
                        if (activeStreamSessionRef.current !== result.session_id) return
                        const shouldTrackLiveStep = ['act', 'observe', 'section_start', 'section_done'].includes(step.type)
                        if (shouldTrackLiveStep) {
                            liveStepsRef.current = [...liveStepsRef.current, step]
                            setLiveSteps(prev => [...prev, step])
                        }

                        if (step.type === 'final') {
                            const finalTrace = liveStepsRef.current
                            if (finalTrace.length > 0) {
                                appendMessage({ role: 'trace', steps: finalTrace })
                            }
                            liveStepsRef.current = []
                            setLiveSteps([])
                            setStreamingMessage('')
                            // doc_edit final messages carry file info — render as doc_edit card
                            if (step.docx_filename || step.pdf_filename) {
                                appendMessage({
                                    role: 'doc_edit',
                                    content: step.content,
                                    docx_filename: step.docx_filename,
                                    pdf_filename: step.pdf_filename,
                                })
                                setReportPaths({
                                    docx_filename: step.docx_filename,
                                    pdf_filename: step.pdf_filename,
                                })
                            } else {
                                appendMessage({ role: 'agent', content: step.content })
                            }
                        } else if (step.type === 'doc_edit') {
                            const finalTrace = liveStepsRef.current
                            if (finalTrace.length > 0) {
                                appendMessage({ role: 'trace', steps: finalTrace })
                            }
                            liveStepsRef.current = []
                            setLiveSteps([])
                            setStreamingMessage('')
                            appendMessage({
                                role: 'doc_edit',
                                content: step.content,
                                docx_filename: step.docx_filename,
                                pdf_filename: step.pdf_filename,
                            })
                            if (step.docx_filename || step.pdf_filename) {
                                setReportPaths({
                                    docx_filename: step.docx_filename,
                                    pdf_filename: step.pdf_filename,
                                })
                            }
                        } else if (step.type === 'section_start') {
                            setStreamingMessage(prev => prev + (prev ? '\n\n' : '') + `§${step.content}§\n`)
                        } else if (step.type === 'section_done') {
                            // Do nothing, let the stream accumulate into one document
                        } else if (step.type === 'stream_chunk') {
                            if (liveStream) setStreamingMessage(prev => prev + (step.content || ''))
                        } else if (step.type === 'report') {
                            appendMessage({ role: 'report', content: step.content })
                            try {
                                const reportData = typeof step.content === 'string'
                                    ? toonDecode(step.content)
                                    : step.content
                                if (reportData?.pdf_filename || reportData?.docx_filename) {
                                    setReportPaths(prev => ({
                                        ...(prev || {}),
                                        ...(reportData.pdf_filename ? { pdf_filename: reportData.pdf_filename } : {}),
                                        ...(reportData.docx_filename ? { docx_filename: reportData.docx_filename } : {}),
                                    }))
                                }
                            } catch {
                                // Ignore malformed report payloads and keep stream alive.
                            }
                        } else if (step.type === 'review_required') {
                            try {
                                const req = typeof step.content === 'string' ? toonDecode(step.content) : step.content
                                if (req && typeof req === 'object') setReviewRequest(req)
                            } catch {
                                // Malformed review payload — ignore, never break the stream.
                            }
                        } else if (step.type === 'error') {
                            const finalTrace = liveStepsRef.current
                            if (finalTrace.length > 0) {
                                appendMessage({ role: 'trace', steps: finalTrace })
                            }
                            liveStepsRef.current = []
                            setLiveSteps([])
                            setStreamingMessage('')
                            appendMessage({ role: 'agent', content: `[Error] ${step.content}` })
                        } else if (step.type === 'timeline') {
                            try {
                                liveStepsRef.current = [...liveStepsRef.current, { type: 'timeline', content: step.content }]
                                setLiveSteps(prev => [...prev, { type: 'timeline', content: step.content }])
                            } catch { /* ignore */ }
                        }

                        if (step.type === 'observe') {
                            const pdfMatch = step.content?.match(/PDF:\s*(\S+)/)
                            const docxMatch = step.content?.match(/DOCX:\s*(\S+)/)
                            if (pdfMatch || docxMatch) {
                                setReportPaths(prev => ({
                                    ...(prev || {}),
                                    ...(pdfMatch ? { pdf_filename: pdfMatch[1] } : {}),
                                    ...(docxMatch ? { docx_filename: docxMatch[1] } : {}),
                                }))
                            }
                            try {
                                const obs = JSON.parse(step.content || '{}')
                                if (Array.isArray(obs.per_file_summary) && obs.per_file_summary.length > 0) {
                                    setPerFileData(obs.per_file_summary)
                                    setFocusedFileIndex(0)
                                }
                            } catch { /* ignore */ }
                        }
                    },
                    () => {
                        if (activeStreamSessionRef.current === result.session_id) {
                            setIsLoading(false)
                            setStreamingMessage('')
                            liveStepsRef.current = []
                            setLiveSteps([])
                            activeStreamSessionRef.current = null
                            streamCloserRef.current = null
                        }
                    },
                    (err) => {
                        if (activeStreamSessionRef.current !== result.session_id) return
                        appendMessage({ role: 'agent', content: `Connection error: ${err}` })
                        setIsLoading(false)
                        setStreamingMessage('')
                        liveStepsRef.current = []
                        setLiveSteps([])
                        activeStreamSessionRef.current = null
                        streamCloserRef.current = null
                    }
                )
                streamCloserRef.current = closeSSE
            } else {
                appendMessage({ role: 'agent', content: result.response })
                setIsLoading(false)
            }
        } catch (err) {
            appendMessage({ role: 'agent', content: `[Error]: ${err.message}` })
            setIsLoading(false)
        }
    }, [sessionId, appendMessage, chatMode, liveStream, analysisStyle, closeActiveStream, sessionTitle])

    const handleNewSession = useCallback(() => {
        closeActiveStream()
        setSessionId(null)
        setSessionTitle('New Investigation')
        setMessages([])
        setIsLoading(false)
        setLiveSteps([])
        liveStepsRef.current = []
        setReportPaths(null)
        setReviewRequest(null)
        setStreamingMessage('')
    }, [closeActiveStream])

    const handleSuggestion = (text) => {
        setPendingSuggestion(text)
    }

    // --- Resizer Logic ---
    useEffect(() => {
        if (!isDragging) return

        document.body.classList.add('is-resizing')

        const handleMouseMove = (e) => {
            const newWidth = e.clientX
            if (newWidth >= 220 && newWidth <= Math.min(700, document.body.clientWidth * 0.55)) {
                setSidebarWidth(newWidth)
            }
        }

        const handleMouseUp = () => {
            setIsDragging(false)
            document.body.classList.remove('is-resizing')
        }

        document.addEventListener('mousemove', handleMouseMove, { passive: true })
        document.addEventListener('mouseup', handleMouseUp)

        return () => {
            document.removeEventListener('mousemove', handleMouseMove)
            document.removeEventListener('mouseup', handleMouseUp)
            document.body.classList.remove('is-resizing')
        }
    }, [isDragging])

    const handleMouseDown = (e) => {
        e.preventDefault()
        setIsDragging(true)
    }

    if (!backendReady) {
        return <StartupScreen onReady={() => setBackendReady(true)} />
    }

    return (
        <div className="app-layout" style={{ '--sidebar-width': `${sidebarWidth}px` }}>
            <Sidebar
                currentSessionId={sessionId}
                onNewSession={handleNewSession}
                onSessionSelect={handleSessionSelect}
                liveSteps={dashboardSteps}
                isLoading={isLoading}
                reportPaths={reportPaths}
                onSend={handleSend}
                sessionId={sessionId}
                chatMode={chatMode}
                isActiveSession={messages.length > 0 || liveSteps.length > 0}
                perFileData={perFileData}
                focusedFileIndex={focusedFileIndex}
                onFocusFile={setFocusedFileIndex}
                onPreviewReport={setPreviewReport}
            />

            <div className="resizer" onMouseDown={handleMouseDown}></div>

            <div className="main-content-wrapper">
                <div className="chat-main">
                    <div className="chat-header">
                        <Logo size={48} style={{ marginRight: 16 }} />
                        <div style={{ flex: 1, minWidth: 0 }}>
                            <div className="chat-header-title">{sessionId ? sessionTitle : 'New Investigation'}</div>
                            <div className="chat-header-subtitle">
                                Local AI Agent - Fully Offline
                            </div>
                        </div>
                        <ToolsHelpModal />
                    </div>

                    <ChatThread messages={messages} isLoading={isLoading} onSuggestion={handleSuggestion} streamingMessage={streamingMessage} liveSteps={liveSteps} onPreviewReport={setPreviewReport} reportPaths={reportPaths} />

                    {reviewRequest && (
                        <ReviewPanel
                            sessionId={sessionId}
                            request={reviewRequest}
                            onResolved={(res) => {
                                setReviewRequest(null)
                                if (res && !res.error && res.final) {
                                    appendMessage({ role: 'agent', content: res.final })
                                }
                            }}
                        />
                    )}

                    <ChatInput
                        onSend={handleSend}
                        onFileUpload={handleFileUpload}
                        disabled={isLoading}
                        chatMode={chatMode}
                        onChatModeChange={setChatMode}
                        sessionId={sessionId}
                        suggestion={pendingSuggestion}
                        onSuggestionConsumed={() => setPendingSuggestion('')}
                    />
                </div>
            </div>

            {previewReport && (
                <ReportPreviewPanel report={previewReport} onClose={() => setPreviewReport(null)} />
            )}
        </div>
    )
}
