import { useEffect } from 'react'
import { api } from '../api/client'

function Icon({ path, size = 16 }) {
    return (
        <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
            strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            {path}
        </svg>
    )
}

const IconClose = <Icon path={<><line x1="18" y1="6" x2="6" y2="18" /><line x1="6" y1="6" x2="18" y2="18" /></>} />
const IconDownload = <Icon path={<><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" /><polyline points="7 10 12 15 17 10" /><line x1="12" y1="15" x2="12" y2="3" /></>} />
const IconExternal = <Icon path={<><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" /><polyline points="15 3 21 3 21 9" /><line x1="10" y1="14" x2="21" y2="3" /></>} />

/**
 * Claude-style slide-in preview panel for a generated report.
 * PDFs render inline in an <iframe>; DOCX/other formats are download-only
 * (browsers can't render them inline) and show a friendly fallback.
 */
export default function ReportPreviewPanel({ report, onClose }) {
    // Close on Escape.
    useEffect(() => {
        if (!report) return
        const onKey = (e) => { if (e.key === 'Escape') onClose?.() }
        window.addEventListener('keydown', onKey)
        return () => window.removeEventListener('keydown', onKey)
    }, [report, onClose])

    if (!report) return null

    const pdf = report.pdf_filename
    const docx = report.docx_filename
    const reportId = report.report_id || report.case_id || 'Report'
    const previewUrl = pdf ? api.reportPreviewUrl(pdf) : null

    return (
        <div className="report-preview-overlay" onClick={onClose}>
            <aside
                className="report-preview-panel"
                role="dialog"
                aria-label="Report preview"
                onClick={(e) => e.stopPropagation()}
            >
                <header className="report-preview-head">
                    <div className="report-preview-titlewrap">
                        <span className="report-preview-dot" aria-hidden="true" />
                        <div className="report-preview-titles">
                            <div className="report-preview-title">Forensic Report</div>
                            <div className="report-preview-sub">{reportId}</div>
                        </div>
                    </div>
                    <div className="report-preview-actions">
                        {pdf && (
                            <a className="rpp-action" href={api.reportPreviewUrl(pdf)} target="_blank"
                                rel="noreferrer" title="Open in new tab">
                                {IconExternal}
                            </a>
                        )}
                        {pdf && (
                            <a className="rpp-action" href={api.reportUrl(pdf)} download={pdf} title="Download PDF">
                                {IconDownload}<span className="rpp-action-label">PDF</span>
                            </a>
                        )}
                        {docx && (
                            <a className="rpp-action" href={api.reportUrl(docx)} download={docx} title="Download DOCX">
                                {IconDownload}<span className="rpp-action-label">DOCX</span>
                            </a>
                        )}
                        <button className="rpp-action rpp-close" onClick={onClose} title="Close preview" aria-label="Close">
                            {IconClose}
                        </button>
                    </div>
                </header>

                <div className="report-preview-body">
                    {previewUrl ? (
                        // <object> renders the PDF inline where supported and shows the
                        // fallback children where it isn't (some sandboxed browsers) —
                        // so the preview never dead-ends.
                        <object
                            key={previewUrl}
                            className="report-preview-frame"
                            data={previewUrl}
                            type="application/pdf"
                            aria-label="Report PDF preview"
                        >
                            <div className="report-preview-empty">
                                <p>Your browser can’t display this PDF inline.</p>
                                <div style={{ display: 'flex', gap: 10 }}>
                                    <a className="rpp-action rpp-primary" href={previewUrl} target="_blank" rel="noreferrer">
                                        {IconExternal}<span>Open in new tab</span>
                                    </a>
                                    <a className="rpp-action rpp-primary" href={api.reportUrl(pdf)} download={pdf}>
                                        {IconDownload}<span>Download PDF</span>
                                    </a>
                                </div>
                            </div>
                        </object>
                    ) : (
                        <div className="report-preview-empty">
                            <p>This report format can’t be previewed inline.</p>
                            {docx && (
                                <a className="rpp-action rpp-primary" href={api.reportUrl(docx)} download={docx}>
                                    {IconDownload}<span>Download DOCX</span>
                                </a>
                            )}
                        </div>
                    )}
                </div>
            </aside>
        </div>
    )
}
