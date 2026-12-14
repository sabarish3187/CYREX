import { api } from '../api/client'

function FileIcon() {
    return (
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path>
            <polyline points="14 2 14 8 20 8"></polyline>
            <line x1="8" y1="13" x2="16" y2="13"></line>
            <line x1="8" y1="17" x2="14" y2="17"></line>
        </svg>
    )
}

function DownloadIcon() {
    return (
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path>
            <polyline points="7 10 12 15 17 10"></polyline>
            <line x1="12" y1="15" x2="12" y2="3"></line>
        </svg>
    )
}

function EyeIcon() {
    return (
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z"></path>
            <circle cx="12" cy="12" r="3"></circle>
        </svg>
    )
}

export default function ReportDownloadCard({ reportData, onPreview }) {
    if (!reportData) return null

    const reportId = reportData.report_id || reportData.case_id || 'Unknown'
    const timestamp = String(reportData.timestamp || '').replace(/_/g, ' ').trim()
    const canPreview = Boolean(reportData.pdf_filename)

    return (
        <div className="report-card" role="region" aria-label="Generated Report">
            <div className="report-card-head">
                <div className="report-card-title-wrap">
                    <span className="report-card-illustration" aria-hidden="true"><FileIcon /></span>
                    <div>
                        <div className="report-card-title">Report Generated</div>
                        <div className="report-card-subtitle">{canPreview ? 'Preview or download.' : 'Download ready.'}</div>
                    </div>
                </div>
                <span className="report-card-badge">ID {reportId}</span>
            </div>

            <div className="report-card-meta">
                {timestamp ? `Generated ${timestamp}` : 'Generated in this session'}
            </div>

            <div className="report-download-btns">
                {canPreview && (
                    <button
                        type="button"
                        className="download-btn download-btn--primary"
                        onClick={() => onPreview?.(reportData)}
                    >
                        <EyeIcon />
                        <span>Preview</span>
                    </button>
                )}
                {reportData.pdf_filename && (
                    <a
                        href={api.reportUrl(reportData.pdf_filename)}
                        download={reportData.pdf_filename}
                        className="download-btn"
                    >
                        <DownloadIcon />
                        <span>PDF</span>
                    </a>
                )}
                {reportData.docx_filename && (
                    <a
                        href={api.reportUrl(reportData.docx_filename)}
                        download={reportData.docx_filename}
                        className="download-btn"
                    >
                        <DownloadIcon />
                        <span>DOCX</span>
                    </a>
                )}
            </div>
        </div>
    )
}
