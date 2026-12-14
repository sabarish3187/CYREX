/**
 * Rich evidence file card shown when files are uploaded.
 * Shows filename, type label, size — clean minimal style.
 * No emojis, just clean text with type-color coding.
 */

const TYPE_META = {
    log: { label: 'LOG', color: 'var(--amber-1)' },
    pdf: { label: 'PDF', color: 'var(--blue-1)' },
    pcap: { label: 'PCAP', color: 'var(--green-1)' },
    csv: { label: 'CSV', color: 'var(--text-2)' },
    image: { label: 'IMG', color: 'var(--amber-1)' },
    unknown: { label: 'FILE', color: 'var(--text-3)' },
}

function formatSize(bytes) {
    if (!bytes || bytes < 1) return ''
    if (bytes < 1024) return `${bytes} B`
    if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`
    return `${(bytes / 1048576).toFixed(1)} MB`
}

export default function EvidenceFileCard({ fileName, fileType, fileSize }) {
    const meta = TYPE_META[fileType] || TYPE_META.unknown

    return (
        <div className="evidence-card">
            <div className="evidence-card-type" style={{ color: meta.color, borderColor: meta.color }}>
                {meta.label}
            </div>
            <div className="evidence-card-info">
                <div className="evidence-card-name">{fileName}</div>
                {fileSize > 0 && (
                    <div className="evidence-card-size">{formatSize(fileSize)}</div>
                )}
            </div>
            <div className="evidence-card-status">uploaded</div>
        </div>
    )
}
