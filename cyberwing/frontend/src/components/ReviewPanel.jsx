import { useState } from 'react'
import { api } from '../api/client'

/**
 * Human-in-the-loop approval prompt (D14) — modeled on Codex's approval flow.
 * When the agent escalates (grounding failure / adversarial content / legal artifact),
 * the officer resolves it: approve (accept as-is), revise (safe/stripped version),
 * or reject (withhold the narrative).
 */
export default function ReviewPanel({ sessionId, request, onResolved }) {
    const [busy, setBusy] = useState('')
    const [note, setNote] = useState('')
    if (!request) return null

    const flagged = request.flagged_claims || []

    const decide = async (choice) => {
        if (busy) return
        setBusy(choice)
        try {
            const res = await api.submitReview(sessionId, choice, 'officer', note)
            onResolved?.(res)
        } catch (e) {
            onResolved?.({ error: String(e.message || e) })
        } finally {
            setBusy('')
        }
    }

    return (
        <div className="review-panel" role="dialog" aria-label="Human review required">
            <div className="review-head">
                <span className="review-badge">HUMAN REVIEW REQUIRED</span>
                <span className={`review-sev sev-${(request.severity || 'HIGH').toLowerCase()}`}>{request.severity || 'HIGH'}</span>
            </div>
            <div className="review-reason">{request.reason}</div>

            {flagged.length > 0 && (
                <ul className="review-claims">
                    {flagged.map((c, i) => <li key={i}>{c}</li>)}
                </ul>
            )}

            <div className="review-scope">{request.scope_note}</div>

            <textarea
                className="review-note"
                placeholder="Optional reviewer note (recorded in the case)…"
                value={note}
                onChange={(e) => setNote(e.target.value)}
                rows={2}
            />

            <div className="review-actions">
                <button className="rv-btn rv-approve" disabled={!!busy} onClick={() => decide('approve')}>
                    {busy === 'approve' ? '…' : 'Approve as-is'}
                </button>
                <button className="rv-btn rv-revise" disabled={!!busy} onClick={() => decide('revise')}>
                    {busy === 'revise' ? '…' : 'Revise (strip unverified)'}
                </button>
                <button className="rv-btn rv-reject" disabled={!!busy} onClick={() => decide('reject')}>
                    {busy === 'reject' ? '…' : 'Reject narrative'}
                </button>
            </div>
        </div>
    )
}
