import React, { useState } from 'react'
import { ShieldAlert, Check } from 'lucide-react'
import { Dialog } from '../../components/ui/Dialog'
import { Button } from '../../components/ui/Button'
import { discoverService } from '../../services/discover/discoverService'

export interface ReportModalProps {
  isOpen: boolean
  targetUserId?: string
  conversationId?: string
  targetName?: string
  onClose: () => void
  onNotice?: (msg: string) => void
}

const REPORT_REASONS = [
  'Spam or unsolicited advertising',
  'Harassment or hate speech',
  'Impersonation or fraudulent identity',
  'Inappropriate or illegal content',
  'Compromised account or security concern',
  'Other violation',
]

export const ReportModal: React.FC<ReportModalProps> = ({
  isOpen,
  targetUserId,
  conversationId,
  targetName = 'this account or community',
  onClose,
  onNotice,
}) => {
  const [reason, setReason] = useState(REPORT_REASONS[0])
  const [details, setDetails] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setSubmitting(true)
    try {
      await discoverService.report({
        targetUserId,
        conversationId,
        reason,
        details: details.trim(),
      })
      onNotice?.('Report submitted. Thank you for protecting the VEZA community.')
      onClose()
    } catch (err: unknown) {
      console.error('Report submission failed:', err)
      setError(err instanceof Error ? err.message : 'Failed to submit report.')
    } finally {
      setSubmitting(false)
    }
  }

  if (!isOpen) return null

  return (
    <Dialog
      isOpen={isOpen}
      title="Submit Safety Report"
      onClose={onClose}
      maxWidth={480}
    >
      <form onSubmit={handleSubmit} className="flex flex-col gap-4 py-1">
        <div className="flex flex-col items-center text-center gap-2">
          <div className="w-12 h-12 rounded-2xl bg-amber-950/30 border border-amber-800/40 flex items-center justify-center text-amber-300">
            <ShieldAlert size={24} />
          </div>
          <div className="flex flex-col gap-1">
            <h3 className="text-sm font-semibold text-[#F2EFE8]">
              Report {targetName}
            </h3>
            <p className="text-xs text-[#827E76] leading-relaxed max-w-sm">
              Reports are reviewed with highest priority. Your identity remains strictly confidential.
            </p>
          </div>
        </div>

        <div className="flex flex-col gap-1.5">
          <span id="report-reason-label" className="text-xs font-medium text-[#DEC9B2]">Reason for Report</span>
          <div className="flex flex-col gap-1.5" role="radiogroup" aria-labelledby="report-reason-label">
            {REPORT_REASONS.map((r) => (
              <button
                key={r}
                type="button"
                role="radio"
                aria-checked={reason === r}
                onClick={() => setReason(r)}
                className={`w-full flex items-center justify-between p-2.5 rounded-xl border cursor-pointer text-xs text-left transition-colors ${
                  reason === r
                    ? 'bg-[#C8B89A]/15 border-[#C8B89A]/40 text-[#F2EFE8]'
                    : 'bg-[rgba(26,22,18,0.5)] border-[rgba(200,184,154,0.12)] text-[#C8B89A] hover:bg-[rgba(200,184,154,0.06)]'
                }`}
              >
                <span>{r}</span>
                {reason === r && <Check size={14} className="text-[#C8B89A]" />}
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-col gap-1">
          <label className="text-xs font-medium text-[#DEC9B2]">Additional Context (Optional)</label>
          <textarea
            value={details}
            onChange={(e) => setDetails(e.target.value)}
            placeholder="Provide any details to help verify this report..."
            rows={3}
            className="w-full p-2.5 rounded-xl bg-[rgba(24,22,19,0.7)] border border-[rgba(200,184,154,0.16)] text-xs text-[#F2EFE8] focus:border-[#C8B89A] focus:outline-none resize-none"
          />
        </div>

        {error && (
          <div className="p-3 rounded-xl bg-red-950/40 border border-red-800/40 text-xs text-red-300">
            {error}
          </div>
        )}

        <div className="flex justify-end gap-2.5 mt-2">
          <Button type="button" variant="secondary" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" disabled={submitting}>
            {submitting ? 'Submitting...' : 'Submit Report'}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}
