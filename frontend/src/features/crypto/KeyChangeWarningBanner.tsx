import React from 'react'
import { ShieldAlert, Check } from 'lucide-react'
import { Button } from '../../components/ui/Button'

export interface KeyChangeWarningBannerProps {
  contactName: string
  onVerifySafetyNumber: () => void
  onAcceptKeyChange: () => void
}

export const KeyChangeWarningBanner: React.FC<KeyChangeWarningBannerProps> = ({
  contactName,
  onVerifySafetyNumber,
  onAcceptKeyChange,
}) => {
  return (
    <div
      role="alert"
      className="w-full p-3.5 bg-amber-950/40 border-b border-amber-800/40 text-amber-200 flex flex-col md:flex-row items-start md:items-center justify-between gap-3 px-4 md:px-6 animate-fadeIn"
    >
      <div className="flex items-start gap-3">
        <ShieldAlert size={20} className="text-amber-400 shrink-0 mt-0.5" />
        <div className="flex flex-col">
          <span className="text-xs font-semibold text-amber-300">
            Security Warning: {contactName}'s Encryption Identity Changed
          </span>
          <span className="text-[11px] text-amber-200/80 leading-relaxed">
            This contact may have reinstalled VEZA, added a new device, or someone could be intercepting messages.
            Verify their safety number or accept the new identity to resume chatting safely.
          </span>
        </div>
      </div>

      <div className="flex items-center gap-2 shrink-0 self-end md:self-auto">
        <Button
          variant="secondary"
          onClick={onVerifySafetyNumber}
          className="text-xs py-1.5 px-3 h-auto text-amber-200 border-amber-700/50 hover:bg-amber-900/30"
        >
          Verify Safety Number
        </Button>
        <Button
          variant="primary"
          onClick={onAcceptKeyChange}
          className="text-xs py-1.5 px-3 h-auto bg-amber-600 hover:bg-amber-500 text-stone-950"
        >
          <Check size={14} className="mr-1" />
          Accept Identity
        </Button>
      </div>
    </div>
  )
}
