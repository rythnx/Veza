import React from 'react'

interface VerifiedBadgeProps {
  size?: number
  className?: string
}

export const VerifiedBadge: React.FC<VerifiedBadgeProps> = ({ size = 15, className = '' }) => {
  return (
    <span
      className={`inline-flex items-center justify-center align-middle text-[#C8B89A] ${className}`}
      title="Verified Cryptographic Identity"
      aria-label="Verified"
    >
      <svg
        width={size}
        height={size}
        viewBox="0 0 24 24"
        fill="currentColor"
        xmlns="http://www.w3.org/2000/svg"
      >
        <path d="M12 2L15.09 5.26L19.5 5.92L19.95 10.38L23 13.5L19.95 16.62L19.5 21.08L15.09 21.74L12 25L8.91 21.74L4.5 21.08L4.05 16.62L1 13.5L4.05 10.38L4.5 5.92L8.91 5.26L12 2Z" fill="#C8B89A" />
        <path d="M9 12.5L11.5 15L16 10.5" stroke="#141311" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" fill="none" />
      </svg>
    </span>
  )
}
