import React, { useState, useRef, useEffect } from 'react'
import { ChevronDown, Check } from 'lucide-react'

export interface SelectOption {
  value: string
  label: string
}

export interface CustomSelectProps {
  value: string
  options: SelectOption[]
  onChange: (value: string) => void
  className?: string
  ariaLabel?: string
  disabled?: boolean
}

export const CustomSelect: React.FC<CustomSelectProps> = ({
  value,
  options,
  onChange,
  className = '',
  ariaLabel,
  disabled = false,
}) => {
  const [isOpen, setIsOpen] = useState(false)
  const containerRef = useRef<HTMLDivElement>(null)

  const selectedOption = options.find((opt) => opt.value === value) || options[0]

  useEffect(() => {
    const handleOutsideClick = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setIsOpen(false)
      }
    }

    const handleKeyDown = (event: KeyboardEvent) => {
      if (!isOpen) return
      if (event.key === 'Escape') {
        setIsOpen(false)
      }
    }

    if (isOpen) {
      document.addEventListener('mousedown', handleOutsideClick)
      document.addEventListener('keydown', handleKeyDown)
    }

    return () => {
      document.removeEventListener('mousedown', handleOutsideClick)
      document.removeEventListener('keydown', handleKeyDown)
    }
  }, [isOpen])

  return (
    <div ref={containerRef} className={`relative inline-block text-left ${className}`}>
      <button
        type="button"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={isOpen}
        aria-label={ariaLabel || selectedOption?.label}
        onClick={() => !disabled && setIsOpen((prev) => !prev)}
        className="inline-flex items-center justify-between gap-2 px-3 py-1.5 rounded-xl bg-[rgba(30,28,26,0.85)] hover:bg-[rgba(42,39,36,0.95)] border border-[rgba(200,184,154,0.18)] hover:border-[rgba(200,184,154,0.35)] text-xs font-medium text-[#F2EFE8] transition-all shadow-sm focus:outline-none focus:border-[#C8B89A] disabled:opacity-50 disabled:cursor-not-allowed select-none min-w-[110px]"
      >
        <span className="truncate">{selectedOption?.label || value}</span>
        <ChevronDown
          size={14}
          className={`text-[#DEC9B2] transition-transform duration-200 shrink-0 ${
            isOpen ? 'rotate-180' : 'rotate-0'
          }`}
        />
      </button>

      {isOpen && (
        <div
          role="listbox"
          tabIndex={-1}
          className="absolute right-0 mt-1.5 min-w-[140px] w-full max-w-[200px] rounded-xl bg-[rgba(22,20,18,0.96)] backdrop-blur-2xl border border-[rgba(200,184,154,0.22)] shadow-[0_12px_36px_rgba(0,0,0,0.65)] py-1 z-50 overflow-hidden select-none animate-in fade-in zoom-in-95 duration-100"
        >
          {options.map((option) => {
            const isSelected = option.value === value
            return (
              <button
                key={option.value}
                type="button"
                role="option"
                aria-selected={isSelected}
                onClick={() => {
                  onChange(option.value)
                  setIsOpen(false)
                }}
                className={`w-full flex items-center justify-between px-3 py-2 text-xs text-left transition-colors ${
                  isSelected
                    ? 'bg-[rgba(200,184,154,0.16)] text-[#F2EFE8] font-semibold'
                    : 'text-[#B0ACA3] hover:text-[#F2EFE8] hover:bg-[rgba(200,184,154,0.08)]'
                }`}
              >
                <span className="truncate">{option.label}</span>
                {isSelected && <Check size={13} className="text-[#DEC9B2] shrink-0 ml-2" />}
              </button>
            )
          })}
        </div>
      )}
    </div>
  )
}
