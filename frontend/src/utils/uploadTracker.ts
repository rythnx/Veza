/**
 * Real-time Upload Progress Tracker
 *
 * Formats bytes, speeds, and estimated remaining times for uploads.
 */

export interface UploadProgressState {
  id?: string
  fileName: string
  fileSize: number
  loadedBytes: number
  totalBytes: number
  percentage: number
  speedBytesPerSec: number
  estimatedRemainingSec: number | null
  status: 'uploading' | 'processing' | 'completed' | 'failed'
  error?: string
  abortController?: AbortController
  retryFn?: () => void
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)))
  const val = bytes / Math.pow(1024, i)
  return `${i === 0 ? Math.round(val) : val < 10 ? val.toFixed(1) : Math.round(val)} ${units[i]}`
}

export function formatSpeed(bytesPerSec: number): string {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return ''
  return `${formatBytes(bytesPerSec)}/s`
}

export function formatEstimatedTime(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds) || seconds <= 0) return ''
  if (seconds < 60) return `~${seconds}s left`
  const mins = Math.floor(seconds / 60)
  const remSec = seconds % 60
  return `~${mins}m ${remSec}s left`
}
