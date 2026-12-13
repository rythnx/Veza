/**
 * VEZA Voice Message Recording Utility
 * Handles cross-browser microphone capture, duration tracking,
 * and audio waveform amplitude extraction.
 */

export interface RecordedVoiceResult {
  blob: Blob
  duration: number // in seconds
  waveform: number[] // normalized 0.1 to 1.0 (25-30 bars)
  mimeType: string
}

export class VoiceRecorder {
  private mediaRecorder: MediaRecorder | null = null
  private audioStream: MediaStream | null = null
  private audioChunks: Blob[] = []
  private audioContext: AudioContext | null = null
  private analyser: AnalyserNode | null = null
  private animationFrameId: number | null = null
  private startTime: number = 0
  private timerInterval: number | null = null
  private isRecording: boolean = false
  private isCancelled: boolean = false
  private selectedMimeType: string = 'audio/webm'

  public onTimeUpdate?: (seconds: number) => void
  public onLevelUpdate?: (level: number) => void

  public static isSupported(): boolean {
    return (
      typeof window !== 'undefined' &&
      typeof navigator !== 'undefined' &&
      !!navigator.mediaDevices &&
      !!navigator.mediaDevices.getUserMedia &&
      typeof window.MediaRecorder !== 'undefined'
    )
  }

  public async start(): Promise<void> {
    if (!VoiceRecorder.isSupported()) {
      throw new Error('Microphone recording is not supported on this device/browser')
    }

    this.audioChunks = []
    this.isCancelled = false

    const stream = await navigator.mediaDevices.getUserMedia({
      audio: {
        echoCancellation: true,
        noiseSuppression: true,
        autoGainControl: true,
      },
    })
    this.audioStream = stream

    // Determine supported mime type
    const mimeCandidates = [
      'audio/webm;codecs=opus',
      'audio/webm',
      'audio/ogg;codecs=opus',
      'audio/mp4',
    ]
    this.selectedMimeType = mimeCandidates.find((m) => MediaRecorder.isTypeSupported(m)) || 'audio/webm'

    this.mediaRecorder = new MediaRecorder(stream, { mimeType: this.selectedMimeType })
    this.mediaRecorder.ondataavailable = (e) => {
      if (e.data && e.data.size > 0) {
        this.audioChunks.push(e.data)
      }
    }

    // Set up Web Audio Analyser for live visual feedback
    try {
      const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext
      if (AudioCtx) {
        this.audioContext = new AudioCtx()
        const source = this.audioContext.createMediaStreamSource(stream)
        this.analyser = this.audioContext.createAnalyser()
        this.analyser.fftSize = 64
        source.connect(this.analyser)

        const dataArray = new Uint8Array(this.analyser.frequencyBinCount)
        const checkLevel = () => {
          if (!this.isRecording || !this.analyser) return
          this.analyser.getByteFrequencyData(dataArray)
          let sum = 0
          for (let i = 0; i < dataArray.length; i++) {
            sum += dataArray[i]
          }
          const avg = sum / dataArray.length
          const normalized = Math.min(1, Math.max(0.05, avg / 128))
          if (this.onLevelUpdate) {
            this.onLevelUpdate(normalized)
          }
          this.animationFrameId = requestAnimationFrame(checkLevel)
        }
        checkLevel()
      }
    } catch (e) {
      console.warn('Live audio analyzer could not be initialized:', e)
    }

    this.mediaRecorder.start(200) // 200ms timeslices
    this.isRecording = true
    this.startTime = Date.now()

    this.timerInterval = window.setInterval(() => {
      const elapsedSeconds = Math.floor((Date.now() - this.startTime) / 1000)
      if (this.onTimeUpdate) {
        this.onTimeUpdate(elapsedSeconds)
      }
    }, 250)
  }

  public async stop(): Promise<RecordedVoiceResult> {
    if (!this.mediaRecorder || !this.isRecording) {
      throw new Error('No active voice recording to stop')
    }

    const duration = Math.max(1, Math.round((Date.now() - this.startTime) / 1000))

    return new Promise((resolve, reject) => {
      const mr = this.mediaRecorder!
      mr.onstop = async () => {
        this.cleanup()
        if (this.isCancelled) {
          reject(new Error('Voice recording cancelled'))
          return
        }

        const audioBlob = new Blob(this.audioChunks, { type: this.selectedMimeType })
        const waveform = await this.extractWaveform(audioBlob, 28)

        resolve({
          blob: audioBlob,
          duration,
          waveform,
          mimeType: this.selectedMimeType,
        })
      }

      mr.stop()
    })
  }

  public cancel(): void {
    this.isCancelled = true
    if (this.mediaRecorder && this.isRecording) {
      try {
        this.mediaRecorder.stop()
      } catch {
        // ignore
      }
    }
    this.cleanup()
  }

  private cleanup(): void {
    this.isRecording = false
    if (this.timerInterval) {
      clearInterval(this.timerInterval)
      this.timerInterval = null
    }
    if (this.animationFrameId) {
      cancelAnimationFrame(this.animationFrameId)
      this.animationFrameId = null
    }
    if (this.audioStream) {
      this.audioStream.getTracks().forEach((track) => track.stop())
      this.audioStream = null
    }
    if (this.audioContext && this.audioContext.state !== 'closed') {
      try {
        Promise.resolve(this.audioContext.close()).catch(() => {})
      } catch {
        // ignore
      }
      this.audioContext = null
    }
  }

  private async extractWaveform(blob: Blob, bars: number = 28): Promise<number[]> {
    try {
      const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext
      if (!AudioCtx) {
        return this.generateFallbackWaveform(bars)
      }

      const audioCtx = new AudioCtx()
      try {
        const arrayBuffer = await blob.arrayBuffer()
        const audioBuffer = await audioCtx.decodeAudioData(arrayBuffer)
        const rawData = audioBuffer.getChannelData(0)
        const blockSize = Math.floor(rawData.length / bars)
        const waveform: number[] = []

        for (let i = 0; i < bars; i++) {
          let sum = 0
          const start = i * blockSize
          for (let j = 0; j < blockSize; j++) {
            sum += Math.abs(rawData[start + j] || 0)
          }
          const avg = sum / blockSize
          // Scale to 0.15 - 1.0
          const normalized = Math.min(1.0, Math.max(0.15, avg * 5.0))
          waveform.push(Number(normalized.toFixed(2)))
        }

        return waveform
      } finally {
        await audioCtx.close().catch(() => {})
      }
    } catch {
      return this.generateFallbackWaveform(bars)
    }
  }

  private generateFallbackWaveform(bars: number): number[] {
    const fallback: number[] = []
    for (let i = 0; i < bars; i++) {
      // Gentle pseudo-random natural sound curve
      const height = 0.2 + 0.6 * Math.abs(Math.sin((i / bars) * Math.PI * 2.5) * Math.cos(i * 0.4))
      fallback.push(Number(height.toFixed(2)))
    }
    return fallback
  }
}
