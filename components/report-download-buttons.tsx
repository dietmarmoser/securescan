'use client'

import { useState } from 'react'
import { Download, Loader2 } from 'lucide-react'
import { toast } from 'sonner'

interface Props {
  scanId: string
}

export function ReportDownloadButtons({ scanId }: Props) {
  const [pdfLoading, setPdfLoading] = useState(false)
  const [htmlLoading, setHtmlLoading] = useState(false)

  async function downloadFile(url: string, fallbackName: string, setLoading: (v: boolean) => void) {
    setLoading(true)
    try {
      const res = await fetch(url, { cache: 'no-store' })
      if (!res.ok) {
        const txt = await res.text().catch(() => '')
        throw new Error(txt || `Fehler ${res.status}`)
      }
      const blob = await res.blob()
      const cd = res.headers.get('content-disposition') || ''
      const match = /filename="([^"]+)"/.exec(cd)
      const filename = match?.[1] ?? fallbackName
      const objUrl = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = objUrl
      a.download = filename
      document.body.appendChild(a)
      a.click()
      a.remove()
      setTimeout(() => URL.revokeObjectURL(objUrl), 5_000)
    } catch (err: any) {
      toast.error(err?.message ?? 'Download fehlgeschlagen')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="flex items-center gap-2 shrink-0">
      <button
        type="button"
        onClick={() => downloadFile(`/api/report/${scanId}?download=1`, `securescan-${scanId.slice(0, 8)}.html`, setHtmlLoading)}
        disabled={htmlLoading}
        className="inline-flex items-center gap-2 px-4 py-2.5 rounded-md bg-secondary text-secondary-foreground font-medium text-sm hover:bg-accent transition-colors disabled:opacity-60"
      >
        {htmlLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Download className="w-4 h-4" />}
        HTML
      </button>
      <button
        type="button"
        onClick={() => downloadFile(`/api/report/${scanId}/pdf?download=1`, `securescan-${scanId.slice(0, 8)}.pdf`, setPdfLoading)}
        disabled={pdfLoading}
        className="inline-flex items-center gap-2 px-4 py-2.5 rounded-md bg-primary text-primary-foreground font-medium text-sm hover:bg-primary/90 transition-colors disabled:opacity-60"
      >
        {pdfLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Download className="w-4 h-4" />}
        PDF
      </button>
    </div>
  )
}
