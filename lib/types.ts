export type Severity = 'KRITISCH' | 'HOCH' | 'MITTEL' | 'NIEDRIG' | 'INFO'

export type ScanType = 'URL_SCAN' | 'CODE_SCAN' | 'API_SCAN'

export interface Finding {
  id: string
  title: string
  severity: Severity
  owaspCategory: string
  affectedUrl: string
  affectedParameter?: string | null
  description: string
  proofOfConcept: string
  remediation: string
  remediationCode?: string | null
  evidence?: string | null
  // Code-Scan-spezifisch
  filePath?: string | null
  lineNumber?: number | null
  codeSnippet?: string | null
  language?: string | null
}

export interface TestSummary {
  name: string
  status: 'completed' | 'partial' | 'skipped' | 'error'
  description: string
  findingsCount: number
  durationMs?: number
}

export interface ScanResultData {
  id?: string
  scanType?: ScanType
  url: string
  createdAt?: string
  durationMs: number
  totalScore: number
  totalFindings: number
  severityCounts: Record<Severity, number>
  findings: Finding[]
  testSummary: TestSummary[]
  filesScanned?: number
  linesScanned?: number
  language?: string | null
}

export const SEVERITY_ORDER: Severity[] = ['KRITISCH', 'HOCH', 'MITTEL', 'NIEDRIG', 'INFO']

export const SEVERITY_WEIGHT: Record<Severity, number> = {
  KRITISCH: 25,
  HOCH: 15,
  MITTEL: 8,
  NIEDRIG: 3,
  INFO: 0,
}

export const SEVERITY_LABELS: Record<Severity, string> = {
  KRITISCH: 'Kritisch',
  HOCH: 'Hoch',
  MITTEL: 'Mittel',
  NIEDRIG: 'Niedrig',
  INFO: 'Info',
}

export const SCAN_TYPE_LABELS: Record<ScanType, string> = {
  URL_SCAN: 'URL/Website-Scan',
  CODE_SCAN: 'Code-Analyse',
  API_SCAN: 'API-Endpoint-Scan',
}
