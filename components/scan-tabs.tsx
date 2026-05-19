'use client'

import { Tabs, TabsList, TabsTrigger, TabsContent } from '@/components/ui/tabs'
import { ScannerForm } from '@/components/scanner-form'
import { CodeScannerForm } from '@/components/code-scanner-form'
import { ApiScannerForm } from '@/components/api-scanner-form'
import { Globe, FileCode, Network } from 'lucide-react'

export function ScanTabs() {
  return (
    <div id="scanner" className="scroll-mt-6">
      <Tabs defaultValue="url" className="w-full">
        <TabsList className="grid w-full grid-cols-3 max-w-2xl mb-5 h-11">
          <TabsTrigger value="url" className="gap-2 text-sm">
            <Globe className="w-4 h-4" />
            URL-Scan
          </TabsTrigger>
          <TabsTrigger value="code" className="gap-2 text-sm">
            <FileCode className="w-4 h-4" />
            Code-Analyse
          </TabsTrigger>
          <TabsTrigger value="api" className="gap-2 text-sm">
            <Network className="w-4 h-4" />
            API-Scan
          </TabsTrigger>
        </TabsList>
        <TabsContent value="url" className="mt-0">
          <ScannerForm />
        </TabsContent>
        <TabsContent value="code" className="mt-0">
          <CodeScannerForm />
        </TabsContent>
        <TabsContent value="api" className="mt-0">
          <ApiScannerForm />
        </TabsContent>
      </Tabs>
    </div>
  )
}
