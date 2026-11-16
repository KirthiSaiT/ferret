import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'
import { PrefsProvider } from '@/lib/prefs'
import { TooltipProvider } from '@/components/ui/tooltip'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <PrefsProvider>
      <TooltipProvider>
        <App />
      </TooltipProvider>
    </PrefsProvider>
  </StrictMode>,
)
