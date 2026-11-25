import { StrictMode } from "react"
import { createRoot } from "react-dom/client"
import "./index.css"
import App from "./App.tsx"
import { DialogProvider } from "@/components/confirm"
import { TooltipProvider } from "@/components/ui/tooltip"

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <TooltipProvider delayDuration={300}>
      <DialogProvider>
        <App />
      </DialogProvider>
    </TooltipProvider>
  </StrictMode>,
)
