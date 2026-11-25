import { createContext, useCallback, useContext, useRef, useState, type ReactNode } from "react"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"

interface DialogRequest {
  title: string
  description: ReactNode
  action?: string
  destructive?: boolean
  /** Message only: a single acknowledge button, no cancel. */
  notice?: boolean
}

interface DialogApi {
  confirm: (r: Omit<DialogRequest, "notice">) => Promise<boolean>
  notify: (r: Pick<DialogRequest, "title" | "description">) => Promise<void>
}

const Ctx = createContext<DialogApi | null>(null)

export function useDialogs() {
  const v = useContext(Ctx)
  if (!v) throw new Error("useDialogs needs DialogProvider")
  return v
}

export function DialogProvider({ children }: { children: ReactNode }) {
  const [req, setReq] = useState<DialogRequest | null>(null)
  const resolver = useRef<((ok: boolean) => void) | null>(null)

  const open = useCallback((r: DialogRequest) => {
    resolver.current?.(false)
    const { promise, resolve } = Promise.withResolvers<boolean>()
    resolver.current = resolve
    setReq(r)
    return promise
  }, [])

  const settle = (ok: boolean) => {
    const r = resolver.current
    resolver.current = null
    r?.(ok)
    setReq(null)
  }

  const [value] = useState<DialogApi>(() => ({
    confirm: (r) => open(r),
    notify: async (r) => {
      await open({ ...r, notice: true })
    },
  }))

  return (
    <Ctx.Provider value={value}>
      {children}
      <AlertDialog open={req !== null} onOpenChange={(o) => !o && settle(false)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{req?.title}</AlertDialogTitle>
            <AlertDialogDescription className="break-words">{req?.description}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            {!req?.notice && <AlertDialogCancel>Cancel</AlertDialogCancel>}
            <AlertDialogAction variant={req?.destructive ? "destructive" : "default"} onClick={() => settle(true)}>
              {req?.notice ? "OK" : (req?.action ?? "Continue")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Ctx.Provider>
  )
}
