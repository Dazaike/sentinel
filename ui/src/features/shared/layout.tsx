import { useRef, type ComponentProps, type KeyboardEvent, type PointerEvent, type ReactNode } from "react"
import { Tabs as TabsPrimitive } from "radix-ui"
import { cn } from "@/lib/utils"

export const Tabs = TabsPrimitive.Root

export function TabsList({ className, ...props }: ComponentProps<typeof TabsPrimitive.List>) {
  return <TabsPrimitive.List className={cn("flex flex-wrap items-center gap-0.5 border-b px-3", className)} {...props} />
}

export function TabsTrigger({ className, unavailable, ...props }: ComponentProps<typeof TabsPrimitive.Trigger> & { unavailable?: boolean }) {
  return (
    <TabsPrimitive.Trigger
      className={cn(
        "-mb-px border-b-2 border-transparent px-2.5 py-2 text-xs text-muted-foreground outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/40 data-[state=active]:border-ring data-[state=active]:text-foreground",
        unavailable && "opacity-60",
        className,
      )}
      {...props}
    />
  )
}

export function TabsContent({ className, ...props }: ComponentProps<typeof TabsPrimitive.Content>) {
  // `data-[state=inactive]:hidden`: Radix leaves force-mounted inactive panels visible.
  return <TabsPrimitive.Content className={cn("min-h-0 flex-1 overflow-auto px-4 pt-3 pb-8 outline-none data-[state=inactive]:hidden", className)} {...props} />
}

/**
 * Side panel with a draggable, keyboard-resizable left edge (←/→ by 32 px, Home/End for min/max).
 * Below the `lg` breakpoint it covers the list instead.
 */
export function ResizablePanel({
  width,
  onWidth,
  min = 420,
  max = 1100,
  label,
  children,
}: {
  width: number
  onWidth: (w: number) => void
  min?: number
  max?: number
  label: string
  children: ReactNode
}) {
  const drag = useRef<{ x: number; w: number } | null>(null)
  const clamp = (w: number) => Math.round(Math.min(max, Math.max(min, w)))
  const onKey = (e: KeyboardEvent) => {
    const step = e.shiftKey ? 96 : 32
    const next = e.key === "ArrowLeft" ? width + step : e.key === "ArrowRight" ? width - step : e.key === "Home" ? max : e.key === "End" ? min : null
    if (next === null) return
    e.preventDefault()
    onWidth(clamp(next))
  }
  const onDown = (e: PointerEvent<HTMLDivElement>) => {
    drag.current = { x: e.clientX, w: width }
    e.currentTarget.setPointerCapture(e.pointerId)
  }
  const onMove = (e: PointerEvent<HTMLDivElement>) => {
    if (drag.current) onWidth(clamp(drag.current.w + drag.current.x - e.clientX))
  }
  const onUp = (e: PointerEvent<HTMLDivElement>) => {
    drag.current = null
    if (e.currentTarget.hasPointerCapture(e.pointerId)) e.currentTarget.releasePointerCapture(e.pointerId)
  }
  return (
    <section
      aria-label={label}
      style={{ "--panel-w": `${width}px` } as React.CSSProperties}
      className="absolute inset-0 z-20 flex min-h-0 bg-background lg:static lg:z-auto lg:w-(--panel-w) lg:shrink-0 lg:border-l"
    >
      <div
        role="separator"
        aria-orientation="vertical"
        aria-label={`Resize ${label}`}
        aria-valuemin={min}
        aria-valuemax={max}
        aria-valuenow={width}
        tabIndex={0}
        onKeyDown={onKey}
        onPointerDown={onDown}
        onPointerMove={onMove}
        onPointerUp={onUp}
        onPointerCancel={onUp}
        className="hidden w-1.5 shrink-0 cursor-col-resize touch-none outline-none hover:bg-ring/30 focus-visible:bg-ring/50 lg:block"
      />
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">{children}</div>
    </section>
  )
}
