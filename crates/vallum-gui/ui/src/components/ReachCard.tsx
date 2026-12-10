import { useId, useState } from "react"
import { toast } from "sonner"
import { CheckCircle2, Plus, Sparkles } from "lucide-react"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { reachPeer, type ReachDone } from "@/lib/actions"
import { formatError } from "@/lib/validate"

type ReachProps = {
  onReached?: (done: ReachDone) => void
  onClose?: () => void
  autoFocus?: boolean
}

export function ReachForm({ onReached, onClose, autoFocus = false }: ReachProps) {
  const targetId = useId()
  const nameId = useId()
  const rvId = useId()
  const [target, setTarget] = useState("")
  const [role, setRole] = useState<"exit" | "mesh">("exit")
  const [name, setName] = useState("")
  const [rendezvous, setRendezvous] = useState("")
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<ReachDone | null>(null)

  const trimmedTarget = target.trim()
  const canSubmit = trimmedTarget.length > 0 && !pending

  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    if (!trimmedTarget || pending) return
    setPending(true)
    setError(null)
    try {
      const done = await reachPeer({
        target: trimmedTarget,
        role,
        name: name.trim(),
        rendezvous: rendezvous.trim(),
      })
      setResult(done)
      toast.success(done.message)
      onReached?.(done)
    } catch (err) {
      const msg = formatError(err)
      setError(msg)
      toast.error(msg, { duration: 10000 })
    } finally {
      setPending(false)
    }
  }

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-foreground text-lg font-semibold tracking-tight">Reach out</h2>
        <p className="text-muted-foreground mt-1 text-sm">
          Enter a 3-word phrase from your server or friend, or a server hostname — no keys or config files to copy.
        </p>
      </div>

      {result ? (
        <div className="border-live/40 bg-live/8 space-y-3 rounded-xl border p-4">
          <div className="text-live flex items-center gap-2 text-sm font-medium">
            <CheckCircle2 className="size-4 shrink-0" aria-hidden />
            <span>{result.message}</span>
          </div>
          <div className="flex flex-wrap gap-2 text-xs">
            {result.spark && (
              <span className="border-border bg-background/70 text-foreground inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono">
                <Sparkles className="text-signal size-3.5" aria-hidden />
                Spark: {result.spark}
              </span>
            )}
            {result.path && (
              <span className="border-border bg-background/70 text-foreground inline-flex items-center rounded-md border px-2.5 py-1 font-mono">
                Path: {result.path}
              </span>
            )}
          </div>
          <div className="flex flex-wrap gap-2 pt-1">
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => {
                setResult(null)
                setTarget("")
              }}
            >
              Reach another
            </Button>
            {onClose && (
              <Button type="button" size="sm" onClick={onClose}>
                Done
              </Button>
            )}
          </div>
        </div>
      ) : (
        <form onSubmit={(event) => void submit(event)} className="space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor={targetId} className="text-foreground text-xs font-medium">
              3-word phrase or host
            </Label>
            <Input
              id={targetId}
              value={target}
              onChange={(event) => {
                setTarget(event.target.value)
                if (error) setError(null)
              }}
              placeholder="28-gravel-iris"
              autoFocus={autoFocus}
              disabled={pending}
              className="h-11 font-mono text-sm"
            />
          </div>

          <div className="space-y-1.5">
            <span className="text-foreground block text-xs font-medium">What should this connection carry?</span>
            <div className="grid gap-2 sm:grid-cols-2" role="group" aria-label="Connection mode">
              {(
                [
                  {
                    id: "exit" as const,
                    title: "Protect all internet",
                    detail: "Routes all web traffic through your VPN",
                  },
                  {
                    id: "mesh" as const,
                    title: "Private network only",
                    detail: "Reaches your server and peers without changing your internet",
                  },
                ] as const
              ).map((choice) => {
                const active = role === choice.id
                return (
                  <button
                    key={choice.id}
                    type="button"
                    aria-pressed={active}
                    disabled={pending}
                    onClick={() => setRole(choice.id)}
                    className={`cursor-pointer rounded-lg border px-3.5 py-2.5 text-left transition-colors ${
                      active
                        ? "border-signal bg-signal/10 text-foreground"
                        : "border-border/70 bg-background/40 text-muted-foreground hover:text-foreground"
                    }`}
                  >
                    <div className="text-foreground text-sm font-medium">{choice.title}</div>
                    <div className="text-muted-foreground mt-0.5 text-xs">{choice.detail}</div>
                  </button>
                )
              })}
            </div>
          </div>

          {error && (
            <p role="alert" className="text-fault text-xs leading-relaxed">
              {error}
            </p>
          )}

          <details className="border-border/60 rounded-lg border px-3 py-2 text-xs">
            <summary className="text-muted-foreground hover:text-foreground cursor-pointer select-none">
              More options
            </summary>
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <Label htmlFor={nameId} className="text-muted-foreground text-xs">
                  Connection name (optional)
                </Label>
                <Input
                  id={nameId}
                  value={name}
                  onChange={(event) => setName(event.target.value)}
                  placeholder="laptop"
                  disabled={pending}
                  className="font-mono text-xs"
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor={rvId} className="text-muted-foreground text-xs">
                  Rendezvous server (optional)
                </Label>
                <Input
                  id={rvId}
                  value={rendezvous}
                  onChange={(event) => setRendezvous(event.target.value)}
                  placeholder="107.175.238.82:51822"
                  disabled={pending}
                  className="font-mono text-xs"
                />
              </div>
            </div>
          </details>

          <div className="flex flex-wrap items-center gap-3">
            <Button type="submit" size="lg" className="min-h-11" disabled={!canSubmit}>
              {pending ? "Reaching out…" : "Reach & connect"}
            </Button>
            {onClose && (
              <Button type="button" size="lg" variant="ghost" className="min-h-11" onClick={onClose} disabled={pending}>
                Cancel
              </Button>
            )}
          </div>
        </form>
      )}
    </div>
  )
}

export function ReachDialog({ onReached }: { onReached?: (done: ReachDone) => void }) {
  const [open, setOpen] = useState(false)
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="lg" variant="outline" className="min-h-11">
          <Plus className="size-4" aria-hidden />
          Reach new…
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader className="sr-only">
          <DialogTitle>Reach out</DialogTitle>
          <DialogDescription>
            Pair with a Vallum server or peer using a 3-word phrase or hostname.
          </DialogDescription>
        </DialogHeader>
        <ReachForm
          autoFocus
          onReached={onReached}
          onClose={() => setOpen(false)}
        />
      </DialogContent>
    </Dialog>
  )
}
