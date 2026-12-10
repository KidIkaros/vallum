import { useEffect, useId, useRef, useState } from "react"
import { toast } from "sonner"
import { CheckCircle2, Plus, ShieldAlert, Sparkles } from "lucide-react"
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
import {
  reachAbort,
  reachAnswer,
  reachBegin,
  reachStatus,
  type ReachDone,
  type ReachStatus,
} from "@/lib/actions"
import { formatError } from "@/lib/validate"

type ReachProps = {
  onReached?: (done: ReachDone) => void
  onClose?: () => void
  autoFocus?: boolean
}

/** The 4-digit group of a `NNNN (word word)` confirmation spark. */
function sparkDigits(spark: string): string {
  return spark.trim().split(/\s+/)[0] ?? ""
}

/** The `(word word)` group, without the parentheses. */
function sparkWords(spark: string): string {
  const match = spark.match(/\(([^)]+)\)/)
  return match?.[1] ?? ""
}

export function ReachForm({ onReached, onClose, autoFocus = false }: ReachProps) {
  const targetId = useId()
  const nameId = useId()
  const rvId = useId()
  const digitsId = useId()
  const [target, setTarget] = useState("")
  const [role, setRole] = useState<"exit" | "mesh">("exit")
  const [name, setName] = useState("")
  const [rendezvous, setRendezvous] = useState("")
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  // Ceremony state: once `session` exists the dialog is driven by polling
  // the console's view of the privileged pairing child.
  const [session, setSession] = useState<string | null>(null)
  const [live, setLive] = useState<ReachStatus | null>(null)
  const [digits, setDigits] = useState("")
  const [digitError, setDigitError] = useState<string | null>(null)
  const [done, setDone] = useState<ReachDone | null>(null)
  const sessionRef = useRef<string | null>(null)
  sessionRef.current = session
  const liveRef = useRef<ReachStatus | null>(null)
  liveRef.current = live

  const trimmedTarget = target.trim()
  const canSubmit = trimmedTarget.length > 0 && !pending && !session

  // Poll the session while it is live. The console owns the child process;
  // this loop is pure observation, so a closed window never answers the
  // ceremony by accident — the child fails closed instead.
  useEffect(() => {
    if (!session) return
    let cancelled = false
    const tick = async () => {
      try {
        const next = await reachStatus(session)
        if (cancelled) return
        setLive(next)
        if (next.phase === "done") {
          const result: ReachDone = {
            message: next.detail || `Connected to \`${next.interface}\` via Vallum Reach`,
            spark: next.spark ?? null,
            path: next.path ?? null,
            interface: next.interface,
          }
          setDone(result)
          toast.success(result.message)
          onReached?.(result)
        }
      } catch {
        // A transient poll failure keeps the last known state: blanking it
        // would flash the entry form mid-ceremony while the privileged child
        // is still waiting on the answer.
      }
    }
    void tick()
    const timer = setInterval(() => void tick(), 1000)
    return () => {
      cancelled = true
      clearInterval(timer)
    }
    // onReached is a stable parent callback in practice; re-running the
    // effect per render would reset the poller.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session])

  // Leaving mid-ceremony aborts the pairing rather than leaving a privileged
  // child waiting on an answer nobody will give.
  useEffect(() => {
    return () => {
      const active = sessionRef.current
      const phase = liveRef.current?.phase
      if (active && phase && phase !== "done" && phase !== "failed") {
        void reachAbort(active).catch(() => {})
      }
    }
  }, [])

  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    if (!trimmedTarget || pending) return
    // Pairing needs the 3-word phrase — a hostname is verification-only in
    // the CLI and can never enrol, so refuse it here with the honest reason
    // instead of sending the user through a ceremony that cannot complete.
    if (!/^\d+-[a-z]+-[a-z]+$/.test(trimmedTarget.toLowerCase())) {
      setError(
        "That doesn't look like a 3-word phrase. It looks like `28-gravel-iris` — " +
          "a number and two words, exactly as shown on the device you're reaching.",
      )
      return
    }
    setPending(true)
    setError(null)
    try {
      const begun = await reachBegin({
        target: trimmedTarget,
        role,
        name: name.trim(),
        rendezvous: rendezvous.trim(),
      })
      setSession(begun.session)
    } catch (err) {
      const msg = formatError(err)
      setError(msg)
      toast.error(msg, { duration: 10000 })
    } finally {
      setPending(false)
    }
  }

  const cancel = async () => {
    if (session) {
      try {
        await reachAbort(session)
      } catch {
        // The session may already be gone; either way the UI is leaving it.
      }
    }
    reset()
    onClose?.()
  }

  const reset = () => {
    setSession(null)
    setLive(null)
    setDigits("")
    setDigitError(null)
    setDone(null)
    setError(null)
  }

  const reject = async () => {
    if (!session) return
    try {
      // `no` is the honest answer: the CLI refuses the outcome, which is the
      // fail-closed direction for a spark the human would not affirm.
      await reachAnswer(session, false)
    } catch (err) {
      setDigitError(formatError(err))
    }
  }

  const confirmDigits = async (event: React.FormEvent) => {
    event.preventDefault()
    if (!session || !live?.spark) return
    const want = sparkDigits(live.spark)
    const typed = digits.trim()
    if (typed !== want) {
      // The human transcribed what the OTHER device shows. A mismatch means
      // either a typo or the two devices genuinely show different sparks —
      // which is exactly what a man-in-the-middle looks like. The refusal
      // names both rather than silently retrying.
      setDigitError(
        "Those digits do not match this device's spark. Check for a typo — and if you copied them exactly as the other device shows them, stop: the devices may be paired with different intermediaries.",
      )
      return
    }
    setDigitError(null)
    try {
      await reachAnswer(session, true)
    } catch (err) {
      setDigitError(formatError(err))
    }
  }

  // ── outcome views ────────────────────────────────────────────────────

  if (done) {
    return (
      <div className="space-y-4">
        <div className="border-live/40 bg-live/8 space-y-3 rounded-xl border p-4">
          <div className="text-live flex items-center gap-2 text-sm font-medium">
            <CheckCircle2 className="size-4 shrink-0" aria-hidden />
            <span>{done.message}</span>
          </div>
          <div className="flex flex-wrap gap-2 text-xs">
            {done.spark && (
              <span className="border-border bg-background/70 text-foreground inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono">
                <Sparkles className="text-signal size-3.5" aria-hidden />
                Spark: {done.spark}
              </span>
            )}
            {done.path && (
              <span className="border-border bg-background/70 text-foreground inline-flex items-center rounded-md border px-2.5 py-1 font-mono">
                Path: {done.path}
              </span>
            )}
          </div>
          <div className="flex flex-wrap gap-2 pt-1">
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => {
                reset()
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
      </div>
    )
  }

  if (session && live) {
    const phase = live.phase
    return (
      <div className="space-y-4">
        {phase === "confirm" && live.spark ? (
          <div className="space-y-4">
            <div>
              <h2 className="text-foreground text-lg font-semibold tracking-tight">
                Confirm it&rsquo;s really them
              </h2>
              <p className="text-muted-foreground mt-1 text-sm leading-relaxed">
                The devices exchanged keys, but keys alone don&rsquo;t prove who answered. Compare
                the spark on both screens before anything is enrolled.
              </p>
            </div>

            <div className="border-signal/40 bg-signal/8 rounded-xl border p-4 text-center">
              <div className="text-muted-foreground text-xs">This device shows</div>
              <div className="text-foreground mt-1 font-mono text-xl font-semibold tracking-wide">
                {live.spark}
              </div>
            </div>

            <div className="text-muted-foreground space-y-2 text-sm leading-relaxed">
              <p>
                Look at the <em>other</em> device. Its spark must read exactly the same — check
                the words <span className="text-foreground font-mono">{sparkWords(live.spark)}</span>{" "}
                by eye, then type the four digits <em>as they appear on the other device</em>.
              </p>
            </div>

            <form onSubmit={(event) => void confirmDigits(event)} className="space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor={digitsId} className="text-foreground text-xs font-medium">
                  Digits shown on the other device
                </Label>
                <Input
                  id={digitsId}
                  value={digits}
                  onChange={(event) => {
                    setDigits(event.target.value.replace(/[^0-9]/g, "").slice(0, 4))
                    if (digitError) setDigitError(null)
                  }}
                  placeholder="0000"
                  inputMode="numeric"
                  autoComplete="off"
                  autoFocus
                  className="h-11 font-mono text-lg tracking-[0.3em]"
                />
              </div>

              {digitError && (
                <p role="alert" className="text-fault text-xs leading-relaxed">
                  {digitError}
                </p>
              )}

              <div className="flex flex-wrap items-center gap-3 pt-1">
                <Button type="submit" size="lg" className="min-h-11" disabled={digits.length !== 4}>
                  Sparks match
                </Button>
                <Button
                  type="button"
                  size="lg"
                  variant="outline"
                  className="min-h-11"
                  onClick={() => void reject()}
                >
                  <ShieldAlert className="size-4" aria-hidden />
                  They don&rsquo;t match
                </Button>
                <Button
                  type="button"
                  size="lg"
                  variant="ghost"
                  className="min-h-11"
                  onClick={() => void cancel()}
                >
                  Cancel
                </Button>
              </div>
            </form>
          </div>
        ) : phase === "failed" ? (
          <div className="space-y-4">
            <div className="border-fault/40 bg-fault/8 space-y-3 rounded-xl border p-4">
              <div className="text-fault text-sm font-medium">Pairing did not complete</div>
              <p className="text-muted-foreground text-xs leading-relaxed whitespace-pre-wrap">
                {live.detail}
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button type="button" size="sm" variant="outline" onClick={reset}>
                Try again
              </Button>
              {onClose && (
                <Button type="button" size="sm" variant="ghost" onClick={onClose}>
                  Close
                </Button>
              )}
            </div>
          </div>
        ) : (
          <div className="space-y-4">
            <div>
              <h2 className="text-foreground text-lg font-semibold tracking-tight">
                {phase === "validating" ? "Validating the path…" : "Waiting for the other device…"}
              </h2>
              <p className="text-muted-foreground mt-1 text-sm leading-relaxed">
                {phase === "validating"
                  ? "The spark is confirmed. Probing the direct path and installing the tunnel."
                  : "The pairing offer is out. Start Reach on the other device if you haven&rsquo;t yet."}
              </p>
            </div>
            <div className="border-border/60 bg-background/40 rounded-lg border p-3">
              <div className="flex items-center gap-2 text-xs">
                <span className="border-signal bg-signal/20 text-signal relative flex size-2">
                  <span className="absolute inline-flex size-full animate-ping rounded-full opacity-60" />
                </span>
                <span className="text-muted-foreground font-mono">{live.detail}</span>
              </div>
            </div>
            <div>
              <Button
                type="button"
                size="lg"
                variant="ghost"
                className="min-h-11"
                onClick={() => void cancel()}
              >
                Cancel
              </Button>
            </div>
          </div>
        )}
      </div>
    )
  }

  // ── the entry form ───────────────────────────────────────────────────

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-foreground text-lg font-semibold tracking-tight">Reach out</h2>
        <p className="text-muted-foreground mt-1 text-sm">
          Enter the 3-word phrase from your server or friend — no keys or config files to copy.
        </p>
      </div>

      <form onSubmit={(event) => void submit(event)} className="space-y-4">
        <div className="space-y-1.5">
          <Label htmlFor={targetId} className="text-foreground text-xs font-medium">
            3-word phrase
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
            Pair with a Vallum server or peer using its 3-word phrase.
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
