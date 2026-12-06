import { useState } from "react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { serviceAction, type Health, type ServiceStatus } from "@/lib/bridge"
import { egressVerdict } from "@/lib/verdict"
import { formatError } from "@/lib/validate"

// The one sentence the console exists to say, with the one action that changes
// it. Everything else in the cockpit is detail; this banner is the answer.
// The state comes from egressVerdict — the host's actual route and DNS truth,
// not the daemon's claims — so the banner cannot disagree with reality the way
// the old SERVICE/TUNNEL chip pair did.

type Props = {
  health: Health | null
  service: ServiceStatus | null
  /** The daemon answered on its control socket at all. */
  daemonUp: boolean
  onChanged: () => void
  onOpenDiagnostics: () => void
}

export function ProtectionBanner({ health, service, daemonUp, onChanged, onOpenDiagnostics }: Props) {
  const [pending, setPending] = useState<string | null>(null)
  const [confirmStop, setConfirmStop] = useState(false)

  const unitActive = service?.active === "active" || (daemonUp && service?.active == null)
  const verdict = egressVerdict(health)
  const protectedNow = verdict.tone === "live"
  const leaking = verdict.label.includes("Leak")

  const act = async (action: "start" | "stop" | "restart") => {
    setPending(action)
    try {
      const done = await serviceAction(action)
      toast.success(done.message)
    } catch (error) {
      toast.error(formatError(error))
    } finally {
      setPending(null)
      setConfirmStop(false)
      onChanged()
    }
  }

  // One honest sentence per state, in the operator's vocabulary. The machinery
  // — systemd, sessions, sockets — is not invited. The verdict's detail is
  // host-truth and safe to quote; its loading line ("Reading host route…")
  // is a probe artifact, never a state, so nothing below can fall through to it.
  let headline: string
  let meaning: string
  let toneClasses: string
  const probed = health !== null
  const serviceKnown = service !== null
  if (!serviceKnown) {
    headline = "Checking…"
    meaning = "Reading the tunnel's state."
    toneClasses = "border-border/60 bg-secondary/20"
  } else if (!unitActive && !daemonUp) {
    headline = "You are not protected"
    meaning = "The tunnel is off. Your traffic uses your normal connection."
    toneClasses = "border-stale/50 bg-stale/8"
  } else if (protectedNow) {
    headline = "You are protected"
    meaning = verdict.detail
    toneClasses = "border-live/50 bg-live/8"
  } else if (leaking) {
    headline = "Your traffic is leaking"
    meaning = verdict.detail
    toneClasses = "border-fault/60 bg-fault/10"
  } else if (daemonUp && !probed) {
    headline = "Connecting…"
    meaning = "The tunnel is starting. Checking where your traffic goes."
    toneClasses = "border-stale/50 bg-stale/8"
  } else if (daemonUp) {
    headline = "Not protected yet"
    meaning = probed
      ? `${verdict.detail}. The tunnel service is running; the connection is not established.`
      : "The tunnel service is running; the connection is not established."
    toneClasses = "border-stale/50 bg-stale/8"
  } else {
    // The service claims to run but the daemon does not answer: something is
    // wrong, and the honest move is investigation, not a connect button that
    // cannot help.
    headline = "Something is wrong"
    meaning = "The tunnel service is running but not answering. It may have crashed or be starting up."
    toneClasses = "border-fault/60 bg-fault/10"
  }

  return (
    <div
      role="status"
      aria-live="polite"
      className={`flex flex-wrap items-center gap-x-6 gap-y-3 rounded-xl border px-5 py-4 ${toneClasses}`}
    >
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2.5">
          <span
            aria-hidden
            className={`inline-block size-2.5 rounded-full ${
              protectedNow ? "bg-live" : leaking ? "bg-fault" : "bg-stale"
            } ${unitActive && !protectedNow && !leaking ? "animate-pulse" : ""}`}
          />
          <h1 className="text-foreground text-xl font-semibold tracking-tight">{headline}</h1>
        </div>
        <p className="text-muted-foreground mt-1 text-sm">{meaning}</p>
      </div>
      <div className="flex items-center gap-2">
        {!serviceKnown ? null : !unitActive && !daemonUp ? (
          <Button
            size="lg"
            className="h-11 px-6 text-sm font-semibold"
            disabled={pending !== null}
            onClick={() => void act("start")}
            title="Start the tunnel — traffic goes through your server, encrypted"
          >
            {pending === "start" ? "Connecting…" : "Connect"}
          </Button>
        ) : protectedNow ? (
          <Button
            size="lg"
            variant="outline"
            className={`h-11 px-6 text-sm font-semibold ${confirmStop ? "border-fault/70 bg-fault/10 text-fault" : ""}`}
            disabled={pending !== null}
            title={
              confirmStop
                ? "Click again: the tunnel stops and traffic returns to your normal connection"
                : "Stop the tunnel"
            }
            onClick={() => {
              if (!confirmStop) {
                setConfirmStop(true)
                window.setTimeout(() => setConfirmStop(false), 4000)
                return
              }
              void act("stop")
            }}
          >
            {pending === "stop" ? "Disconnecting…" : confirmStop ? "Click again to confirm" : "Disconnect"}
          </Button>
        ) : leaking ? (
          <>
            <Button
              size="lg"
              className="h-11 px-6 text-sm font-semibold"
              disabled={pending !== null}
              onClick={() => void act("restart")}
              title="Restart the tunnel service"
            >
              {pending === "restart" ? "Restarting…" : "Restart tunnel"}
            </Button>
            <Button size="lg" variant="outline" className="h-11 px-5 text-sm" onClick={onOpenDiagnostics}>
              Why is this happening?
            </Button>
          </>
        ) : daemonUp ? (
          <Button
            size="lg"
            variant="outline"
            className="h-11 px-5 text-sm"
            onClick={onOpenDiagnostics}
            title="Open diagnostics for the connection state"
          >
            Diagnose
          </Button>
        ) : (
          <>
            <Button
              size="lg"
              className="h-11 px-6 text-sm font-semibold"
              disabled={pending !== null}
              onClick={() => void act("restart")}
              title="Restart the tunnel service"
            >
              {pending === "restart" ? "Restarting…" : "Restart tunnel"}
            </Button>
            <Button size="lg" variant="outline" className="h-11 px-5 text-sm" onClick={onOpenDiagnostics}>
              Why is this happening?
            </Button>
          </>
        )}
      </div>
    </div>
  )
}
