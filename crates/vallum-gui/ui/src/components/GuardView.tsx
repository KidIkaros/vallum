import { useEffect, useState } from "react"
import { toast } from "sonner"
import { ArrowUpRight, CircleHelp, OctagonAlert, Shield, ShieldAlert, ShieldCheck } from "lucide-react"
import { Button } from "@/components/ui/button"
import { ReachDialog, ReachForm } from "@/components/ReachCard"
import type { ReachDone } from "@/lib/actions"
import { panicNow, serviceAction, type Health, type ServiceStatus, type ServiceTarget } from "@/lib/bridge"
import { protectionState, type ProtectionState } from "@/lib/protection"
import { formatError } from "@/lib/validate"
import type { Snapshot } from "@/types"

type Props = {
  health: Health | null
  service: ServiceStatus | null
  live: boolean
  now: number
  data: Snapshot | null
  targets: ServiceTarget[]
  selected: string | null
  targetStatus: "loading" | "ready" | "error"
  onSelect: (path: string) => void
  onRetryTargets: () => void
  onChanged: () => void
  onReached?: (done: ReachDone) => void
  onSetup: () => void
  onDetails: () => void
}

const tone: Record<ProtectionState, string> = {
  choose: "bg-stale", checking: "bg-muted-foreground", off: "bg-stale",
  blocked: "bg-stale", protected: "bg-live", private: "bg-signal",
  leak: "bg-fault", attention: "bg-fault",
}

function ShieldIcon({ state }: { state: ProtectionState }) {
  if (state === "protected") return <ShieldCheck className="text-live size-6 shrink-0" aria-hidden />
  if (state === "leak" || state === "attention") return <ShieldAlert className="text-fault size-6 shrink-0" aria-hidden />
  if (state === "private") return <ShieldCheck className="text-signal size-6 shrink-0" aria-hidden />
  return <Shield className="text-stale size-6 shrink-0" aria-hidden />
}

export function GuardView({ health, service, live, now, data, targets, selected, targetStatus, onSelect, onRetryTargets, onChanged, onReached, onSetup, onDetails }: Props) {
  const [pending, setPending] = useState(false)
  const [confirmStop, setConfirmStop] = useState(false)
  useEffect(() => {
    if (!confirmStop) return
    const timer = window.setTimeout(() => setConfirmStop(false), 4000)
    return () => window.clearTimeout(timer)
  }, [confirmStop])
  const handshakeRecent = Boolean(live && data?.peers.some(
    (peer) => peer.last_handshake_sec > 0 && now - peer.last_handshake_sec < 300,
  ))
  const verdict = targetStatus === "error"
    ? { state: "attention" as const, title: "Console unavailable", explanation: "Could not list connections. The host may still have a working tunnel; protection cannot be verified here.", next: "Check diagnostics" }
    : targetStatus === "loading"
      ? { state: "checking" as const, title: "Checking connections", explanation: "Reading this machine's available tunnels.", next: "Please wait" }
      : targets.length === 0
        ? { state: "off" as const, title: "No VPN connected yet", explanation: "Your normal internet connection is in use. Enter a 3-word phrase or server hostname to connect.", next: "Reach out" }
        : protectionState(health, service, live, selected !== null && targets.some((item) => item.path === selected), handshakeRecent)
  const target = targets.find((candidate) => candidate.path === selected)
  const peer = live ? data?.peers.find((item) => item.endpoint) : null
  const canStart = (verdict.state === "off" || verdict.state === "blocked" && service?.active !== "active")
    && service?.enabled !== "not-found" && Boolean(target)
  const canStop = targetStatus === "ready" && Boolean(target) && service?.active === "active" &&
    (verdict.state === "protected" || verdict.state === "leak" || verdict.state === "attention" || verdict.state === "private")
  const canPanic = targetStatus === "ready" &&
    (verdict.state === "blocked" || verdict.state === "attention" || verdict.state === "leak")

  const change = async (action: "start" | "stop") => {
    setPending(true)
    try {
      const result = await serviceAction(action)
      toast.success(result.message)
    } catch (error) {
      toast.error(formatError(error), { description: "The connection was not changed. Check Diagnostics for details." })
    } finally {
      setPending(false)
      setConfirmStop(false)
      onChanged()
    }
  }

  const runPanic = async () => {
    setPending(true)
    try {
      const result = await panicNow()
      toast.success(result.message)
    } catch (error) {
      toast.error(formatError(error), { description: "Run `sudo vallum panic` in a terminal if network access is still blocked." })
    } finally {
      setPending(false)
      setConfirmStop(false)
      onChanged()
    }
  }

  return (
    <main className="mx-auto w-full max-w-5xl py-6 sm:py-12">
      <div className="grid gap-8 lg:grid-cols-[minmax(0,1fr)_minmax(290px,0.72fr)] lg:gap-16">
        <section aria-label="Protection status" className="flex flex-col items-start gap-7">
          <div role="status" aria-live="polite" className="space-y-3">
            <div className="text-muted-foreground flex items-center gap-2 text-sm">
              <span aria-hidden className={`size-2 rounded-full ${tone[verdict.state]}`} />
              {target ? `Connection: ${target.name}` : "This machine"}
            </div>
            <div className="flex items-center gap-3">
              <ShieldIcon state={verdict.state} />
              <h1 className="text-foreground text-3xl font-semibold leading-tight tracking-tight sm:text-4xl">
                {verdict.title}
              </h1>
            </div>
            <p className="text-muted-foreground max-w-lg text-sm leading-6">{verdict.explanation}</p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            {targetStatus === "error" && (
              <Button size="lg" onClick={onRetryTargets}>Try again</Button>
            )}
            {canStart && (
              <Button size="lg" className="min-h-11" disabled={pending} onClick={() => void change("start")}>
                {pending ? "Connecting…" : "Connect"}
              </Button>
            )}
            {canStop && (
              <Button size="lg" className="min-h-11" variant="outline" disabled={pending} onClick={() => {
                if (confirmStop) void change("stop")
                else setConfirmStop(true)
              }}>
                {pending ? "Disconnecting…" : confirmStop ? "Confirm disconnect" : "Disconnect"}
              </Button>
            )}
            {targetStatus === "ready" && targets.length > 0 && (
              <ReachDialog onReached={(done) => { onReached?.(done); onChanged() }} />
            )}
            {targetStatus === "ready" && targets.length === 0 && (
              <Button size="lg" className="min-h-11" variant="outline" onClick={onSetup}>Setup options</Button>
            )}
            {canPanic && (
              <Button size="lg" className="min-h-11" variant="destructive" disabled={pending} onClick={() => void runPanic()}>
                <OctagonAlert className="size-4" aria-hidden /> Restore internet
              </Button>
            )}
            {(verdict.state === "attention" || verdict.state === "leak" || verdict.state === "blocked" && !canStart || verdict.state === "private") && (
              <Button size="lg" className="min-h-11" variant="outline" onClick={onDetails}>
                {verdict.next} <ArrowUpRight className="size-4" aria-hidden />
              </Button>
            )}
          </div>
          {canStop && confirmStop && (
            <p className="text-stale text-xs">Disconnecting does not protect internet traffic. Your normal connection may resume. Confirm within four seconds.</p>
          )}
          {verdict.state === "off" && targets.length > 0 && service?.enabled === "not-found" && (
            <Button variant="outline" onClick={onSetup}>Set up a connection</Button>
          )}
        </section>

        {targetStatus === "ready" && targets.length === 0 ? (
          <section aria-label="Reach out" className="border-border/70 bg-card/70 self-start rounded-xl border p-5 sm:p-6">
            <ReachForm autoFocus onReached={(done) => { onReached?.(done); onChanged() }} />
          </section>
        ) : (
          <section aria-label="Connection details" className="border-border/70 bg-card/70 self-start rounded-xl border p-5 sm:p-6">
            <div className="mb-5 flex items-center gap-2 text-sm font-medium">
              <ShieldCheck className="text-signal size-4" aria-hidden /> Your connection
            </div>
            {targets.length > 1 ? (
              <label className="text-muted-foreground block text-xs">
                Choose which connection to control
                <select value={selected ?? ""} onChange={(event) => onSelect(event.target.value)}
                  className="border-border bg-background text-foreground mt-2 block w-full rounded-md border px-3 py-2.5 text-sm">
                  <option value="" disabled>Select a connection</option>
                  {targets.map((item) => <option key={item.path} value={item.path}>{item.name}{item.active ? " (running)" : ""}</option>)}
                </select>
              </label>
            ) : (
              <div className="text-foreground text-sm">{target?.name ?? "No connection selected"}</div>
            )}
            <dl className="border-border/60 mt-5 space-y-3 border-t pt-5 text-sm">
              <div className="flex justify-between gap-4"><dt className="text-muted-foreground">Server</dt><dd className="text-right">{peer?.name || "Not verified"}</dd></div>
              <div className="flex justify-between gap-4"><dt className="text-muted-foreground">Internet path</dt><dd className="text-right">
                {selected && health
                  ? health.route4_via_tunnel ? "Through tunnel" : health.guard.active === "active" ? "Blocked" : "Normal connection"
                  : "Not verified"}
              </dd></div>
              <div className="flex justify-between gap-4"><dt className="text-muted-foreground">Peer handshake</dt><dd className="text-right">
                {handshakeRecent ? "Recent" : "Not verified"}
              </dd></div>
            </dl>
            <button type="button" onClick={onDetails} className="text-muted-foreground hover:text-foreground mt-5 inline-flex cursor-pointer items-center gap-2 text-xs underline-offset-4 hover:underline">
              <CircleHelp className="size-4" aria-hidden /> How is this checked?
            </button>
          </section>
        )}
      </div>
    </main>
  )
}
