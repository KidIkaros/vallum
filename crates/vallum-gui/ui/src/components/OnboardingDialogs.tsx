import { useEffect, useState, type ReactNode } from "react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"
import {
  joinNetwork,
  setupServer,
  type JoinFields,
  type ServerSetupFields,
} from "@/lib/actions"
import {
  recordAccount,
  recordedAccount,
  takeUriIntent,
  type JoinUriIntent,
  type UriIntent,
} from "@/lib/bridge"
import { formatError } from "@/lib/validate"

// First-contact onboarding: join a network as a client (one-time invite
// ticket) or initialise this machine as a server. These run before any
// tunnel exists, so they do not need a selected interface — the backend runs
// them through the privileged `vallum-ops` dispatcher (sudo -n / pkexec) and
// never passes an invite ticket on a command line.

function Field({
  label,
  hint,
  error,
  children,
}: {
  label: string
  hint?: string
  error?: string | null
  children: ReactNode
}) {
  return (
    <div className="flex flex-col gap-1">
      <Label className="micro">{label}</Label>
      {children}
      {error ? (
        <span className="text-fault text-xs">{error}</span>
      ) : (
        hint && <span className="text-muted-foreground text-xs">{hint}</span>
      )}
    </div>
  )
}

/** Join an existing network: paste a `vallum1-join:` or `vallum2-join:` ticket.
 *  This device generates and keeps its private key locally. */
export function JoinNetworkDialog({ blocked }: { blocked?: string }) {
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [fields, setFields] = useState<JoinFields>({
    ticket: "",
  })
  const [touched, setTouched] = useState(false)

  const ticketOk =
    fields.ticket.includes("vallum1-join:") || fields.ticket.includes("vallum2-join:")
  const valid = ticketOk

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (!next) {
          setFields({ ticket: "" })
          setTouched(false)
        }
      }}
    >
      <DialogTrigger asChild>
        <Button id="join-network-btn" variant="default" size="sm" disabled={!!blocked} title={blocked}>
          Join network…
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle className="text-base font-semibold">Join a network</DialogTitle>
          <DialogDescription className="text-xs">
            Connect this device to a Vallum server. Your private key is generated on this
            device and never leaves it.
          </DialogDescription>
        </DialogHeader>
        <form
          className="flex flex-col gap-3"
          onSubmit={(event) => {
            event.preventDefault()
            setTouched(true)
            if (!valid || busy) return
            setBusy(true)
            joinNetwork(fields)
              .then((done) => {
                toast.success(done.message)
                setOpen(false)
                setFields({ ticket: "" })
                setTouched(false)
              })
              .catch((error) => toast.error(formatError(error), { duration: 10000 }))
              .finally(() => setBusy(false))
          }}
        >
          <Field
            label="invite ticket"
            hint="paste the `vallum1-join:…` or `vallum2-join:…` ticket — the whole `sudo vallum join …` line works too"
            error={touched && !ticketOk ? "paste a `vallum1-join:` or `vallum2-join:` ticket" : null}
          >
            <Textarea
              id="join-ticket"
              value={fields.ticket}
              onChange={(e) => setFields({ ticket: e.target.value })}
              placeholder="vallum1-join:vpn.example.com:51821/name/id/token/fp"
              rows={3}
              autoFocus
              className="font-mono text-xs"
              aria-invalid={touched && !ticketOk}
            />
          </Field>

          <DialogFooter showCloseButton>
            <Button type="submit" size="sm" disabled={!valid || busy}>
              {busy ? "Joining…" : "Join & connect"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

/** Initialise this machine as a Vallum server: writes the server config,
 *  enables forwarding and NAT, and starts the daemon. */
export function SetupServerDialog({ blocked }: { blocked?: string }) {
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [fields, setFields] = useState<ServerSetupFields>({
    address: "10.7.0.1/20",
    listen: "0.0.0.0:51820",
    public_endpoint: "",
  })
  const [touched, setTouched] = useState(false)

  const addrProblem = !fields.address.includes("/")
    ? "tunnel CIDR needs a prefix, e.g. 10.7.0.1/20"
    : null
  const listenProblem =
    fields.listen.trim() !== "" && !/^\S+:\d+$/.test(fields.listen.trim())
      ? "listen must be IP:port, e.g. 0.0.0.0:51820"
      : null
  const valid = addrProblem === null && listenProblem === null

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (!next) setTouched(false)
      }}
    >
      <DialogTrigger asChild>
        <Button id="setup-server-btn" variant="outline" size="sm" disabled={!!blocked} title={blocked}>
          Host a server…
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle className="text-base font-semibold">Host a Vallum server</DialogTitle>
          <DialogDescription className="text-xs">
            Writes /etc/vallum/vallum0.toml, enables IP forwarding and NAT, and starts the
            daemon. You can invite devices right after.
          </DialogDescription>
        </DialogHeader>
        <form
          className="flex flex-col gap-3"
          onSubmit={(event) => {
            event.preventDefault()
            setTouched(true)
            if (!valid || busy) return
            setBusy(true)
            setupServer(fields)
              .then((done) => {
                toast.success(done.message)
                setOpen(false)
                setTouched(false)
              })
              .catch((error) => toast.error(formatError(error), { duration: 10000 }))
              .finally(() => setBusy(false))
          }}
        >
          <Field
            label="tunnel subnet"
            hint="the server's own tunnel address with its prefix — clients get addresses under it"
            error={touched ? addrProblem : null}
          >
            <Input
              id="setup-server-address"
              value={fields.address}
              onChange={(e) => setFields((f) => ({ ...f, address: e.target.value }))}
              placeholder="10.7.0.1/20"
              autoFocus
              aria-invalid={touched && addrProblem !== null}
            />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field
              label="listen"
              hint="UDP socket to bind"
              error={touched ? listenProblem : null}
            >
              <Input
                value={fields.listen}
                onChange={(e) => setFields((f) => ({ ...f, listen: e.target.value }))}
                placeholder="0.0.0.0:51820"
                aria-invalid={touched && listenProblem !== null}
              />
            </Field>
            <Field
              label="public endpoint (optional)"
              hint="host:port clients dial — empty auto-detects this host's public IP"
            >
              <Input
                value={fields.public_endpoint}
                onChange={(e) => setFields((f) => ({ ...f, public_endpoint: e.target.value }))}
                placeholder="vpn.example.com:51820"
              />
            </Field>
          </div>
          <DialogFooter showCloseButton>
            <Button type="submit" size="sm" disabled={!valid || busy}>
              {busy ? "Initialising…" : "Initialise & start server"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

/** The vallum://join bridge: when the desktop hands the console a deep link
 *  (the .desktop file owns the scheme), it arrives as a pending intent the
 *  backend parsed at launch. This component takes it once on mount and
 *  opens a confirm surface — the endpoint and account are shown before
 *  anything enrols; a malformed URI is refused visibly instead. */
export function JoinUriBridge() {
  const [intent, setIntent] = useState<UriIntent | null>(null)
  const [busy, setBusy] = useState(false)
  const [checked, setChecked] = useState(false)
  // A different account number already recorded on this machine — either the
  // tail probed on open or the tail the record call itself conflicted on.
  const [conflict, setConflict] = useState<string | null>(null)

  useEffect(() => {
    takeUriIntent()
      .then((take) => {
        if (take && "intent" in take) {
          setIntent(take.intent)
          if (take.intent.kind === "account")
            recordedAccount()
              .then((existing) => setConflict(existing.tail ?? null))
              .catch(() => {})
        } else if (take && "refusal" in take)
          toast.error(`vallum:// link refused — ${take.refusal}`, {
            description: "Use Join network… and paste the invite ticket instead.",
            duration: 10000,
          })
      })
      .catch(() => {})
      .finally(() => setChecked(true))
  }, [])

  if (!checked || intent === null) return null

  if (intent.kind === "account") {
    const replacing = conflict !== null && conflict !== `…${intent.token.slice(-8)}`
    return (
      <Dialog
        open
        onOpenChange={(next) => {
          if (!next) setIntent(null)
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="text-base font-semibold">
              {replacing ? "Replace the recorded account?" : "Record this account?"}
            </DialogTitle>
            <DialogDescription className="text-xs">
              A Vallum webpage opened this link. Recording writes{" "}
              <span className="font-mono">account.toml</span> so{" "}
              <span className="font-mono">vallum account</span> can manage it —
              no device is enrolled and nothing happens until you confirm.
            </DialogDescription>
          </DialogHeader>
          <div className="border-border/60 bg-background/40 flex flex-col gap-1.5 rounded-lg border px-3 py-2.5 font-mono text-xs">
            <div className="flex justify-between gap-3">
              <span className="micro">account</span>
              <span className="text-foreground">…{intent.token.slice(-8)}</span>
            </div>
            {intent.desk !== "" && (
              <div className="flex justify-between gap-3">
                <span className="micro">desk</span>
                <span className="text-foreground">{intent.desk}</span>
              </div>
            )}
            {replacing && (
              <div className="flex justify-between gap-3">
                <span className="micro">replaces</span>
                <span className="text-fault">{conflict}</span>
              </div>
            )}
          </div>
          <DialogFooter showCloseButton>
            <Button
              id="account-uri-confirm"
              size="sm"
              variant={replacing ? "destructive" : "default"}
              disabled={busy}
              onClick={() => {
                setBusy(true)
                recordAccount({
                  token: intent.token,
                  desk: intent.desk,
                  replace: replacing,
                })
                  .then((done) => {
                    if (done.conflict) {
                      // Another number is recorded — show whose, and let the
                      // user decide rather than swap on the link's say-so.
                      setConflict(done.conflict)
                      return
                    }
                    if (done.error) {
                      toast.error(done.error, { duration: 10000 })
                      return
                    }
                    toast.success(`Account recorded at ${done.recorded}`)
                    setIntent(null)
                  })
                  .catch((error) =>
                    toast.error(formatError(error), { duration: 10000 }),
                  )
                  .finally(() => setBusy(false))
              }}
            >
              {busy
                ? "Recording…"
                : replacing
                  ? `Replace ${conflict} & record`
                  : "Record account"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    )
  }

  const join: JoinUriIntent = intent

  return (
    <Dialog
      open
      onOpenChange={(next) => {
        if (!next) setIntent(null)
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle className="text-base font-semibold">
            Connect this device?
          </DialogTitle>
          <DialogDescription className="text-xs">
            A Vallum webpage opened this link. Enrolling writes the device&apos;s
            config and starts the tunnel — nothing happens until you confirm.
          </DialogDescription>
        </DialogHeader>
        <div className="border-border/60 bg-background/40 flex flex-col gap-1.5 rounded-lg border px-3 py-2.5 font-mono text-xs">
          <div className="flex justify-between gap-3">
            <span className="micro">server</span>
            <span className="text-foreground">{join.endpoint}</span>
          </div>
          <div className="flex justify-between gap-3">
            <span className="micro">account</span>
            <span className="text-foreground">…{join.account.slice(-8)}</span>
          </div>
          {join.desk !== "" && (
            <div className="flex justify-between gap-3">
              <span className="micro">desk</span>
              <span className="text-foreground">{join.desk}</span>
            </div>
          )}
        </div>
        <DialogFooter showCloseButton>
          <Button
            id="join-uri-confirm"
            size="sm"
            disabled={busy}
            onClick={() => {
              setBusy(true)
              joinNetwork({
                ticket: join.ticket,
                account: join.account,
                desk: join.desk,
              })
                .then((done) => {
                  toast.success(done.message)
                  setIntent(null)
                })
                .catch((error) =>
                  toast.error(formatError(error), { duration: 10000 }),
                )
                .finally(() => setBusy(false))
            }}
          >
            {busy ? "Enrolling…" : "Connect & enrol"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
