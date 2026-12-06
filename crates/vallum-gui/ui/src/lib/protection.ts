import type { Health, ServiceStatus } from "@/lib/bridge"

export type ProtectionState =
  | "choose"
  | "checking"
  | "off"
  | "blocked"
  | "protected"
  | "private"
  | "leak"
  | "attention"

export type Protection = {
  state: ProtectionState
  title: string
  explanation: string
  next: string
}

/** A protection claim requires both a live daemon answer and measured host
 * routing. Service state alone is never proof of protection. */
export function protectionState(
  health: Health | null,
  service: ServiceStatus | null,
  live: boolean,
  selected: boolean,
  handshakeRecent: boolean,
): Protection {
  if (!selected) return {
    state: "choose",
    title: "Choose a connection",
    explanation: "This machine has more than one tunnel. Pick the one you want to control.",
    next: "Choose a connection to continue",
  }
  if (!service) return {
    state: "checking",
    title: "Checking connection",
    explanation: "Reading the service and host network before making a protection claim.",
    next: "Please wait",
  }
  if (service.active !== "active" && !live && health?.guard.active === "active") return {
    state: "blocked",
    title: "Traffic blocked",
    explanation: "The tunnel is off and the guard is blocking internet traffic. Connect to restore access through Vallum.",
    next: "Connect",
  }
  if (service.active === "inactive" && !live && health?.route4_via_tunnel) return {
    state: "attention",
    title: "Route needs attention",
    explanation: "The service is stopped but an internet route still points through the tunnel. Traffic may be blocked.",
    next: "Inspect the host checks",
  }
  if (service.active === "inactive" && !live) return {
    state: "off",
    title: "Not connected",
    explanation: "Your normal internet connection is in use. Traffic is not protected by Vallum.",
    next: "Connect",
  }
  if (service.active !== "active" && !live) return {
    state: "attention",
    title: "Connection needs attention",
    explanation: `The tunnel service reports ${service.active}. Its routing and protection are not verified.`,
    next: "Inspect the host checks",
  }
  if (!health) return {
    state: "checking",
    title: "Checking traffic",
    explanation: "The service answered, but the host route and DNS checks have not completed.",
    next: "Please wait",
  }
  if (health.route4_via_tunnel) {
    const ipv6Outside = health.route6 !== null && !health.route6_via_tunnel
    const dnsOutside = health.expected_full && health.dns.length > 0 && !health.dns_via_tunnel
    if (ipv6Outside || dnsOutside) return {
      state: "leak",
      title: "Traffic may bypass the tunnel",
      explanation: ipv6Outside
        ? "IPv6 uses your normal connection. Your IPv4 tunnel does not protect that traffic."
        : "DNS lookups are not using the tunnel.",
      next: "Inspect the host checks",
    }
    if (!live) return {
      state: "attention",
      title: "Cannot verify protection",
      explanation: "Traffic is routed through the tunnel, but this console cannot read the daemon. The connection may be working; its status is unknown.",
      next: "Check console access",
    }
    if (!handshakeRecent) return {
      state: "attention",
      title: "Connection unverified",
      explanation: "Traffic is routed through Vallum, but no recent peer handshake confirms the connection is working.",
      next: "Inspect the host checks",
    }
    if (!health.expected_full) return {
      state: "private",
      title: "Private network connected",
      explanation: "The tunnel is reachable. This is not a verified full-internet connection.",
      next: "Inspect routing",
    }
    return {
      state: "protected",
      title: "Internet protected",
      explanation: "A recent peer handshake and host routing confirm the tunnel. IPv6 and DNS checks found no bypass.",
      next: "Disconnect",
    }
  }
  if (health.guard.active === "active") return {
    state: "blocked",
    title: "Traffic blocked",
    explanation: "The guard is active, but the tunnel does not carry your internet traffic.",
    next: "Inspect the host checks",
  }
  if (live && !health.expected_full) return {
    state: "private",
    title: "Private network connected",
    explanation: "Vallum is running in split-tunnel mode. Internet traffic uses your normal connection.",
    next: "Inspect routing",
  }
  return {
    state: "attention",
    title: "Not protected",
    explanation: service.active === "active"
      ? "The tunnel service is running, but internet traffic is not routed through it."
      : "The tunnel is not carrying your internet traffic.",
    next: "Inspect the host checks",
  }
}
