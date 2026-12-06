import assert from "node:assert/strict"
import { after, before, test } from "node:test"
import { chromium } from "playwright"
import { createServer } from "vite"

let server
let browser
let url

before(async () => {
  server = await createServer({ server: { host: "127.0.0.1", port: 0 } })
  await server.listen()
  url = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch()
})

after(async () => {
  await browser?.close()
  await server?.close()
})

const now = Math.floor(Date.now() / 1000)
const peer = {
  name: "wingman-vps", fingerprint: "abc123", public_line: "vallum-test",
  endpoint: "107.175.238.82:51820", allowed_ips: ["0.0.0.0/0"],
  keepalive: 25, last_handshake_sec: now - 25, last_handshake_nsec: 0,
  tx_bytes: 1024, rx_bytes: 2048, window_sent: 3, window_received: 3,
  last_received_ms: 100, last_sent_ms: 100, dropped_no_session: 0,
  dropped_replay: 0, dropped_allowed_ips: 0, dropped_after_auth: 0,
  reinit_offered: 0, last_rejected_source: null, epoch: 1,
  rotating: false, valid_until: null, has_preshared_key: true,
}
const snapshot = {
  interface: "laptop", addresses: ["10.7.0.2/24"], listen_port: 51820,
  carrier: "udp", suite: "0x0003", fwmark: null, fingerprint: "abc123",
  public_line: "vallum-test", offload: false, batching: true,
  expected_egress: "full", peers: [peer],
  counters: {
    datagrams_sent: 20, datagrams_failed: 0, packets_delivered: 10,
    packets_failed: 0, established: 1, refusals: 0, reassembled: 0,
    fragments_dropped: 0, dropped_malformed: 0, dropped_unknown_index: 0,
    fragments_rate_limited: 0, handshake_dropped_no_mac: 0,
    handshake_dropped_unidentifiable: 0, handshake_dropped_unknown_peer: 0,
    handshake_dropped_endpoint_conflict: 0, handshake_dropped_stale: 0,
  },
}
const baseHealth = {
  unit: "vallum@laptop", interface: "laptop",
  route4: "laptop", route4_via_tunnel: true,
  route6: null, route6_via_tunnel: false,
  dns: ["10.7.0.1"], dns_via_tunnel: true,
  expected_full: true, interface_present: true,
  unit_active: "active", restarts: 0, last_death: "",
  guard: { unit: "vallum-guard@laptop", active: "inactive" },
  quick: { unit: "vallum-quick@laptop", active: "inactive" },
}
const pathFor = (name) => `/run/vallum/${name}.sock`

async function render({ targets = ["laptop"], name = "laptop", health = baseHealth, active = true, live = true, viewport }) {
  const page = await browser.newPage({ viewport: viewport ?? { width: 1280, height: 850 } })
  const failures = []
  let serviceWrites = 0
  page.on("pageerror", (error) => failures.push(error.message))
  await page.route("**/api/**", (route) => {
    const path = new URL(route.request().url()).pathname
    const json = (value) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(value) })
    if (path === "/api/targets") return json(targets.map((target) => ({
      name: target, path: pathFor(target), active: target === name && active,
    })))
    if (path === "/api/interfaces") return json(live ? [{ name, path: pathFor(name) }] : [])
    if (path === "/api/preflight") return json({
      vallum: true, quick: true, panic: true, deadman: true, unit: true,
      config: true, sockets: live ? 1 : 0, runtime_dir: "/run/vallum",
      runtime_mode: "0770", runtime_group: 0,
    })
    if (path === "/api/select") return json({ ok: true })
    if (path === "/api/service") {
      if (route.request().method() === "POST") serviceWrites += 1
      return json(route.request().method() === "POST"
        ? { message: "Service changed" }
        : { unit: `vallum@${name}`, active: active ? "active" : "inactive", enabled: "disabled" })
    }
    if (path === "/api/health") return json(health)
    if (path === "/api/cmd/suggestions") return json({ suggestions: [] })
    if (path === "/api/stream") return route.fulfill({
      status: 200, headers: { "content-type": "text/event-stream" },
      body: `data: ${JSON.stringify({ ok: live, error: null, data: live ? snapshot : null })}\n\n`,
    })
    return route.fulfill({ status: 503, body: "Not part of this fixture" })
  })
  await page.goto(url)
  return { page, failures, writes: () => serviceWrites }
}

test("more than one connection requires a choice; switching never starts a service", async () => {
  const { page, failures, writes } = await render({ targets: ["laptop", "vallum0"], live: false })
  await page.getByRole("heading", { name: "Choose a connection" }).waitFor()
  assert.equal(await page.getByRole("button", { name: "Connect", exact: true }).count(), 0)
  await page.getByLabel("Choose which connection to control").selectOption(pathFor("vallum0"))
  await page.getByRole("heading", { name: "Checking connection" }).waitFor()
  assert.equal(writes(), 0)
  assert.deepEqual(failures, [])
  await page.close()
})

test("verified, leaking and blocked are different answers with safe next actions", async () => {
  const { page, failures, writes } = await render({})
  await page.getByRole("heading", { name: "Internet protected" }).waitFor()
  await page.getByRole("button", { name: "Disconnect", exact: true }).click()
  assert.equal(writes(), 0)
  await page.getByRole("button", { name: "Confirm disconnect" }).click()
  assert.equal(writes(), 1)
  assert.deepEqual(failures, [])
  await page.close()

  const leaking = await render({ health: { ...baseHealth, route6: "wlp0s20f3" } })
  await leaking.page.getByRole("heading", { name: "Traffic may bypass the tunnel" }).waitFor()
  assert.equal(await leaking.page.getByRole("button", { name: "Connect", exact: true }).count(), 0)
  assert.deepEqual(leaking.failures, [])
  await leaking.page.close()

  const blocked = await render({
    active: false, live: false,
    health: { ...baseHealth, route4: "wlp0s20f3", route4_via_tunnel: false, guard: { unit: "vallum-guard@laptop", active: "active" } },
  })
  await blocked.page.getByRole("heading", { name: "Traffic blocked" }).waitFor()
  assert.equal(await blocked.page.getByRole("button", { name: "Connect", exact: true }).count(), 1)
  assert.deepEqual(blocked.failures, [])
  await blocked.page.close()
})

test("keyboard navigation and the main action remain usable on a phone", async () => {
  const { page, failures } = await render({
    live: false, active: false, viewport: { width: 390, height: 844 },
    health: { ...baseHealth, route4: "wlp0s20f3", route4_via_tunnel: false },
  })
  await page.getByRole("heading", { name: "Not connected" }).waitFor()
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true)
  const connect = page.getByRole("button", { name: "Connect", exact: true })
  assert.ok((await connect.boundingBox()).height >= 44)
  await page.getByRole("button", { name: "Overview" }).focus()
  await page.keyboard.press("Tab")
  assert.equal(await page.evaluate(() => document.activeElement?.textContent?.trim()), "Devices")
  assert.deepEqual(failures, [])
  await page.close()
})

test("connected device, monitoring, and settings sections remain reachable", async () => {
  const { page, failures } = await render({})
  await page.getByRole("heading", { name: "Internet protected" }).waitFor()
  for (const section of ["Devices", "Monitoring", "Settings"]) {
    await page.getByRole("button", { name: section, exact: true }).click()
    await page.getByRole("button", { name: section, exact: true }).waitFor()
    await page.waitForTimeout(400)
    if (process.env.VALLUM_UI_SCREENSHOTS) {
      await page.screenshot({ path: `${process.env.VALLUM_UI_SCREENSHOTS}/${section.toLowerCase()}.png` })
    }
  }
  assert.deepEqual(failures, [])
  await page.close()
})
