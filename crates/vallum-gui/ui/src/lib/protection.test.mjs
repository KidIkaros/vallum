import assert from "node:assert/strict"
import test from "node:test"
import { protectionState } from "./protection.ts"

const service = { unit: "vallum@laptop", active: "active", enabled: "disabled" }
const health = {
  interface: "laptop", route4_via_tunnel: true, route4: "laptop",
  route6: null, route6_via_tunnel: false, dns: ["10.7.0.1"],
  dns_via_tunnel: true, expected_full: true,
  guard: { active: "inactive" },
}

test("no choice never asserts a protection state", () => {
  assert.equal(protectionState(health, service, true, false, true).state, "choose")
})
test("a live daemon and verified host route are both required", () => {
  assert.equal(protectionState(health, service, true, true, true).state, "protected")
  assert.equal(protectionState(health, service, true, true, false).state, "attention")
  assert.equal(protectionState(health, service, false, true, true).state, "attention")
  assert.equal(protectionState(null, service, true, true, true).state, "checking")
})
test("ipv6 and DNS bypass override a healthy IPv4 tunnel", () => {
  assert.equal(protectionState({ ...health, route6: "wlp0s20f3" }, service, true, true, true).state, "leak")
  assert.equal(protectionState({ ...health, dns_via_tunnel: false }, service, true, true, true).state, "leak")
})
test("split mode does not claim protected internet", () => {
  assert.equal(protectionState({
    ...health, route4_via_tunnel: false, expected_full: false,
  }, service, true, true, true).state, "private")
})
test("off and guard-blocked states do not claim protection", () => {
  const stopped = { ...service, active: "inactive" }
  assert.equal(protectionState({
    ...health, route4_via_tunnel: false,
  }, stopped, false, true, false).state, "off")
  assert.equal(protectionState(health, stopped, false, true, false).state, "attention")
  assert.equal(protectionState({
    ...health, guard: { active: "active" },
  }, stopped, false, true, false).state, "blocked")
  assert.equal(protectionState({
    ...health, route4_via_tunnel: false, guard: { active: "active" },
  }, service, false, true, false).state, "blocked")
  assert.equal(protectionState(health, { ...service, active: "failed" }, false, true, false).state, "attention")
})
