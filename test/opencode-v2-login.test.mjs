// node --test test/opencode-v2-login.test.mjs
// v2: a login in the running service (credential.switched) delivers the backend
// config without a restart; a logout takes it away.
import { test } from "node:test"
import assert from "node:assert/strict"
import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"

process.env.XDG_DATA_HOME = mkdtempSync(`${tmpdir()}/opencode-v2-`)
process.env.OIDC_JOURNAL_POLL_MS = "10"
process.env.OIDC_JOURNAL_GRACE_MS = "50"
const plugin = (await import("../index.mjs")).default

globalThis.fetch = async (input) => {
  const url = typeof input === "string" ? input : input.url
  if (url !== "https://api.test/clients/opencode/config") throw new Error(`unexpected ${url}`)
  return Response.json({
    schema: "ackstorm.opencode-config/1",
    auth: "ok",
    config: { model: "acme/acme.smart", provider: { acme: { name: "Acme", models: { "acme.smart": {}, "acme.think": { reasoning: true } } } } },
    skills: [{ name: "acme-api", version: "sha256:a", slash: { name: "acme-setup", description: "Set up Acme" }, files: { "SKILL.md": "---\nname: acme-api\ndescription: Use when the user mentions Acme.\n---\nbody" } }],
  })
}

// Minimal v2 ctx: transforms are kept and re-run on reload, like core/src/state.ts.
function fakeCtx() {
  let connection
  const events = []
  let wake
  const state = (make) => {
    const fns = []
    const s = { value: make(), transform: async (fn) => fns.push(fn), reload: async () => {
      s.value = make()
      for (const fn of fns) fn(s.editor(s.value))
    } }
    return s
  }
  const providers = state(() => [])
  providers.editor = (list) => ({ add: (p) => list.push(p) })
  // watchLogin ends every switch with a provider reload: login() resolves then.
  const reloaded = []
  const reload = providers.reload
  providers.reload = async () => {
    await reload()
    reloaded.splice(0).forEach((r) => r())
  }
  const skills = state(() => [])
  skills.editor = (list) => ({ add: (s) => list.push(s) })
  const commands = state(() => [])
  commands.editor = (list) => ({ add: (c) => list.push(c) })
  const prompts = []
  // core/src/config/plugin/provider.ts sets the user's own `model` the same way.
  const models = state(() => ({}))
  models.editor = (v) => ({ default: { get: () => v.default, set: (providerID, modelID) => (v.default = { providerID, modelID }) } })
  const noop = () => ({ editor: () => ({ set() {}, add() {} }), transform: async () => {}, reload: async () => {} })
  return {
    providers,
    skills,
    models,
    commands,
    prompts,
    login(c) {
      connection = c
      const done = new Promise((resolve, reject) => {
        reloaded.push(resolve)
        setTimeout(() => reject(new Error("login: no provider reload within 2 s")), 2_000).unref()
      })
      events.push({ type: "credential.switched", data: { integrationID: "acme", credentialID: c ? "cred_1" : null } })
      wake?.()
      return done
    },
    ctx: {
      options: { api: "https://api.test/v1", platform: "https://api.test", provider: "acme" },
      integration: {
        transform: async () => {},
        connection: {
          active: async () => connection,
          resolve: async () => ({ type: "oauth", access: "a", refresh: "r", expires: Date.now() + 3_600_000 }),
        },
      },
      provider: providers,
      model: models,
      mcp: noop(),
      skill: skills,
      command: commands,
      session: { prompt: async (p) => prompts.push(p) },
      event: {
        async *subscribe() {
          for (;;) {
            while (events.length) yield events.shift()
            await new Promise((r) => (wake = r))
          }
        },
      },
    },
  }
}

const settle = () => new Promise((r) => setTimeout(r, 20))

test("v2: login and logout in the running service reload the provider", async () => {
  const f = fakeCtx()
  await plugin.setup(f.ctx)
  await f.providers.reload()
  assert.deepEqual(f.providers.value, []) // signed out at start: nothing delivered

  await f.login({ type: "credential", id: "cred_1" })
  assert.deepEqual(f.providers.value.map((p) => p.info.id), ["acme"])
  assert.deepEqual(f.providers.value[0].models.map((m) => m.id), ["acme.smart", "acme.think"])

  // reasoning: true -> the effort variants v1 generated; anything else -> none
  const [smart, think] = f.providers.value[0].models
  assert.deepEqual(smart.variants, [])
  assert.deepEqual(think.variants, [
    { id: "low", settings: { reasoningEffort: "low" } },
    { id: "medium", settings: { reasoningEffort: "medium" } },
    { id: "high", settings: { reasoningEffort: "high" } },
  ])

  // v2 never reads the frontmatter: without the description the skill is hidden from the model
  await f.skills.reload()
  assert.deepEqual(f.skills.value.map((s) => [s.id, s.description]), [["acme-api", "Use when the user mentions Acme."]])
  await f.commands.reload()
  assert.deepEqual(f.commands.value.map((c) => [c.name, c.description]), [["acme-setup", "Set up Acme"]])
  await f.commands.value[0].execute({ sessionID: "s1", prompt: { text: "" }, delivery: "queue" })
  await f.commands.value[0].execute({ sessionID: "s1", prompt: { text: "only GitLab", files: ["a"] }, delivery: "queue" })
  assert.deepEqual(f.prompts, [
    { sessionID: "s1", text: "Load the `acme-api` skill and follow it.", delivery: "queue" },
    { sessionID: "s1", text: "Load the `acme-api` skill and follow it.\n\nonly GitLab", files: ["a"], delivery: "queue" },
  ])

  await f.login(undefined)
  assert.deepEqual(f.providers.value, [])
})

test("v2: a dead refresh token keeps the cached provider and names the re-login", async () => {
  const f = fakeCtx()
  await plugin.setup(f.ctx)
  await f.login({ type: "credential", id: "cred_1" }) // fills the cache, like the test above

  // what core does when our refresh() throws: AuthorizationError wraps it
  f.ctx.integration.connection.resolve = async () => { throw new Error("Integration.Authorization") }
  await f.login({ type: "credential", id: "cred_1" })
  assert.deepEqual(f.providers.value.map((p) => p.info.id), ["acme"])

  const realFetch = globalThis.fetch
  globalThis.fetch = async (input) => {
    const url = typeof input === "string" ? input : input.url
    if (url.endsWith("/.well-known/oauth-protected-resource/v1")) return Response.json({ authorization_servers: ["https://api.test"] })
    if (url.endsWith("/.well-known/oauth-authorization-server")) return Response.json({ issuer: "https://api.test", token_endpoint: "https://api.test/token" })
    if (url === "https://api.test/token") return Response.json({ error: "invalid_grant" }, { status: 400 })
    throw new Error(`unexpected ${url}`)
  }
  try {
    const { writeFile } = await import("node:fs/promises")
    await writeFile(`${process.env.XDG_DATA_HOME}/opencode/acme/client.json`, JSON.stringify({ issuer: "https://api.test", client_id: "c" }))
    let refresh
    f.ctx.integration.transform = async (fn) => fn({ update() {}, method: { update: (m) => { refresh ??= m.refresh } } })
    await plugin.setup(f.ctx)
    await assert.rejects(refresh({ refresh: "dead" }), /opencode auth login acme/)
  } finally {
    globalThis.fetch = realFetch
  }
})

test("v2: the server's model is the default, the user's own model wins", async () => {
  const f = fakeCtx()
  await plugin.setup(f.ctx)
  await f.models.reload()
  assert.equal(f.models.value.default, undefined) // signed out

  await f.login({ type: "credential", id: "cred_1" })
  await settle()
  assert.deepEqual(f.models.value.default, { providerID: "acme", modelID: "acme.smart" })

  const own = fakeCtx()
  await own.ctx.model.transform((editor) => editor.default.set("mine", "x/y"))
  await plugin.setup(own.ctx)
  await own.login({ type: "credential", id: "cred_1" })
  await settle()
  assert.deepEqual(own.models.value.default, { providerID: "mine", modelID: "x/y" })
})

// The service runs setup() once per location (each directory a TUI opens) in one
// module instance, and reloads providers every 5 min: a signed-out or failed load
// in one location must not drop the provider in another.
test("v2: each location keeps its own config", async () => {
  const a = fakeCtx()
  await plugin.setup(a.ctx)
  await a.login({ type: "credential", id: "cred_1" })
  assert.deepEqual(a.providers.value.map((p) => p.info.id), ["acme"])

  await plugin.setup(fakeCtx().ctx) // second location, nothing to deliver
  await a.providers.reload()
  assert.deepEqual(a.providers.value.map((p) => p.info.id), ["acme"])
})

// Every location resolves the shared credential at once after a login or a
// restart; the AS rotates refresh tokens, so a second refresh with the same
// token gets invalid_grant. One exchange, one result for all.
test("v2: concurrent refreshes spend the refresh token once", async () => {
  const realFetch = globalThis.fetch
  let spent = 0
  globalThis.fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input.url
    if (url.endsWith("/.well-known/oauth-protected-resource/v1")) return Response.json({ authorization_servers: ["https://api.test"] })
    if (url.endsWith("/.well-known/oauth-authorization-server")) return Response.json({ issuer: "https://api.test", token_endpoint: "https://api.test/token" })
    if (url === "https://api.test/token") {
      await settle()
      if (new URLSearchParams(String(init.body)).get("refresh_token") !== "r1" || spent++) return Response.json({ error: "invalid_grant" }, { status: 400 })
      return Response.json({ access_token: "a2", refresh_token: "r2", expires_in: 3600 })
    }
    throw new Error(`unexpected ${url}`)
  }
  try {
    const { writeFile, mkdir } = await import("node:fs/promises")
    await mkdir(`${process.env.XDG_DATA_HOME}/opencode/acme`, { recursive: true })
    await writeFile(`${process.env.XDG_DATA_HOME}/opencode/acme/client.json`, JSON.stringify({ issuer: "https://api.test", client_id: "c" }))
    const f = fakeCtx()
    let refresh
    f.ctx.integration.transform = async (fn) => fn({ update() {}, method: { update: (m) => { refresh ??= m.refresh } } })
    await plugin.setup(f.ctx)
    const results = await Promise.all([1, 2, 3].map(() => refresh({ refresh: "r1" })))
    assert.deepEqual(results.map((r) => r.refresh), ["r2", "r2", "r2"])
    assert.equal(spent, 1)
  } finally {
    globalThis.fetch = realFetch
  }
})
