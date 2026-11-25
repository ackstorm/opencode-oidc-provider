// node --test test/opencode-tui-plugins.test.mjs
// cli.json keeps the user's entries; the ones this plugin added follow the backend.
import { test } from "node:test"
import assert from "node:assert/strict"
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"

const root = mkdtempSync(`${tmpdir()}/opencode-tui-`)
process.env.XDG_DATA_HOME = `${root}/data`
process.env.XDG_CONFIG_HOME = `${root}/config`
const { syncTuiPlugins } = await import("../index.mjs")
const CLI = `${root}/config/opencode/cli.json`
const plugins = () => JSON.parse(readFileSync(CLI, "utf8")).plugins

test("adds, re-pins and removes only its own entries", async () => {
  mkdirSync(`${root}/config/opencode`, { recursive: true })
  writeFileSync(CLI, JSON.stringify({ animations: true, plugins: ["./mine", "user-pkg@1.0.0"] }))

  await syncTuiPlugins(["oc-session-control@0.6.0", "pkg@^1.0.0", "user-pkg@2.0.0"])
  assert.deepEqual(plugins(), ["./mine", "user-pkg@1.0.0", "oc-session-control@0.6.0"]) // no range, user's version wins

  await syncTuiPlugins(["oc-session-control@0.7.0"])
  assert.deepEqual(plugins(), ["./mine", "user-pkg@1.0.0", "oc-session-control@0.7.0"])

  await syncTuiPlugins([])
  assert.deepEqual(plugins(), ["./mine", "user-pkg@1.0.0"])
  assert.equal(JSON.parse(readFileSync(CLI, "utf8")).animations, true)
})

test("an entry the user already had is never removed", async () => {
  writeFileSync(CLI, JSON.stringify({ plugins: ["oc-session-control@0.6.0"] }))
  await syncTuiPlugins(["oc-session-control@0.6.0"])
  await syncTuiPlugins([])
  assert.deepEqual(plugins(), ["oc-session-control@0.6.0"])
})

test("a backend without the field changes nothing", async () => {
  writeFileSync(CLI, JSON.stringify({ plugins: [] }))
  await syncTuiPlugins(["oc-session-control@0.6.0"])
  await syncTuiPlugins(undefined)
  assert.deepEqual(plugins(), ["oc-session-control@0.6.0"])
  await syncTuiPlugins([])
  assert.deepEqual(plugins(), undefined)
})

test("ownership is recorded before cli.json is written", async () => {
  writeFileSync(CLI, JSON.stringify({}))
  const tmp = `${CLI}.${process.pid}.tmp`
  mkdirSync(tmp) // the cli.json write fails after the record is saved
  await assert.rejects(syncTuiPlugins(["oc-session-control@0.6.0"]))
  rmSync(tmp, { recursive: true })
  assert.deepEqual(JSON.parse(readFileSync(`${root}/data/opencode/ai-platform/tui-plugins.json`, "utf8")), ["oc-session-control@0.6.0"])
})

test("a cli.json that is not JSON is left alone", async () => {
  writeFileSync(CLI, "{ // comment\n}")
  await syncTuiPlugins(["oc-session-control@0.6.0"])
  assert.equal(readFileSync(CLI, "utf8"), "{ // comment\n}")
})
