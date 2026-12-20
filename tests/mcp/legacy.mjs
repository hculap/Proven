// Independent stateful MCP client for a reviewed, credential-free Linux guest.
// Only reads evidence from an identified run. No CLI parser or product imports.
import {spawn} from "node:child_process"
import {createHash} from "node:crypto"
import {once} from "node:events"
import {appendFileSync, existsSync, mkdirSync, readFileSync, realpathSync, statSync, writeFileSync} from "node:fs"
import {isAbsolute, join, relative, resolve} from "node:path"
import {parseArgs} from "node:util"

const protocol = "2025-11-25"
const expectedTools = [
  "proven_check", "proven_contracts", "proven_describe", "proven_explain",
  "proven_goals", "proven_mutate", "proven_prove", "proven_report", "proven_test",
]
const safeKeys = [
  "HOME", "XDG_CACHE_HOME", "TMPDIR", "PATH", "LANG", "LC_ALL", "TZ",
  "PROVEN_AUTHORITY", "PROVEN_AUTHORITY_SHA256",
]
const credentials = /bearer\s+\S+|-----BEGIN [^-]*PRIVATE KEY|github_pat_|gh[pousr]_[A-Za-z0-9]{30,}|\/\.ssh\/|\/\.secrets\/|sk-[A-Za-z0-9]{25,}/i
const sha = bytes => createHash("sha256").update(bytes).digest("hex")
const fileSha = path => sha(readFileSync(path))
const digest = value => typeof value === "string" && /^[0-9a-f]{64}$/.test(value)
const same = (left, right) => JSON.stringify([...left].sort()) === JSON.stringify([...right].sort())
class Mismatch extends Error {}
function requireThat(condition, reason) {
  if (!condition) throw new Mismatch(reason)
}
function tick() {
  const value = Number(process.hrtime.bigint())
  requireThat(Number.isSafeInteger(value), "monotonic clock exceeds exact integer range")
  return value
}
function line(obj) {
  const string = JSON.stringify(obj) + "\n"
  requireThat(!credentials.test(string), "potentially sensitive capture")
  return Buffer.from(string)
}
function save(file, content) {
  const bytes = line(content)
  writeFileSync(file, bytes, {flag:"wx", mode:0o600})
  return sha(bytes)
}
function args() {
  const keys = ["cli", "plan", "app", "out", "plan-sha256"]
  const {values} = parseArgs({options:Object.fromEntries(keys.map(k => [k, {type:"string"}]))})
  const env = Object.fromEntries(safeKeys.filter(k => process.env[k]).map(k => [k, process.env[k]]))
  const {cli, app, plan, out} = values
  const authority = env.PROVEN_AUTHORITY
  for (const path of [app, cli, plan, authority]) {
    requireThat(isAbsolute(path) && realpathSync(path) === path, "require direct absolute paths")
  }
  requireThat(statSync(app).isDirectory() && resolve(out) === out, "invalid root or output")
  for (const file of [cli, plan, out, authority]) {
    requireThat(relative(app,file).startsWith("../"), "operator file in project")
  }
  requireThat(fileSha(plan) === values["plan-sha256"], "plan digest mismatch")
  const p = JSON.parse(readFileSync(plan, "utf8"))
  requireThat(p.mode === "read" && p.schemaVersion === 1 && Number.isInteger(p.index) && p.index >= 0, "read plan required")
  for (const name of ["session", "runId", "projectId", "goal", "propertyId", "operationId", "decision", "diagnosticCode"]) {
    requireThat(typeof p[name] === "string" && p[name].length > 0, "incomplete expectation")
  }
  for (const name of ["cliSha256", "snapshot", "contractSha256", "reportSha256"]) {
    requireThat(digest(p[name]), "missing expected digest")
  }
  const recheck = () => {
    requireThat(fileSha(plan) === values["plan-sha256"], "trusted plan changed")
    requireThat(fileSha(cli) === p.cliSha256, "CLI changed")
    requireThat(fileSha(authority) === env.PROVEN_AUTHORITY_SHA256, "authority changed")
  }
  recheck()
  requireThat(readFileSync(cli).subarray(0,4).toString("hex") === "7f454c46", "expected native CLI")
  mkdirSync(out, {mode:0o700})
  return {cli, app, out, p, env, recheck, planSha256:values["plan-sha256"]}
}

async function timed(promise) {
  let timer
  try {
    return await Promise.race([promise,new Promise((_,fail) => {
      timer = setTimeout(() => fail(new Error("timeout")),60000)
    })])
  } finally {clearTimeout(timer)}
}
async function* lines(source) {
  let data = Buffer.alloc(0)
  for await (const chunk of source) {
    data = Buffer.concat([data,chunk])
    requireThat(data.length <= 8*1024*1024, "oversize response")
    let next
    while ((next = data.indexOf(10)) !== -1) {
      yield data.subarray(0, next+1)
      data = data.subarray(next+1)
    }
  }
  requireThat(data.length === 0, "truncated response")
}

async function verify(config, record, child) {
  const {p, out} = config
  const reader = lines(child.stdout)
  const trace = join(out,"messages.jsonl")
  let seq = 0
  function log(side, label, bytes, obj) {
    const event = {index:seq++,atNs:tick(),side,case:label,bytes:bytes.length,sha256:sha(bytes),json:obj}
    appendFileSync(trace, line(event), {mode:0o600})
  }
  async function send(method, params, label = method, notify = false) {
    const req = {jsonrpc:"2.0",method,params}
    if (!notify) req.id = "client-" + seq
    const bytes = line(req)
    log("client",label,bytes,req)
    if (!child.stdin.write(bytes)) await timed(once(child.stdin,"drain"))
    if (notify) return
    const response = await timed(reader.next())
    requireThat(!response.done,"premature EOF")
    const msg = JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(response.value))
    log("server",label,response.value,msg)
    requireThat(msg.jsonrpc === "2.0" && msg.id === req.id && !msg.error && msg.result, "wrong JSON-RPC response")
    return msg.result
  }
  const init = await send("initialize",{
    protocolVersion:protocol, capabilities:{}, clientInfo:{name:"legacy-evidence-reader",version:"1"}
  })
  requireThat(init.protocolVersion === protocol && init.capabilities?.tools, "legacy negotiation")
  await send("notifications/initialized",{},"ready",true)
  await send("ping",{})
  const {tools} = await send("tools/list",{})
  requireThat(same(tools.map(t=>t.name),expectedTools), "wrong tool catalogue")
  for (const tool of tools) {
    requireThat(tool.inputSchema.additionalProperties === false && tool.outputSchema.properties.schemaVersion.const === 1, "wrong tool schema")
    requireThat(tool.inputSchema.$schema === "https://json-schema.org/draft/2020-12/schema","schema dialect")
  }
  record.schemasSha256 = save(join(out,"discovery.json"),{discovery:init,tools})
  const identity = {projectId:p.projectId,snapshot:p.snapshot}
  const run = {runId:p.runId}
  async function tool(name, fields={}, denial=null) {
    const input = name === "describe" ? fields : {...identity,...fields}
    const result = await send("tools/call",{name:"proven_"+name,arguments:input},denial || name)
    const obj = result.structuredContent
    requireThat(result.isError === Boolean(denial) && obj.schemaVersion === 1, "wrong tool status")
    requireThat(result.content.length === 1 && result.content[0].type === "text", "wrong legacy text representation")
    requireThat(JSON.stringify(JSON.parse(result.content[0].text)) === JSON.stringify(obj), "text and data disagree")
    if (denial) {
      requireThat(obj.exit === 3 && obj.diagnostics.some(d=>d.code===denial), "wrong refusal cause")
    } else {
      requireThat(obj.exit === 0 && obj.invocationId && obj.projectId === p.projectId && obj.snapshot === p.snapshot,"wrong result identity")
      if (fields.runId) {
        requireThat(obj.runId === p.runId && ["CURRENT","INCOMPLETE"].includes(obj.freshness),"wrong evidence")
      }
    }
    return obj
  }
  const {description} = await tool("describe")
  requireThat(same(description.operations,p.operations) && same(description.writable,p.writable),"unexpected scopes")
  const {contracts} = await tool("contracts",{operationId:p.operationId})
  const selected = contracts.filter(c=>c.operationId === p.operationId && c.propertyId === p.propertyId)
  requireThat(selected.length === 1 && selected[0].sha256 === p.contractSha256 && selected[0].formula,"wrong formula")
  const goals = await tool("goals",run)
  const detail = await tool("explain",{...run,index:p.index})
  for (const result of [goals,detail]) {
    requireThat(result.diagnostics.some(d=>d.code === p.diagnosticCode && d.goal === p.goal &&
      d.operationId === p.operationId && d.propertyId === p.propertyId && d.exit === 4 && d.logRef),"missing selected goal")
  }
  const report = await tool("report",run)
  requireThat(report.decision === p.decision && report.limitations.length > 0,"wrong decision or missing limitations")
  requireThat(report.artifacts.some(a=>a.path==="report.json" && a.sha256 === p.reportSha256),"report hash")
  const foreign = p.snapshot.startsWith("0") ? "1" : "0"
  await tool("contracts",{snapshot:foreign + p.snapshot.substring(1)},"STALE_SNAPSHOT")
  await tool("describe",{writePolicy:true},"UNSUPPORTED_ARGUMENT")
  child.stdin.end()
  requireThat((await timed(reader.next())).done,"extra response")
}

async function run(config) {
  const {p,cli,app,env,out,recheck,planSha256} = config
  const step = {name:"mcp",argv:[cli,"mcp"],startNs:tick()}
  const record = {
    schemaVersion:1,session:p.session,mode:p.mode,protocol,planSha256,
    authoritySha256:env.PROVEN_AUTHORITY_SHA256,binarySha256:p.cliSha256,steps:[step],
    scriptSha256:sha(readFileSync(new URL(import.meta.url))),runtimeSha256:fileSha(process.execPath),
    node:process.version,host:process.arch,clock:"CLOCK_MONOTONIC",startNs:step.startNs,status:"ERROR",
  }
  const child = spawn(cli,["mcp"],{cwd:app,env,shell:false,detached:true,stdio:"pipe"})
  step.pid = child.pid
  const logs = createHash("sha256")
  step.stderrBytes = 0
  child.stderr.on("data",chunk => {logs.update(chunk);step.stderrBytes+=chunk.length})
  child.stdin.on("error",()=>{step.streamError=true})
  const closing = once(child,"close")
  try {
    await verify(config,record,child)
    const [code] = await timed(closing)
    requireThat(code === 0 && !step.streamError,"CLI did not exit cleanly")
    recheck()
    record.status = "PASS"
  } catch (failure) {
    record.reason = failure instanceof Mismatch ? failure.message : failure.name
    process.exitCode = failure instanceof Mismatch ? 5 : 6
  } finally {
    if (child.pid && child.exitCode === null && child.signalCode === null) {
      child.stdin.end()
      child.stdout.resume()
      const terminate = setTimeout(() => {
        process.kill(-child.pid,"SIGKILL")
        step.forced=true
      },5000)
      try { await timed(closing) } finally { clearTimeout(terminate) }
    }
    step.finishNs = tick()
    step.status = child.exitCode
    step.stderrSha256 = logs.digest("hex")
    record.finishNs=step.finishNs
    const trace = join(out,"messages.jsonl")
    if (existsSync(trace)) record.transcriptSha256 = fileSha(trace)
    save(join(out,"session.json"),record)
    console.log(JSON.stringify({session:p.session,status:record.status,mode:p.mode}))
  }
}

await run(args())
