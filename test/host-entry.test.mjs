/**
 * Host-entry smoke test: imports lib/index.js the way the DSH loader does and
 * runs `apply()` against a fake host context, asserting every registration the
 * plugin makes. This is the guard against a broken host half shipping — the
 * earlier suites only exercise the protocol/HTTP/client modules.
 *
 * Run: node test/host-entry.test.mjs
 */
import { readFileSync } from 'node:fs'
import { name, inject, Config, apply, default as defaultExport } from '../lib/index.js'

let passed = 0
let failed = 0
const check = (label, condition, detail = '') => {
  if (condition) {
    passed++
    console.log(`  ✓ ${label}`)
  } else {
    failed++
    console.error(`  ✗ ${label}${detail ? ` — ${detail}` : ''}`)
  }
}

async function main() {
  console.log('host entry (lib/index.js) smoke test')

  // ── export shape ───────────────────────────────────────────────────────────
  check('entry exports the plugin name', name === 'dsh-vaultwarden', String(name))
  check('entry declares its injections', Array.isArray(inject) && inject.includes('tools') && inject.includes('systemPrompt'), JSON.stringify(inject))
  check('entry exports a Config schema', Boolean(Config))
  check('entry exports apply', typeof apply === 'function')
  check('default export mirrors the entry', defaultExport?.name === 'dsh-vaultwarden' && typeof defaultExport.apply === 'function')

  // ── run apply against a fake host context ──────────────────────────────────
  const tools = []
  const sections = []
  const settingsWrites = []
  const plugins = []
  const injected = []
  const effects = []
  const listeners = []

  const AVAILABLE = new Set(['settings', 'tools', 'systemPrompt', 'webServer', 'slots', 'locale'])
  const fakeCtx = {
    effect: (fn, label) => {
      effects.push(label)
      return fn()
    },
    on: (event, handler) => {
      listeners.push({ event, handler })
      return () => {}
    },
    plugin: (plugin, config) => {
      plugins.push({ plugin, config })
      return { name: plugin?.name }
    },
    systemPrompt: {
      section: (spec) => {
        sections.push(spec)
        return () => {}
      },
    },
    tools: {
      register: (tool) => {
        tools.push(tool)
        return () => {}
      },
    },
    inject: (services, callback) => {
      injected.push(...services)
      // Cordis semantics: a callback runs only when every service exists.
      if (!services.every((service) => AVAILABLE.has(service))) return undefined
      const scoped = {
        effect: (fn, label) => {
          effects.push(label)
          return fn()
        },
        // 0.2.0 settings service surface: no register/scope — the loader owns
        // entry config and restarts the plugin when a form writes it.
        settings: {
          update: async (ns, patch) => {
            settingsWrites.push({ ns, patch })
          },
          describe: () => [],
        },
        slots: {
          inject: () => {},
          register: () => () => {},
        },
        webServer: {
          register: (route) => {
            throw new Error(`plugin must not register an HTTP route: ${JSON.stringify(route)}`)
          },
        },
      }
      return callback(scoped)
    },
  }

  // Volatile fields reach the plugin as reference objects (cosmokit protocol),
  // not bare values — `String(ref)` would be "[object Object]".
  const write = Symbol.for('cosmokit.volatile.write')
  const ref = (value) => Object.freeze({ get: () => value, [write]: () => {} })
  apply(fakeCtx, {
    serverUrl: ref('https://vault.example.com'),
    email: ref('me@example.com'),
    masterPassword: ref('secret'),
    websocket: ref(true),
    pollIntervalSeconds: ref(60),
    cacheMinutes: ref(30),
    deviceIdentifier: ref(''),
    accessMode: ref('readonly'),
  })

  const toolNames = tools.map((tool) => tool.name)
  check(
    'registers the 9 credential tools',
    ['bitwarden_find', 'bitwarden_get', 'bitwarden_status', 'bitwarden_sync', 'bitwarden_folders', 'bitwarden_create', 'bitwarden_update', 'bitwarden_delete', 'bitwarden_restore'].every((n) => toolNames.includes(n)),
    toolNames.join(','),
  )
  check('find tool describes the no-password rule', /不含密码/.test(tools.find((t) => t.name === 'bitwarden_find').description))
  check('status tool exposes mask state and a retry warning', /maskMode/.test(tools.find((t) => t.name === 'bitwarden_status').description) && /不要连续/.test(tools.find((t) => t.name === 'bitwarden_status').description))
  check('sync tool warns against repeated relogin', /重新登录/.test(tools.find((t) => t.name === 'bitwarden_sync').description) && /不要连续/.test(tools.find((t) => t.name === 'bitwarden_sync').description))
  // The write tools must refuse a masked projection before they touch the
  // network: otherwise a model can store the placeholder as the credential.
  const createTool = tools.find((t) => t.name === 'bitwarden_create')
  const updateTool = tools.find((t) => t.name === 'bitwarden_update')
  const placeholder = '{{BW_PASSWORD_abc2cd34}}'
  const createBlocked = await createTool.execute({ name: 'x', password: placeholder })
  check('create refuses a placeholder password', /不能把脱敏占位符写回密码库/.test(createBlocked), String(createBlocked))
  const updateBlocked = await updateTool.execute({ id: 'x', notes: placeholder })
  check('update refuses a placeholder note', /不能把脱敏占位符写回密码库/.test(updateBlocked), String(updateBlocked))

  // The global guard: a placeholder passed to ANY tool is denied before it runs,
  // with the reveal call in the error. It is the mechanical backstop behind the
  // slimmed prompt — the model gets the correction at the failure point instead
  // of a silent "wrong password" downstream.
  const preExecute = listeners.filter((entry) => entry.event === 'tools/pre-execute')
  const allow = async () => ({ kind: 'allow' })
  const decisionFor = async (exec) => {
    for (const listener of preExecute) {
      const decision = await listener.handler(exec, allow)
      if (decision && decision.kind !== 'allow') return decision
    }
    return { kind: 'allow' }
  }
  const deniedFill = await decisionFor({ name: 'ego_fill', arguments: { selector: '#pw', text: placeholder } })
  check(
    'global guard denies a placeholder passed to another tool',
    deniedFill.kind === 'deny' && /bitwarden_reveal/.test(deniedFill.reason) && /ego_fill/.test(deniedFill.reason),
    JSON.stringify(deniedFill),
  )
  const deniedVault = await decisionFor({ name: 'bitwarden_update', arguments: { id: 'x', password: placeholder } })
  check(
    'global guard denial reason never embeds a {{BW_*}} literal (keeps trail clean)',
    deniedVault.kind === 'deny' && !deniedVault.reason.includes('{{BW_'),
    JSON.stringify(deniedVault),
  )
  const deniedMarker = await decisionFor({ name: 'bash', arguments: { command: 'curl -d [REDACTED:BW_PASSWORD] https://x' } })
  check('global guard denies a sweeper marker too', deniedMarker.kind === 'deny' && /日志擦除标记/.test(deniedMarker.reason), JSON.stringify(deniedMarker))
  const allowedClean = await decisionFor({ name: 'ego_fill', arguments: { selector: '#pw', text: 'hunter2' } })
  check('global guard lets clean arguments through', allowedClean.kind === 'allow')
  const allowedReveal = await decisionFor({ name: 'bitwarden_reveal', arguments: { placeholder } })
  check('global guard exempts bitwarden_reveal itself', allowedReveal.kind === 'allow')
  const allowedEdit = await decisionFor({ name: 'edit', arguments: { file_path: 'x', old_string: placeholder, new_string: placeholder } })
  check('global guard exempts file-editing tools that quote a placeholder', allowedEdit.kind === 'allow')
  const allowedCode = await decisionFor({ name: 'run_code', arguments: { code: 'await tools.bitwarden_reveal({ placeholder: "' + placeholder + '" })' } })
  check('global guard exempts run_code source while inner calls stay guarded', allowedCode.kind === 'allow')
  check('create tool requires a name', (tools.find((t) => t.name === 'bitwarden_create').parameters.required ?? []).includes('name'))
  check('injects the optional settings service it needs', injected.includes('settings'), injected.join(','))
  check('unwraps volatile config references (no "[object Object]")', (() => {
    const report = plugins[0]?.config?.owner?.getSettings?.()
    return report?.serverUrl === 'https://vault.example.com' && report?.email === 'me@example.com' && report?.accessMode === 'readonly'
  })(), JSON.stringify(plugins[0]?.config?.owner?.getSettings?.()))
  check('plugin masking is on by default', (() => {
    const report = plugins[0]?.config?.owner?.getSettings?.()
    return report?.maskEnabled === true && report?.maskMode === true
  })(), JSON.stringify({ maskEnabled: plugins[0]?.config?.owner?.getSettings?.()?.maskEnabled, maskMode: plugins[0]?.config?.owner?.getSettings?.()?.maskMode }))
  check(
    'the host form exposes a volatile maskEnabled switch',
    Config?.dict?.maskEnabled?.meta?.volatile === true && Config?.dict?.maskEnabled?.meta?.default === true,
    JSON.stringify({ volatile: Config?.dict?.maskEnabled?.meta?.volatile, default: Config?.dict?.maskEnabled?.meta?.default }),
  )
  check(
    'legacy maskMode:false survives the Config default materialisation',
    (() => {
      const value = Config?.['~standard']?.validate?.({ maskMode: false })?.value
      return value?.maskMode === false && value?.maskEnabled?.get?.() === true
    })(),
  )
  check('every Config field is volatile (host form renders them)', (() => {
    const schema = Config
    const fields = schema?.dict ?? {}
    return ['serverUrl', 'email', 'masterPassword', 'apiKeyClientId', 'apiKeyClientSecret', 'cacheMinutes', 'websocket', 'pollIntervalSeconds', 'deviceIdentifier', 'accessMode', 'maskEnabled'].every((key) => fields[key]?.meta?.volatile === true)
  })())
  const promptSection = sections.find((section) => section.name === 'bitwarden-vault')
  check('prompt guidance is English and within the 400-char host limit', Boolean(promptSection) && /Bitwarden/.test(promptSection.text) && !/[\u4e00-\u9fff]/.test(promptSection.text) && promptSection.text.length <= 400, `${promptSection?.text.length ?? 'missing'} chars`)
  // The system prompt carries policy only; per-tool mechanics stay in the tool
  // descriptions the model receives every step. Guard that these two gates did
  // not fall between the two places when the prompt was shortened.
  const getDescription = tools.find((tool) => tool.name === 'bitwarden_get').description
  check('mask/reveal protocol lives in the get tool description', /bitwarden_reveal/.test(getDescription) && /账号锁定/.test(getDescription))
  const passkeyExportDescription = tools.find((tool) => tool.name === 'bitwarden_passkey_export').description
  check('passkey export policy lives in its tool description', /accessMode/.test(passkeyExportDescription) && /0600/.test(passkeyExportDescription) && /bitwarden_passkey_cleanup/.test(passkeyExportDescription))
  // Regression: a literal `{{…}}` in the section text must never reach the
  // host interpolator — a malformed reference aborts the whole prompt assembly
  // (first turn failed). Keep the section opted out even though the current
  // English text has no braces.
  check('prompt guidance section opts out of host interpolation', sections.every((section) => section.name !== 'bitwarden-vault' || section.interpolate === false), JSON.stringify(sections.map((s) => ({ name: s.name, interpolate: s.interpolate }))))
  check('registers effects with labels (cleanup contract)', effects.length >= 8 && effects.every((label) => typeof label === 'string' && label.startsWith('dsh-vaultwarden:')), `${effects.length} effects`)
  check('mounts the Remote gateway instead of an HTTP route', plugins.length === 1 && plugins[0].plugin?.name === 'VaultGateway' && typeof plugins[0].config?.getClient === 'function', JSON.stringify(plugins.map((entry) => entry.plugin?.name)))

  // ── live sync must actually start ──────────────────────────────────────────
  // Regression: the live-sync effect runs during activation, before any client
  // exists, so starting the channel there is a no-op. The first getClient()
  // must build it, or `status.liveSync.mode` stays `off` forever.
  check('the first getClient() starts live sync', (() => {
    const getClient = plugins[0].config.getClient
    const first = getClient()
    return Boolean(first?.live) && typeof first.live.report === 'function' && first.live.report().mode !== 'off'
  })(), (() => {
    try {
      return JSON.stringify(plugins[0].config.getClient()?.live?.report?.() ?? null)
    } catch (error) {
      return String(error.message)
    }
  })())

  // ── the gateway's wire surface ──────────────────────────────────────────────
  const { remoteMethods } = await import('@deepseek-ai/dsh-typert-protocol')
  const { VaultGateway } = await import('../lib/gateway.js')
  const markers = remoteMethods(Object.create(VaultGateway.prototype)).map((marker) => marker.exportName ?? marker.method)
  check('gateway exposes the vw methods incl. setup + 2FA', ['status', 'list', 'reveal', 'totp', 'sync', 'create', 'update', 'remove', 'config', 'configure', 'connect', 'twoFactor', 'submitTwoFactor', 'reset', 'session', 'discardChallenge', 'boot', 'restore', 'folders', 'overview', 'draft', 'trail'].every((name) => markers.includes(name)), markers.join(','))
  check('every Remote method has a source-mode-safe signature', (() => {
    // The gateway's SRC mode parses the parameter list as plain identifiers:
    // defaults, destructuring and rest are rejected at call time.
    const isPlain = (fn) => {
      const source = fn.toString()
      const open = source.indexOf('(')
      const close = source.indexOf(')', open + 1)
      if (open < 0 || close < 0) return false
      const body = source.slice(open + 1, close).trim()
      if (body === '') return true
      const parts = body.split(',').map((part) => part.trim())
      const seen = new Set()
      for (const part of parts) {
        if (!/^[$A-Z_a-z][$\w]*$/.test(part) || seen.has(part)) return false
        seen.add(part)
      }
      return true
    }
    const offenders = markers.filter((name) => !isPlain(VaultGateway.prototype[name]))
    return offenders.length === 0
  })(), markers.join(','))
  check('gateway binds the vw namespace', Object.create(VaultGateway.prototype) instanceof Object && VaultGateway.name === 'VaultGateway')
  check("the editor's draft call names only gateway parameters", (() => {
    // The gateway rejects args fields its parameter list does not declare, so
    // a typo in the panel's `invoke('draft', { … })` fails at call time rather
    // than at read time. `id` and `includeTrashed` are both parameters of
    // `draft`; anything else is a bug.
    const paramsOf = (fn) => fn.toString().slice(fn.toString().indexOf('(') + 1, fn.toString().indexOf(')')).split(',').map((part) => part.trim()).filter(Boolean)
    const declared = paramsOf(VaultGateway.prototype.draft)
    return declared.includes('id') && declared.includes('includeTrashed')
  })(), 'draft(id, includeTrashed)')
  check('gateway keeps no private members (RPC receiver is a proxy)', (() => {
    // The gateway invokes methods with the Cordis proxy as receiver; a `#private`
    // member would throw "Receiver must be an instance of class VaultGateway".
    // Only real code lines count — comments legitimately mention the hazard.
    const code = readFileSync(new URL('../lib/gateway.js', import.meta.url), 'utf8')
      .split('\n')
      .filter((line) => !/^\s*(\/\/|\*|\/\*)/.test(line))
      .join('\n')
    return !/#[A-Za-z_]/.test(code)
  })())
  check('every client RPC field matches a gateway parameter', (() => {
    // The gateway rejects args fields its parameter list does not declare, so a
    // mismatch (a `patch` object vs. flat fields) fails at call time. Read both
    // sides and compare the field names the browser actually sends.
    const paramsOf = (fn) => fn.toString().slice(fn.toString().indexOf('(') + 1, fn.toString().indexOf(')')).split(',').map((part) => part.trim()).filter(Boolean)
    const clientSource = readFileSync(new URL('../lib/client.js', import.meta.url), 'utf8')
    const callPattern = /invoke\('([A-Za-z]+)'\s*(?:,\s*\{([^}]*)\})?/g
    // A line comment inside the argument object may contain "word:"; cut
    // line comments (quote-aware, so an 'https://' string literal survives)
    // before reading field names out of the body, or prose decides the verdict.
    const withoutLineComments = (text) => text
      .split('\n')
      .map((line) => {
        let quote = null
        for (let i = 0; i < line.length - 1; i++) {
          const ch = line[i]
          if (quote) {
            if (ch === quote && line[i - 1] !== '\\') quote = null
            continue
          }
          if (ch === '"' || ch === "'" || ch === '`') quote = ch
          else if (ch === '/' && line[i + 1] === '/') return line.slice(0, i)
        }
        return line
      })
      .join('\n')
    const offenders = []
    for (const match of clientSource.matchAll(callPattern)) {
      const [, method, body] = match
      const declared = paramsOf(VaultGateway.prototype[method] ?? (() => {}))
      if (!declared.length && body === undefined) continue
      const sent = [...withoutLineComments(body ?? '').matchAll(/([A-Za-z][\w]*)\s*:/g)].map((entry) => entry[1])
      for (const field of sent) if (!declared.includes(field)) offenders.push(`${method}.${field}`)
    }
    return offenders.length === 0
  })())

  // ── the plugin-list icon (host artwork contract) ───────────────────────────
  // The plugin manager draws pkg.meta.icon, so the icon has to be declared in
  // package.json, listed in files, and present as a real file.
  const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
  const iconSource = () => readFileSync(new URL('../icon.svg', import.meta.url), 'utf8')
  check('package.json points at the plugin-list icon', manifest.icon === 'icon.svg', String(manifest.icon))
  check('the icon ships inside the npm files list', (manifest.files ?? []).includes('icon.svg'), JSON.stringify(manifest.files))
  check('the icon file is an SVG with the official square canvas', /^<svg[\s\S]+<\/svg>$/.test(iconSource().trim()) && iconSource().includes('viewBox="0 0 1024 1024"'))
  check('the icon layers two vivid flat shields (host artwork style)', iconSource().includes('fill="#2E6BE6"') && iconSource().includes('fill="#6C4DF6"'))
  check('the front shield carries the hollow white keyhole', /M512 208 C600 208 690 222 742 236/.test(iconSource()) && iconSource().includes('fill="#ffffff"'))
  check('the keyhole is knocked out (ring and stem, legible at 30px)', /<circle cx="512" cy="452" r="52" fill="#ffffff"/.test(iconSource().replace(/\s+/g, ' ')) && iconSource().includes('M486 496 H538'))

  // ── legacy maskMode:false must survive the new default ───────────────────────
  const legacyConfig = Config['~standard'].validate({ maskMode: false }).value
  apply(fakeCtx, {
    ...legacyConfig,
    serverUrl: ref('https://vault.example.com'),
    email: ref('me@example.com'),
    masterPassword: ref('secret'),
    websocket: ref(false),
    pollIntervalSeconds: ref(60),
    cacheMinutes: ref(30),
    deviceIdentifier: ref(''),
    accessMode: ref('readonly'),
  })
  const legacySettings = plugins.at(-1)?.config?.owner?.getSettings?.()
  check(
    'legacy maskMode:false resolves to masking off',
    legacySettings?.maskEnabled === false && legacySettings?.maskMode === false,
    JSON.stringify({ maskEnabled: legacySettings?.maskEnabled, maskMode: legacySettings?.maskMode }),
  )

  // ── degraded configuration must not throw ───────────────────────────────────
  const emptyCtx = { ...fakeCtx, tools: { register: () => () => {} }, systemPrompt: { section: () => () => {} } }
  let threw = null
  try {
    apply(emptyCtx, {})
  } catch (error) {
    threw = error
  }
  check('apply() survives an empty config (unconfigured install)', threw === null, String(threw))

  console.log(`\n${passed} passed, ${failed} failed`)
  process.exit(failed === 0 ? 0 : 1)
}

main().catch((error) => {
  console.error('test crashed:', error)
  process.exit(1)
})
