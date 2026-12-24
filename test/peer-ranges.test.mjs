/**
 * DSH compatibility declaration guard: this plugin opts out of DSH version
 * gating by declaring neither engines.dsh nor an @deepseek-ai/dsh-* peer
 * requirement. DSH's compatibility check treats a plugin with neither
 * declaration as loadable on any version.
 *
 * The npm prerelease rule still applies to the peer ranges that remain
 * (@deepseek-ai/schemastery, @deepseek-ai/cordis): a range only admits a
 * prerelease build when a comparator carries the same major.minor.patch
 * tuple. Keep these fixtures in step with npm.
 *
 * Run: node test/peer-ranges.test.mjs
 */
import { readFileSync, existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { createRequire } from 'node:module'

const require = createRequire(import.meta.url)
const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
const peers = manifest.peerDependencies ?? {}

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

const dshPeers = Object.keys(peers).filter((name) => name === '@deepseek-ai/dsh' || name.startsWith('@deepseek-ai/dsh-'))

const PUBLISHED = {
  '@deepseek-ai/schemastery': [
    '3.18.1-rc.1', '3.18.1-rc.4',
    '3.18.1', '3.18.2', '3.18.3', '3.18.4',
    '3.18.5-alpha.1',
    '3.20.0-alpha.4',
    '3.20.0', '3.20.1', '3.20.2-alpha.1', '3.20.2-alpha.2', '3.20.2-alpha.3',
  ],
  '@deepseek-ai/cordis': [
    '4.0.1-rc.1', '4.0.1-rc.4',
    '4.0.1', '4.0.2', '4.0.3', '4.0.4',
    '4.0.5-alpha.1',
    '4.2.0-alpha.4',
    '4.2.0', '4.2.1', '4.2.2-alpha.1', '4.2.2-alpha.2', '4.2.2-alpha.3',
  ],
}

/**
 * Load the same semver copy the host resolves. The plugin deliberately has no
 * runtime dependency on semver, so the test borrows one from the harness
 * installation and skips itself when none is reachable.
 */
function loadSemver() {
  const roots = [
    process.env.DSH_SEMVER_ROOT,
    join(homedir(), '.dsh/profiles/node_modules/semver'),
    join(homedir(), '.dsh/profiles/web/node_modules/semver'),
    join(homedir(), '.dsh-runtime/lib/node_modules/@deepseek-ai/dsh/node_modules/semver'),
  ].filter((value) => typeof value === 'string' && value.length > 0)
  for (const root of roots) {
    const entry = existsSync(join(root, 'index.js')) ? join(root, 'index.js') : root
    if (existsSync(entry) || existsSync(join(root, 'package.json'))) {
      try {
        return { semver: require(root), source: root }
      } catch {
        // try the next candidate
      }
    }
  }
  try {
    return { semver: require('semver'), source: 'semver (bare specifier)' }
  } catch {
    return null
  }
}

const admitted = (semver, range, all) => all.filter((version) => semver.satisfies(version, range))
const included = (semver, range, version) => semver.satisfies(version, range)

function main() {
  const loaded = loadSemver()
  if (loaded === null) {
    console.log('no semver copy found next to a DSH installation — skipping peer-range checks')
    return
  }
  const { semver } = loaded
  console.log(`semver ${semver.version ?? ''} from ${loaded.source}\n`)

  console.log('dsh version requirements (must stay absent)')
  check('engines.dsh is not declared', !Object.hasOwn(manifest.engines ?? {}, 'dsh'))
  check('no @deepseek-ai/dsh-* peer version requirement is declared', dshPeers.length === 0)
  check(
    'every peer is optional (the host supplies them, npm must not fetch them)',
    Object.keys(peers).every((name) => manifest.peerDependenciesMeta?.[name]?.optional === true),
  )

  console.log('\nprerelease coverage (npm view fixtures)')
  for (const [name, versions] of Object.entries(PUBLISHED)) {
    const range = peers[name]
    const ok = admitted(semver, range, versions)
    check(
      `${name}: admits every supported published build`,
      ok.length === versions.length,
      `${ok.length}/${versions.length} admitted by "${range}" — missing: ${versions.filter((v) => !ok.includes(v)).join(', ')}`,
    )
  }

  console.log('\nfuture versions must not be swallowed')
  const REFUSED = {
    '@deepseek-ai/schemastery': ['3.17.9', '4.0.0'],
    '@deepseek-ai/cordis': ['4.0.0-rc.10', '5.0.0'],
  }
  for (const [name, versions] of Object.entries(REFUSED)) {
    for (const version of versions) {
      check(
        `${name} ${version} is refused`,
        !included(semver, peers[name], version),
        `range: ${peers[name]}`,
      )
    }
  }

  console.log('\ninstalled runtime (if reachable)')
  const cordisRoots = [
    process.env.DSH_CORDIS_ROOT,
    join(homedir(), '.dsh/profiles/node_modules/@deepseek-ai/cordis/package.json'),
    join(homedir(), '.dsh/profiles/web/node_modules/@deepseek-ai/cordis/package.json'),
    join(homedir(), '.dsh-runtime/lib/node_modules/@deepseek-ai/dsh/node_modules/@deepseek-ai/cordis/package.json'),
  ].filter((value) => typeof value === 'string' && value.length > 0)
  const cordisPath = cordisRoots.find((candidate) => existsSync(candidate))
  if (cordisPath === undefined) {
    console.log('  (no installed @deepseek-ai/cordis found — skipped)')
  } else {
    const version = JSON.parse(readFileSync(cordisPath, 'utf8')).version
    check(
      `the installed @deepseek-ai/cordis ${version} is admitted`,
      included(semver, peers['@deepseek-ai/cordis'], version),
      `range: ${peers['@deepseek-ai/cordis']}`,
    )
  }

  console.log(`\n${passed} passed, ${failed} failed`)
  if (failed > 0) process.exitCode = 1
}

try {
  main()
} catch (error) {
  console.error('test crashed:', error)
  process.exitCode = 1
}
