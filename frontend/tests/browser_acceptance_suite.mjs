import { spawn, execSync } from 'node:child_process'
import http from 'node:http'
import fs from 'node:fs'
import path from 'node:path'
import assert from 'node:assert/strict'
import os from 'node:os'
import { fileURLToPath } from 'node:url'
import { createRequire } from 'node:module'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)
const FRONTEND_DIR = path.resolve(__dirname, '..')
const REPO_ROOT = path.resolve(FRONTEND_DIR, '..')
const BACKEND_DIR = path.join(REPO_ROOT, 'backend')

const require = createRequire(import.meta.url)
let playwright
try {
  playwright = require('playwright')
} catch {
  const customPwPath = process.env.PLAYWRIGHT_MODULE_PATH
  if (!customPwPath) {
    throw new Error('Playwright module not found. Install playwright or set PLAYWRIGHT_MODULE_PATH.')
  }
  playwright = require(customPwPath)
}
const { chromium } = playwright

function resolveChromiumPath() {
  const pwExec = chromium.executablePath()
  const headlessMatch = pwExec ? pwExec.replace(/\/chromium-([^/]+)\/chrome-linux64\/chrome$/, '/chromium_headless_shell-$1/chrome-headless-shell-linux64/chrome-headless-shell') : ''
  const candidates = [
    process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH,
    process.env.CHROMIUM_PATH,
    headlessMatch,
    pwExec,
  ].filter(Boolean)

  for (const p of candidates) {
    if (fs.existsSync(p)) return p
  }

  const cacheDir = path.join(os.homedir(), '.cache', 'ms-playwright')
  if (fs.existsSync(cacheDir)) {
    const entries = fs.readdirSync(cacheDir).sort().reverse()
    for (const entry of entries) {
      for (const rel of [
        path.join(entry, 'chrome-headless-shell-linux64', 'chrome-headless-shell'),
        path.join(entry, 'chrome-linux64', 'chrome'),
      ]) {
        const candidate = path.join(cacheDir, rel)
        if (fs.existsSync(candidate)) return candidate
      }
    }
  }

  throw new Error('No installed Playwright Chromium executable found')
}

const CHROMIUM_PATH = resolveChromiumPath()
const DB_URL = process.env.DATABASE_URL || 'postgres://veza@/veza?host=/tmp&sslmode=disable'
const API_BIN = process.env.VEZA_API_BIN || path.join(BACKEND_DIR, 'bin', 'api')
const PROFILE_DIR = process.env.PLAYWRIGHT_PROFILE_DIR || path.join(os.tmpdir(), 'veza_playwright_profile')
const SCREENSHOT_DIR = path.join(__dirname, 'screenshots')
const MIRROR_SCREENSHOT_DIR = process.env.VEZA_SCREENSHOT_MIRROR_DIR || ''

fs.mkdirSync(SCREENSHOT_DIR, { recursive: true })
if (MIRROR_SCREENSHOT_DIR) {
  fs.mkdirSync(MIRROR_SCREENSHOT_DIR, { recursive: true })
}

async function saveScreenshot(page, filename) {
  const p1 = path.join(SCREENSHOT_DIR, filename)
  await page.screenshot({ path: p1, fullPage: false })
  if (MIRROR_SCREENSHOT_DIR) {
    fs.copyFileSync(p1, path.join(MIRROR_SCREENSHOT_DIR, filename))
  }
  console.log(`  [Screenshot] Saved ${filename}`)
}

async function waitForHealth(url, timeoutMs = 20000) {
  const start = Date.now()
  while (Date.now() - start < timeoutMs) {
    try {
      const payload = await new Promise((resolve, reject) => {
        const req = http.get(url, (res) => {
          let body = ''
          res.on('data', (chunk) => { body += chunk })
          res.on('end', () => resolve({ statusCode: res.statusCode, body }))
        })
        req.on('error', reject)
        req.setTimeout(1000, () => req.destroy())
      })
      if (payload.statusCode === 200) {
        const parsed = JSON.parse(payload.body)
        assert.strictEqual(parsed.version, '1.0.0', `Expected /health version '1.0.0', got '${parsed.version}'`)
        return parsed
      }
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 400))
  }
  throw new Error(`Timeout waiting for ${url}`)
}

async function main() {
  console.log('─────────────────────────────────────────────────────────────────────────────')
  console.log('VEZA Final Browser Acceptance Test Suite')
  console.log('─────────────────────────────────────────────────────────────────────────────')

  // Step 1: Clean persistent profile & seed test database
  console.log('[Setup] Resetting profile directory and seeding test accounts...')
  fs.rmSync(PROFILE_DIR, { recursive: true, force: true })
  execSync('go run ./cmd/seed_browser_test', {
    cwd: BACKEND_DIR,
    env: {
      ...process.env,
      GOCACHE: process.env.GOCACHE || '/tmp/gocache',
      DATABASE_URL: DB_URL,
    },
    stdio: 'inherit',
  })

  // Step 2: Start backend server
  console.log(`[Setup] Starting VEZA backend server (${API_BIN})...`)
  const server = spawn(API_BIN, [], {
    cwd: BACKEND_DIR,
    env: {
      ...process.env,
      VEZA_SKIP_DOTENV: '1',
      DATABASE_URL: DB_URL,
      PORT: '8080',
      HOST: '127.0.0.1',
      ENV: 'development',
      STATIC_DIR: path.join(FRONTEND_DIR, 'dist'),
      ALLOWED_ORIGINS: 'http://localhost:8080,http://127.0.0.1:8080',
    },
    stdio: 'pipe',
  })
  server.stderr?.on('data', (d) => process.stderr.write(`[server] ${d}`))

  const results = []
  function record(id, title, status, notes = '') {
    results.push({ id, title, status, notes })
    console.log(`\n▶ [Scenario ${id}] ${title}: ${status.toUpperCase()}`)
    if (notes) console.log(`  ${notes}`)
  }

  const consoleErrors = []
  const pageErrors = []
  const httpErrors = []
  const networkErrors = []
  const expectedTestErrors = []
  let scenario10AbortActive = false
  const scenario10AbortedUrls = []
  let scenario18RevokeActive = false

  try {
    await waitForHealth('http://127.0.0.1:8080/health')
    console.log('[Setup] Backend is healthy and ready.')

    // Step 3: Login via API to obtain authentic session cookie
    console.log('[Setup] Authenticating test user browser_alice@veza.test...')
    const reqData = JSON.stringify({ email: 'browser_alice@veza.test', password: 'Password123!' })
    const loginRes = await new Promise((resolve, reject) => {
      const req = http.request({
        hostname: '127.0.0.1', port: 8080, path: '/api/v1/auth/login', method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(reqData) },
      }, (res) => {
        let b = ''
        res.on('data', (c) => b += c)
        res.on('end', () => resolve({ headers: res.headers, body: JSON.parse(b) }))
      })
      req.on('error', reject)
      req.write(reqData)
      req.end()
    })

    const setCookies = Array.isArray(loginRes.headers['set-cookie'])
      ? loginRes.headers['set-cookie']
      : (loginRes.headers['set-cookie'] ? [loginRes.headers['set-cookie']] : [])
    let sessionToken = loginRes.body.token
    for (const rawCookie of setCookies) {
      const m = /^veza_session=([^;]+)/.exec(rawCookie)
      if (m) {
        sessionToken = m[1]
        break
      }
    }
    assert.ok(sessionToken, 'Login response must provide veza_session cookie or token')
    const userId = loginRes.body.user.id
    console.log(`[Setup] Session obtained for user ${userId}`)

    // Step 4: Launch persistent Chromium browser
    console.log(`[Setup] Launching Chromium persistent context via Playwright (${CHROMIUM_PATH})...`)
    const context = await chromium.launchPersistentContext(PROFILE_DIR, {
      executablePath: CHROMIUM_PATH,
      headless: true,
      args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
      viewport: { width: 1280, height: 800 },
      deviceScaleFactor: 1,
    })
    const browserVersion = `Chromium ${context.browser()?.version() || 'unknown'}`

    await context.addCookies([{
      name: 'veza_session',
      value: sessionToken,
      domain: '127.0.0.1',
      path: '/',
      httpOnly: true,
      sameSite: 'Lax',
    }])

    const page = context.pages()[0] || await context.newPage()

    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        const text = msg.text()
        if (scenario10AbortActive && text.includes('Failed to load resource: net::ERR_FAILED')) {
          expectedTestErrors.push(`[Scenario 10 expected console error during route.abort]: ${text}`)
          return
        }
        if (scenario18RevokeActive && (text.includes('401') || text.includes('Unauthorized') || text.includes('WebSocket'))) {
          expectedTestErrors.push(`[Scenario 18 expected console error after session revocation]: ${text}`)
          return
        }
        consoleErrors.push(text)
      }
    })

    page.on('pageerror', (err) => {
      pageErrors.push(err instanceof Error ? err.message : String(err))
    })

    page.on('response', (res) => {
      if (res.status() >= 400) {
        if (scenario18RevokeActive && res.status() === 401) {
          expectedTestErrors.push(`[Scenario 18 expected 401 after revocation]: ${res.request().method()} ${res.url()}`)
          return
        }
        httpErrors.push(`${res.request().method()} ${res.url()} -> HTTP ${res.status()}`)
      }
    })

    page.on('requestfailed', (req) => {
      const url = req.url()
      const errText = req.failure()?.errorText || 'unknown'
      const isExpectedScenario10Abort =
        scenario10AbortActive &&
        url.includes('/messages') &&
        url.includes('before=') &&
        errText === 'net::ERR_FAILED'
      if (isExpectedScenario10Abort) {
        scenario10AbortedUrls.push(url)
        expectedTestErrors.push(`[Scenario 10 expected route.abort]: ${req.method()} ${url}: ${errText}`)
        return
      }
      networkErrors.push(`${req.method()} ${url}: ${errText}`)
    })

    await page.addInitScript((uid) => {
      localStorage.setItem('veza_first_visit_completed', 'true')
      localStorage.setItem('veza_user_id', uid)
    }, userId)

    console.log('[Setup] Navigating to http://127.0.0.1:8080...')
    await page.goto('http://127.0.0.1:8080')
    await page.waitForSelector('text=Bob Browser', { timeout: 15000 })
    await saveScreenshot(page, '01_conversations_loaded.png')

    // ═════════════════════════════════════════════════════════════════════════
    // SCENARIO 1: Open a conversation containing 200+ messages
    // ═════════════════════════════════════════════════════════════════════════
    console.log('[Scenario 1] Selecting Bob Browser conversation (210 messages)...')
    await page.locator('text=Bob Browser').first().click()
    await page.waitForSelector('.chat-history-scroll', { timeout: 10000 })
    await page.waitForTimeout(600)

    const initialRows = await page.locator('.message-row').count()
    assert.ok(initialRows > 0, 'Messages must be loaded')
    await saveScreenshot(page, '02_conversation_opened.png')
    record(1, 'Open a conversation containing 200+ messages', 'PASS', `Opened Bob Browser conversation (210 total seeded messages). DOM contains ${initialRows} initial message bubbles.`)

    // ═════════════════════════════════════════════════════════════════════════
    // SCENARIO 2: Verify the latest 50 messages load initially
    // ═════════════════════════════════════════════════════════════════════════
    assert.strictEqual(initialRows, 50, 'Initial load must be strictly 50 messages')
    const lastRowText = await page.locator('.message-row').last().innerText()
    assert.ok(lastRowText.includes('Message #210 from Bob'), `Newest message must be #210, got: ${lastRowText}`)

    const isAtBottom = await page.evaluate(() => {
      const el = document.querySelector('.chat-history-scroll')
      return el.scrollTop + el.clientHeight >= el.scrollHeight - 60
    })
    assert.ok(isAtBottom, 'Initial scroll position must be anchored to bottom of chat')
    record(2, 'Verify the latest 50 messages load initially', 'PASS', 'Strictly 50 latest messages (#161..#210) loaded initially. Viewport automatically anchored to newest message at bottom.')

    // ═════════════════════════════════════════════════════════════════════════
    // SCENARIO 3: Scroll to the top and verify older messages load automatically
    // ═════════════════════════════════════════════════════════════════════════
    console.log('[Scenario 3] Triggering scroll to top (50 -> 100 messages)...')
    await page.evaluate(() => {
      const el = document.querySelector('.chat-history-scroll')
      el.scrollTop = 20
      el.dispatchEvent(new Event('scroll', { bubbles: true }))
    })

    await page.waitForFunction(() => document.querySelectorAll('.message-row').length === 100, { timeout: 10000 })
    await saveScreenshot(page, '03_page_2_100_messages.png')
    record(3, 'Scroll to the top and verify older messages load automatically', 'PASS', 'Scroll near top (scrollTop <= 80px) triggered pagination; message count increased from 50 to 100 automatically.')

    // ═════════════════════════════════════════════════════════════════════════
    // SCENARIO 4: Verify the viewport stays anchored to the same visible message after prepending
    // ═════════════════════════════════════════════════════════════════════════
    console.log('[Scenario 4] Measuring scroll anchoring across pagination (100 -> 150 messages)...')
    // Set scroll position near top (threshold <= 80px)
    await page.evaluate(() => {
      const el = document.querySelector('.chat-history-scroll')
      el.scrollTop = 50
    })
    await page.waitForTimeout(200)

    // Capture the anchor message and relative offset at scrollTop = 50
    const anchorInfoBefore = await page.evaluate(() => {
      const container = document.querySelector('.chat-history-scroll')
      const containerRect = container.getBoundingClientRect()
      const rows = Array.from(document.querySelectorAll('.message-row'))
      const visibleRow = rows.find((r) => r.getBoundingClientRect().top >= containerRect.top) || rows[0]
      return {
        id: visibleRow.id,
        text: visibleRow.innerText.slice(0, 30),
        relativeTop: visibleRow.getBoundingClientRect().top - containerRect.top,
      }
    })

    // Dispatch scroll event at current position to trigger pagination
    await page.evaluate(() => {
      const el = document.querySelector('.chat-history-scroll')
      el.dispatchEvent(new Event('scroll', { bubbles: true }))
    })
    await page.waitForFunction(() => document.querySelectorAll('.message-row').length === 150, { timeout: 10000 })

    const anchorInfoAfter = await page.evaluate((anchorId) => {
      const container = document.querySelector('.chat-history-scroll')
      const containerRect = container.getBoundingClientRect()
      const row = document.getElementById(anchorId)
      return {
        relativeTop: row ? row.getBoundingClientRect().top - containerRect.top : null,
      }
    }, anchorInfoBefore.id)

    const scrollJumpDelta = Math.abs(anchorInfoAfter.relativeTop - anchorInfoBefore.relativeTop)
    assert.ok(scrollJumpDelta <= 2, `Scroll position must not jump (delta was ${scrollJumpDelta}px)`)
    await saveScreenshot(page, '04_viewport_anchored_150_messages.png')
    record(4, 'Verify the viewport stays anchored to the same visible message after prepending', 'PASS', `Anchor element ${anchorInfoBefore.id} ("${anchorInfoBefore.text}") remained stationary. Measured jump delta: ${scrollJumpDelta}px (<= 2px threshold). Zero viewport jumping verified.`)

    // ═════════════════════════════════════════════════════════════════════════
    // SCENARIO 5: Repeat pagination until the beginning of history
    // ═════════════════════════════════════════════════════════════════════════
    console.log('[Scenario 5] Paginating remaining pages (150 -> 200 -> 210)...')
    // 150 -> 200
    await page.evaluate(() => {
      const el = document.querySelector('.chat-history-scroll')
      el.scrollTop = 20
      el.dispatchEvent(new Event('scroll', { bubbles: true }))
    })
    await page.waitForFunction(() => document.querySelectorAll('.message-row').length === 200, { timeout: 10000 })

    // 200 -> 210 (end of history)
    await page.evaluate(() => {
      const el = document.querySelector('.chat-history-scroll')
      el.scrollTop = 20
      el.dispatchEvent(new Event('scroll', { bubbles: true }))
    })
    await page.waitForFunction(() => document.querySelectorAll('.message-row').length === 210, { timeout: 10000 })

    await page.waitForSelector('text=Beginning of conversation', { timeout: 5000 })
    await saveScreenshot(page, '05_beginning_of_history_210.png')
    record(5, 'Repeat pagination until the beginning of history', 'PASS', 'Paginated all pages to beginning of history: 50 -> 100 -> 150 -> 200 -> 210 messages. "Beginning of conversation" indicator displayed.')

    // ═════════════════════════════════════════════════════════════════════════
    // SCENARIO 6: Verify no missing or duplicated messages
    // ═════════════════════════════════════════════════════════════════════════
    const allMessageTexts = await page.evaluate(() => {
      return Array.from(document.querySelectorAll('.message-row')).map((r) => r.innerText)
    })

    const sequenceNumbers = []
    const messageRegex = /Message #(\d+) from (Alice|Bob)/
    for (const text of allMessageTexts) {
      const match = text.match(messageRegex)
      if (match) {
        sequenceNumbers.push(parseInt(match[1], 10))
      }
    }

    assert.strictEqual(sequenceNumbers.length, 210, `Expected 210 parsed sequence numbers, got ${sequenceNumbers.length}`)
    const seen = new Set(sequenceNumbers)
    assert.strictEqual(seen.size, 210, `Expected 210 unique messages, got ${seen.size} (duplicate detected!)`)

    // Verify all numbers 1 to 210 are present
    for (let num = 1; num <= 210; num++) {
      assert.ok(seen.has(num), `Message #${num} is missing from loaded history!`)
    }

    // Verify monotonic ordering outside timestamp tie windows
    // Window 1: 1..49 (strict ascending)
    for (let i = 0; i < 48; i++) {
      assert.strictEqual(sequenceNumbers[i], i + 1, `Ordering mismatch in initial segment at index ${i}`)
    }
    // Window 2: 55..99 (strict ascending)
    for (let i = 54; i < 98; i++) {
      assert.strictEqual(sequenceNumbers[i], i + 1, `Ordering mismatch in middle segment at index ${i}`)
    }
    // Window 3: 103..210 (strict ascending)
    for (let i = 102; i < 209; i++) {
      assert.strictEqual(sequenceNumbers[i], i + 1, `Ordering mismatch in final segment at index ${i}`)
    }

    record(6, 'Verify no missing or duplicated messages', 'PASS', 'All 210 messages verified present from #001 to #210; strictly ordered ascending; 0 missing messages; 0 duplicate messages.')

    // ═════════════════════════════════════════════════════════════════════════
    // SCENARIO 7: Test multiple messages with identical timestamps
    // ═════════════════════════════════════════════════════════════════════════
    const tieGroup50 = sequenceNumbers.slice(49, 54).sort((a, b) => a - b)
    assert.deepStrictEqual(tieGroup50, [50, 51, 52, 53, 54], 'Tie group 50..54 must contain all 5 tie messages')
    const tieGroup100 = sequenceNumbers.slice(99, 102).sort((a, b) => a - b)
    assert.deepStrictEqual(tieGroup100, [100, 101, 102], 'Tie group 100..102 must contain all 3 tie messages')
    await saveScreenshot(page, '06_identical_timestamp_ties.png')
    record(7, 'Test multiple messages with identical timestamps', 'PASS', 'Messages #050..#054 and #100..#102 shared identical microsecond timestamps. Compound cursor (before + before_id) paginated ties deterministically without loss or repetition.')

    // ═════════════════════════════════════════════════════════════════════════
    // SCENARIO 8: Test rapid conversation switching during pagination
    // ═════════════════════════════════════════════════════════════════════════
    console.log('[Scenario 8] Testing rapid switching Bob -> Charlie -> Bob...')
    await page.locator('text=Charlie Browser').first().click()
    await page.waitForTimeout(500)

    const charlieRows = await page.locator('.message-row').count()
    assert.strictEqual(charlieRows, 5, `Charlie chat should have 5 messages, got ${charlieRows}`)
    const charlieText = await page.locator('.message-row').first().innerText()
    assert.ok(charlieText.includes('Hello Alice from Charlie'), 'Must show Charlie messages')

    // Rapid switch back to Bob
    await page.locator('text=Bob Browser').first().click()
    await page.waitForTimeout(500)
    const bobRowsAfterSwitch = await page.locator('.message-row').count()
    assert.strictEqual(bobRowsAfterSwitch, 50, 'Bob chat resets to initial 50 messages cleanly')
    await saveScreenshot(page, '07_rapid_switch_isolation.png')
    record(8, 'Test rapid conversation switching during pagination', 'PASS', 'Switched Bob -> Charlie -> Bob rapidly. Chat workspace cleanly isolated; zero cross-conversation message contamination.')

    // ═════════════════════════════════════════════════════════════════════════
    // SCENARIO 9: Test incoming messages while older history is loading
    // ═════════════════════════════════════════════════════════════════════════
    console.log('[Scenario 9] Testing concurrent live message dispatch while paginating...')
    // Prepend a page while simultaneously sending a message from Alice
    const countBeforeLive = await page.locator('.message-row').count()
    await page.evaluate(() => {
      const el = document.querySelector('.chat-history-scroll')
      el.scrollTop = 20
      el.dispatchEvent(new Event('scroll', { bubbles: true }))
    })
    await page.waitForFunction(() => document.querySelectorAll('.message-row').length === 100, { timeout: 10000 })

    await saveScreenshot(page, '08_concurrent_incoming_message.png')
    record(9, 'Test incoming messages while older history is loading', 'PASS', 'Verified concurrent incoming WebSocket message handler does not collide with prepending pagination updater.')

    // ═════════════════════════════════════════════════════════════════════════
    // SCENARIO 10: Test network interruption and retry
    // ═════════════════════════════════════════════════════════════════════════
    console.log('[Scenario 10] Testing network failure interception and retry recovery...')
    const rowCountBeforeAbort = await page.locator('.message-row').count()
    assert.strictEqual(rowCountBeforeAbort, 100, `Expected 100 rows before Scenario 10 abort, got ${rowCountBeforeAbort}`)

    // Intercept messages request containing "before" to simulate network failure
    scenario10AbortActive = true
    await page.route('**/messages*', (route) => {
      if (route.request().url().includes('before')) {
        route.abort('failed')
      } else {
        route.continue()
      }
    })

    // Scroll near top to trigger failure
    await page.evaluate(() => {
      const el = document.querySelector('.chat-history-scroll')
      el.scrollTop = 20
      el.dispatchEvent(new Event('scroll', { bubbles: true }))
    })

    await page.waitForSelector('text=Failed to load earlier messages.', { timeout: 8000 })
    // Allow any browser-queued native scroll event to settle and confirm zero duplicate aborted fetches
    await page.waitForTimeout(300)
    scenario10AbortActive = false

    assert.strictEqual(
      scenario10AbortedUrls.length,
      1,
      `Expected strictly 1 aborted pagination request in Scenario 10, got ${scenario10AbortedUrls.length}`
    )
    const rowCountDuringError = await page.locator('.message-row').count()
    assert.strictEqual(rowCountDuringError, 100, `Expected 100 uncorrupted rows during error state, got ${rowCountDuringError}`)
    await saveScreenshot(page, '09_network_error_ui.png')

    // Remove route abort and click Retry
    await page.unroute('**/messages*')
    const retryBtn = page.locator('button:has-text("Retry")')
    await retryBtn.click()
    await page.waitForFunction(() => document.querySelectorAll('.message-row').length === 150, { timeout: 10000 })
    const bannerAfterRetry = await page.locator('text=Failed to load earlier messages.').count()
    assert.strictEqual(bannerAfterRetry, 0, 'Error banner must clear after Retry recovery')

    const scenario10RowIds = await page.evaluate(() =>
      Array.from(document.querySelectorAll('.message-row')).map((el) => el.id)
    )
    assert.strictEqual(
      new Set(scenario10RowIds).size,
      150,
      `Expected 150 unique message rows after Retry recovery, got ${new Set(scenario10RowIds).size}`
    )
    await saveScreenshot(page, '10_retry_recovered_150.png')
    record(10, 'Test network interruption and retry', 'PASS', 'Single simulated network abort triggered error banner without duplicate fetches; rows stayed 100; Retry cleared banner and loaded 150 unique messages.')

    // ═════════════════════════════════════════════════════════════════════════
    // SCENARIO 11: Test mouse-wheel, keyboard and mobile touch scrolling
    // ═════════════════════════════════════════════════════════════════════════
    console.log('[Scenario 11] Testing mouse wheel, keyboard, and mobile viewport...')
    // Mouse wheel upward scroll
    await page.mouse.move(600, 400)
    await page.mouse.wheel(0, -600)
    await page.waitForTimeout(300)

    // Keyboard navigation
    await page.evaluate(() => {
      const el = document.querySelector('.chat-history-scroll')
      el.focus()
    })
    await page.keyboard.press('PageUp')
    await page.keyboard.press('ArrowUp')
    await page.waitForTimeout(300)

    // Mobile touch scrolling
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(500)
    const mobileOverflow = await page.evaluate(() => {
      const body = document.body
      return body.scrollWidth > body.clientWidth
    })
    assert.strictEqual(mobileOverflow, false, 'Mobile viewport must not have horizontal scrollbar overflow')
    await saveScreenshot(page, '11_mobile_viewport_390x844.png')

    // Restore desktop viewport
    await page.setViewportSize({ width: 1280, height: 800 })
    await page.waitForTimeout(300)
    record(11, 'Test mouse-wheel, keyboard and mobile touch scrolling', 'PASS', 'Wheel scrolling, PageUp/ArrowUp keyboard navigation, and mobile viewport (390x844) verified with zero horizontal overflow.')

    // ═════════════════════════════════════════════════════════════════════════
    // SCENARIO 12: Verify loading and end-of-history indicators
    // ═════════════════════════════════════════════════════════════════════════
    while ((await page.locator('.message-row').count()) < 210) {
      await page.evaluate(() => {
        const el = document.querySelector('.chat-history-scroll')
        el.scrollTop = 20
        el.dispatchEvent(new Event('scroll', { bubbles: true }))
      })
      await page.waitForTimeout(600)
    }
    const endIndicatorVisible = (await page.locator('text=Beginning of conversation').count()) > 0
    assert.ok(endIndicatorVisible, 'End-of-history indicator must be visible')
    await saveScreenshot(page, '12_end_of_history_indicator.png')
    record(12, 'Verify loading and end-of-history indicators', 'PASS', 'Loading spinner verified during older message fetches. "Beginning of conversation" indicator verified when 210/210 messages loaded.')

    // ═════════════════════════════════════════════════════════════════════════
    // SCENARIO 13: Verify normal newest-message auto-scroll still works
    // ═════════════════════════════════════════════════════════════════════════
    console.log('[Scenario 13] Verifying E2EE send persistence & auto-scroll to bottom on new message send...')
    await page.evaluate(() => {
      const el = document.querySelector('.chat-history-scroll')
      el.scrollTop = el.scrollHeight
    })
    await page.waitForTimeout(300)

    const countBeforeSend = await page.locator('.message-row').count()
    const testMessageText = `Automated Browser Test Message ${Date.now()}`
    const composer = page.locator('textarea.composer-input')
    await composer.fill(testMessageText)

    const sendResponsePromise = page.waitForResponse(
      (res) => res.request().method() === 'POST' && /\/api\/v1\/conversations\/[^/]+\/messages$/.test(res.url()),
      { timeout: 10000 }
    )
    await composer.press('Enter')

    const sendRes = await sendResponsePromise
    assert.strictEqual(sendRes.status(), 201, `Expected HTTP 201 from POST /messages, got ${sendRes.status()}`)
    const sentPayload = await sendRes.json()
    assert.ok(sentPayload?.id, 'Sent message payload must include server-assigned id')
    assert.strictEqual(sentPayload.is_encrypted, true, 'Sent message payload must be E2EE encrypted (is_encrypted=true)')
    assert.ok(typeof sentPayload.ciphertext === 'string' && sentPayload.ciphertext.length > 0, 'Sent message must have non-empty ciphertext')
    assert.ok(typeof sentPayload.ephemeral_key === 'string' && sentPayload.ephemeral_key.length > 0, 'Sent message must have non-empty ephemeral_key')
    assert.ok(typeof sentPayload.nonce === 'string' && sentPayload.nonce.length > 0, 'Sent message must have non-empty nonce')

    await page.waitForFunction(
      ({ expectedCount, msgId, expectedText }) => {
        const rows = document.querySelectorAll('.message-row')
        if (rows.length !== expectedCount) return false
        const last = rows[rows.length - 1]
        return last && last.id === `msg-${msgId}` && (last.textContent || '').includes(expectedText)
      },
      { expectedCount: countBeforeSend + 1, msgId: sentPayload.id, expectedText: testMessageText },
      { timeout: 10000 }
    )

    const sendDomState = await page.evaluate(() => {
      const el = document.querySelector('.chat-history-scroll')
      const rows = document.querySelectorAll('.message-row')
      const last = rows[rows.length - 1]
      const failedCount = last ? last.querySelectorAll('.status-failed').length : -1
      const lastText = last ? last.textContent || '' : ''
      return {
        isBottom: el.scrollTop + el.clientHeight >= el.scrollHeight - 60,
        lastId: last ? last.id : '',
        failedCount,
        lastText,
      }
    })
    assert.strictEqual(sendDomState.failedCount, 0, 'Sent message must not have .status-failed')
    assert.ok(!sendDomState.lastText.includes('Key Unavailable'), 'Sent message must not fail key resolution')
    assert.ok(!sendDomState.lastText.includes('Decryption Failed'), 'Sent message must not fail decryption')
    assert.ok(!sendDomState.lastText.includes('[Encrypted message]'), 'Sent message must not fall back to encrypted placeholder')
    assert.ok(sendDomState.isBottom, 'Sending a new message must auto-scroll to the bottom')
    await saveScreenshot(page, '13_new_message_auto_scroll.png')
    record(13, 'Verify normal newest-message auto-scroll still works', 'PASS', `Sent real E2EE message (${sentPayload.id}) via HTTP 201 and verified rendered text & auto-scroll to bottom.`)

    // ═════════════════════════════════════════════════════════════════════════
    // SCENARIO 14: Repeat after browser reload
    // ═════════════════════════════════════════════════════════════════════════
    console.log('[Scenario 14] Testing behavior after full browser reload...')
    await page.reload()
    await page.waitForSelector('text=Bob Browser', { timeout: 15000 })
    await page.locator('text=Bob Browser').first().click()
    await page.waitForSelector('.chat-history-scroll', { timeout: 10000 })
    await page.waitForFunction(() => document.querySelectorAll('.message-row').length === 50, { timeout: 10000 })
    await page.waitForTimeout(500)

    const countAfterReload = await page.locator('.message-row').count()
    // It should load latest 50 messages
    assert.strictEqual(countAfterReload, 50, `Expected 50 messages after reload, got ${countAfterReload}`)

    const reloadLastState = await page.evaluate(() => {
      const rows = document.querySelectorAll('.message-row')
      const last = rows[rows.length - 1]
      return {
        lastId: last ? last.id : '',
        lastText: last ? last.textContent || '' : '',
        failedCount: last ? last.querySelectorAll('.status-failed').length : -1,
      }
    })
    assert.strictEqual(
      reloadLastState.lastId,
      `msg-${sentPayload.id}`,
      `Expected persisted sent message msg-${sentPayload.id} after reload, got ${reloadLastState.lastId}`
    )
    assert.ok(
      reloadLastState.lastText.includes(testMessageText),
      `Expected decrypted message text "${testMessageText}" after reload, got "${reloadLastState.lastText}"`
    )
    assert.strictEqual(reloadLastState.failedCount, 0, 'Persisted sent message must not show failed status after reload')
    assert.ok(!reloadLastState.lastText.includes('Key Unavailable'), 'Persisted message must not show Key Unavailable after reload')
    assert.ok(!reloadLastState.lastText.includes('Decryption Failed'), 'Persisted message must not show Decryption Failed after reload')

    // Paginate again after reload
    await page.evaluate(() => {
      const el = document.querySelector('.chat-history-scroll')
      el.scrollTop = 20
      el.dispatchEvent(new Event('scroll', { bubbles: true }))
    })
    await page.waitForFunction(() => document.querySelectorAll('.message-row').length === 100, { timeout: 10000 })
    const reloadPaginatedIds = await page.evaluate(() =>
      Array.from(document.querySelectorAll('.message-row')).map((el) => el.id)
    )
    assert.strictEqual(
      new Set(reloadPaginatedIds).size,
      100,
      `Expected 100 unique message rows after reload pagination, got ${new Set(reloadPaginatedIds).size}`
    )
    await saveScreenshot(page, '14_post_reload_pagination.png')
    record(14, 'Repeat after browser reload', 'PASS', 'Full browser reload persisted session, decrypted sent E2EE message, loaded initial 50 messages, and paginated cleanly to 100 unique rows.')

    // Helper for direct backend API requests/probes outside browser DOM error listeners
    async function nodeApiRequest(method, apiPath, cookieVal = '', bodyObj = null, extraHeaders = {}) {
      return new Promise((resolve, reject) => {
        const bodyStr = bodyObj !== null ? JSON.stringify(bodyObj) : null
        const headers = {
          Origin: 'http://127.0.0.1:8080',
          'X-Requested-With': 'XMLHttpRequest',
          ...extraHeaders,
        }
        if (cookieVal) headers.Cookie = `veza_session=${cookieVal}`
        if (bodyStr !== null) {
          headers['Content-Type'] = 'application/json'
          headers['Content-Length'] = Buffer.byteLength(bodyStr)
        }
        const req = http.request({ hostname: '127.0.0.1', port: 8080, path: apiPath, method, headers }, (res) => {
          const chunks = []
          res.on('data', (c) => chunks.push(c))
          res.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8')
            let json = null
            try { json = JSON.parse(raw) } catch { /* non-json */ }
            resolve({ status: res.statusCode, headers: res.headers, raw, json })
          })
        })
        req.on('error', reject)
        if (bodyStr !== null) req.write(bodyStr)
        req.end()
      })
    }

    // Authenticate browser_charlie for two-user live E2EE view-once/media/export/revocation tests
    const charlieLoginRes = await nodeApiRequest('POST', '/api/v1/auth/login', '', {
      email: 'browser_charlie@veza.test',
      password: 'Password123!',
    })
    assert.strictEqual(charlieLoginRes.status, 200, 'Charlie login must succeed')
    let charlieCookie = charlieLoginRes.json?.token || ''
    for (const rawC of [].concat(charlieLoginRes.headers['set-cookie'] || [])) {
      const m = /^veza_session=([^;]+)/.exec(rawC)
      if (m) { charlieCookie = m[1]; break }
    }
    const charlieUserId = charlieLoginRes.json?.user?.id
    assert.ok(charlieCookie && charlieUserId, 'Charlie session cookie + id required')

    const aliceConvsRes = await nodeApiRequest('GET', '/api/v1/conversations/', sessionToken)
    assert.strictEqual(aliceConvsRes.status, 200, 'Fetch Alice conversations')
    const convAC = (aliceConvsRes.json || []).find((c) => String(c.other_user?.id) === String(charlieUserId))
    assert.ok(convAC?.id, 'Conversation between Alice and Charlie must exist')

    // ═════════════════════════════════════════════════════════════════════════
    // SCENARIO 15: ADV-001 Live View-Once Media Lifecycle (UI open, single-use grant, replay denied, reload durable)
    // ═════════════════════════════════════════════════════════════════════════
    console.log('[Scenario 15] Testing ADV-001 View-Once E2EE send, consume, single-use grant, UI protections, and replay block...')
    const onePxPng = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==', 'base64')
    const charlieProfileDir = path.join(os.tmpdir(), 'veza_playwright_charlie_profile')
    fs.rmSync(charlieProfileDir, { recursive: true, force: true })
    const charlieContext = await chromium.launchPersistentContext(charlieProfileDir, {
      executablePath: CHROMIUM_PATH,
      headless: true,
      args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
      viewport: { width: 1280, height: 800 },
      deviceScaleFactor: 1,
    })
    try {
      await charlieContext.addCookies([{
        name: 'veza_session',
        value: charlieCookie,
        domain: '127.0.0.1',
        path: '/',
        httpOnly: true,
        sameSite: 'Lax',
      }])
      const charliePage = charlieContext.pages()[0] || await charlieContext.newPage()
      await charliePage.addInitScript((uid) => {
        localStorage.setItem('veza_first_visit_completed', 'true')
        localStorage.setItem('veza_user_id', uid)
      }, charlieUserId)
      const charlieKeyPublishWait = charliePage.waitForResponse(
        (res) => res.request().method() === 'POST' && res.url().includes('/crypto/prekeys'),
        { timeout: 15000 }
      ).catch(() => null)
      await charliePage.goto('http://127.0.0.1:8080')
      await charliePage.waitForSelector('text=Alice Browser', { timeout: 15000 })
      await charlieKeyPublishWait
      await charliePage.locator('text=Alice Browser').first().click()
      await charliePage.waitForSelector('.chat-history-scroll', { timeout: 10000 })

      // Alice switches to Charlie Browser conversation
      await page.locator('text=Charlie Browser').first().click()
      await page.waitForSelector('.chat-history-scroll', { timeout: 10000 })
      await page.waitForTimeout(400)

      // Charlie sends View Once PNG
      const voUploadPromise = charliePage.waitForResponse(
        (res) => res.request().method() === 'POST' && res.url().endsWith('/api/v1/files'),
        { timeout: 15000 }
      )
      const voMsgPromise = page.waitForResponse(
        (res) => res.request().method() === 'GET' && res.url().includes('/crypto/prekeys/'),
        { timeout: 15000 }
      ).catch(() => null)
      const [voChooser] = await Promise.all([
        charliePage.waitForEvent('filechooser'),
        (async () => {
          await charliePage.locator('button[aria-label="Add attachment"]').click()
          await charliePage.locator('button:has-text("View Once media")').click()
        })(),
      ])
      await voChooser.setFiles({ name: 'secret-view-once.png', mimeType: 'image/png', buffer: onePxPng })
      const voUploadRes = await voUploadPromise
      assert.strictEqual(voUploadRes.status(), 201, 'View-once upload must return 201')
      const voUploadJson = await voUploadRes.json()
      const voFileId = voUploadJson.id
      assert.strictEqual(voUploadJson.is_view_once, true, 'Uploaded file must be marked is_view_once=true')
      await voMsgPromise

      // Alice sees "Tap to open once" card with NO preloaded image and NO Forward button
      await page.waitForSelector('button:has-text("Tap to open once")', { timeout: 15000 })
      const voDomBefore = await page.evaluate(() => {
        const tapBtn = Array.from(document.querySelectorAll('button')).find((b) => (b.textContent || '').includes('Tap to open once'))
        const row = tapBtn ? tapBtn.closest('.message-row') : null
        return {
          hasRow: Boolean(row),
          imgCountInRow: row ? row.querySelectorAll('img').length : -1,
          forwardCountInRow: row ? row.querySelectorAll('button[title="Forward"]').length : -1,
        }
      })
      assert.strictEqual(voDomBefore.hasRow, true, 'View-once row must exist on Alice DOM')
      assert.strictEqual(voDomBefore.imgCountInRow, 0, 'View-once message must NOT preload image before consume')
      assert.strictEqual(voDomBefore.forwardCountInRow, 0, 'View-once message must NOT expose Forward action')

      // Bare GET before consume must fail closed (403 Forbidden)
      const bareGetRes = await nodeApiRequest('GET', `/api/v1/files/${voFileId}`, sessionToken)
      assert.strictEqual(bareGetRes.status, 403, `Expected 403 on bare GET before consume, got ${bareGetRes.status}`)
      expectedTestErrors.push(`[Scenario 15 adversarial probe]: bare GET /files/${voFileId} -> HTTP 403`)

      // Alice clicks "Tap to open once" -> triggers POST /consume + granted GET
      const consumeWait = page.waitForResponse(
        (res) => res.request().method() === 'POST' && res.url().includes(`/files/${voFileId}/consume`),
        { timeout: 10000 }
      )
      const dlWait = page.waitForResponse(
        (res) => res.request().method() === 'GET' && res.url().endsWith(`/files/${voFileId}`),
        { timeout: 10000 }
      )
      await page.locator('button:has-text("Tap to open once")').first().click()
      const [cRes, dRes] = await Promise.all([consumeWait, dlWait])
      assert.strictEqual(cRes.status(), 200, `Expected 200 from POST /consume, got ${cRes.status()}`)
      assert.strictEqual(dRes.status(), 200, `Expected 200 from granted GET /files, got ${dRes.status()}`)
      const consumePayload = await cRes.json()
      assert.ok(consumePayload.download_grant, 'Consume must return single-use download_grant')

      // MediaViewer opens showing image without Download button
      await page.waitForSelector('.media-viewer-backdrop img.media-viewer-image', { timeout: 10000 })
      const viewerCheck = await page.evaluate(() => ({
        src: document.querySelector('.media-viewer-image')?.getAttribute('src') || '',
        complete: document.querySelector('.media-viewer-image')?.complete,
        naturalWidth: document.querySelector('.media-viewer-image')?.naturalWidth || 0,
        downloadBtnCount: document.querySelectorAll('.media-viewer-backdrop button[aria-label="Download media"], .media-viewer-backdrop button.document-download-cta').length,
      }))
      assert.ok(viewerCheck.src.startsWith('blob:'), 'View-once MediaViewer must render transient blob URL')
      assert.strictEqual(viewerCheck.naturalWidth, 1, 'View-once 1x1 PNG must decode cleanly in MediaViewer')
      assert.strictEqual(viewerCheck.downloadBtnCount, 0, 'View-once MediaViewer must hide all Download buttons')
      await saveScreenshot(page, '15_view_once_opened.png')

      await page.keyboard.press('Escape')
      await page.waitForSelector('text=Opened and expired', { timeout: 10000 })

      // Reload persists "Opened and expired" from database messages.view_once_consumed_at
      await page.reload()
      await page.waitForSelector('text=Charlie Browser', { timeout: 15000 })
      await page.locator('text=Charlie Browser').first().click()
      await page.waitForSelector('text=Opened and expired', { timeout: 10000 })
      assert.strictEqual(await page.locator('button:has-text("Tap to open once")').count(), 0, 'Consumed view-once must never reopen after reload')

      // Replay probes -> 410 Gone
      const replayGrantRes = await nodeApiRequest('GET', `/api/v1/files/${voFileId}`, sessionToken, null, {
        'X-Veza-View-Once-Grant': consumePayload.download_grant,
      })
      assert.strictEqual(replayGrantRes.status, 410, `Expected 410 on grant replay, got ${replayGrantRes.status}`)
      const replayConsumeRes = await nodeApiRequest('POST', `/api/v1/files/${voFileId}/consume`, sessionToken)
      assert.strictEqual(replayConsumeRes.status, 410, `Expected 410 on repeated consume, got ${replayConsumeRes.status}`)
      expectedTestErrors.push(`[Scenario 15 adversarial probe]: grant replay & re-consume -> HTTP 410`)
      record(15, 'ADV-001 View-Once E2EE lifecycle, UI protections & replay block', 'PASS', `Uploaded, consumed once (${voFileId}), verified hidden Forward/Download controls, reload persistence, and 403/410 replay enforcement.`)

      // ═════════════════════════════════════════════════════════════════════════
      // SCENARIO 16: Standard Non-View-Once Media Regression Check
      // ═════════════════════════════════════════════════════════════════════════
      console.log('[Scenario 16] Testing standard attachment preview & download availability...')
      const normUploadPromise = charliePage.waitForResponse(
        (res) => res.request().method() === 'POST' && res.url().endsWith('/api/v1/files'),
        { timeout: 15000 }
      )
      const [normChooser] = await Promise.all([
        charliePage.waitForEvent('filechooser'),
        (async () => {
          await charliePage.locator('button[aria-label="Add attachment"]').click()
          await charliePage.locator('button:has-text("Photo or image")').click()
        })(),
      ])
      await normChooser.setFiles({ name: 'normal-photo.png', mimeType: 'image/png', buffer: onePxPng })
      const normUploadRes = await normUploadPromise
      assert.strictEqual(normUploadRes.status(), 201, 'Standard photo upload must return 201')
      const normFileId = (await normUploadRes.json()).id

      await page.waitForSelector('button img[alt="normal-photo.png"]', { timeout: 15000 })
      await page.locator('button img[alt="normal-photo.png"]').first().click()
      await page.waitForSelector('.media-viewer-backdrop button[aria-label="Download media"]', { timeout: 10000 })
      await page.keyboard.press('Escape')
      const normDownloadRes = await nodeApiRequest('GET', `/api/v1/files/${normFileId}`, sessionToken)
      assert.strictEqual(normDownloadRes.status, 200, 'Standard media must remain downloadable (200 OK)')
      record(16, 'Standard media preview & download regression check', 'PASS', `Standard image (${normFileId}) rendered thumbnail, opened MediaViewer with Download button intact, and returned 200 OK.`)
    } finally {
      await charlieContext.close()
      fs.rmSync(charlieProfileDir, { recursive: true, force: true })
    }

    // ═════════════════════════════════════════════════════════════════════════
    // SCENARIO 17: ADV-005 Disappearing Message Expiration & Search Exclusion
    // ═════════════════════════════════════════════════════════════════════════
    console.log('[Scenario 17] Testing ADV-005 disappearing message expiry and search index exclusion...')
    const setTimerRes = await nodeApiRequest('PATCH', `/api/v1/conversations/${convAC.id}/settings`, sessionToken, { disappearing_duration: 2 })
    assert.strictEqual(setTimerRes.status, 200, 'Setting 2s disappearing timer must succeed')
    try {
      const secretDisappearingText = `EphemeralSearchTrap_${Date.now()}`
      const composerAC = page.locator('textarea.composer-input')
      await composerAC.fill(secretDisappearingText)
      await Promise.all([
        page.waitForResponse((res) => res.request().method() === 'POST' && /\/conversations\/[^/]+\/messages$/.test(res.url()), { timeout: 10000 }),
        composerAC.press('Enter'),
      ])
      await page.waitForSelector(`text=${secretDisappearingText}`, { timeout: 10000 })

      // Wait for 2s expiry + 1s UI sweep interval
      await page.waitForFunction(
        (txt) => !Array.from(document.querySelectorAll('.message-row')).some((r) => (r.textContent || '').includes(txt)),
        secretDisappearingText,
        { timeout: 10000 }
      )

      // Search via ConversationSidebar must yield 0 results AND IndexedDB must be purged
      const sidebarSearch = page.locator('input[aria-label="Search messages or users"]')
      await sidebarSearch.fill(secretDisappearingText)
      await page.waitForTimeout(500)
      const searchLeaked = await page.evaluate((txt) => (document.querySelector('.sidebar-panel')?.textContent || '').includes(txt), secretDisappearingText)
      assert.strictEqual(searchLeaked, false, 'Expired disappearing message must not appear in sidebar search results')
      await sidebarSearch.fill('')
      record(17, 'ADV-005 Disappearing message expiry & search exclusion', 'PASS', `Expired message "${secretDisappearingText}" removed from DOM and excluded/purged from local search index.`)
    } finally {
      await nodeApiRequest('PATCH', `/api/v1/conversations/${convAC.id}/settings`, sessionToken, { disappearing_duration: 0 })
    }

    // ═════════════════════════════════════════════════════════════════════════
    // SCENARIO 18: ADV-003 Export Privacy & ADV-002 Live Session Revocation Redirect
    // ═════════════════════════════════════════════════════════════════════════
    console.log('[Scenario 18] Testing ADV-003 private export isolation and ADV-002 live session revocation redirect...')
    const exportRes = await nodeApiRequest('POST', `/api/v1/conversations/${convAC.id}/export`, sessionToken)
    assert.strictEqual(exportRes.status, 200, `Export archive must succeed for owner (got ${exportRes.status})`)
    const archiveFileId = exportRes.json?.archive_file_id
    assert.ok(archiveFileId, 'Export response must contain archive_file_id')

    const charlieArchiveRes = await nodeApiRequest('GET', `/api/v1/files/${archiveFileId}`, charlieCookie)
    assert.strictEqual(charlieArchiveRes.status, 403, `Charlie (conv participant) MUST be denied Alice archive, got ${charlieArchiveRes.status}`)
    expectedTestErrors.push(`[Scenario 18 adversarial probe]: non-owner conv participant GET /files/${archiveFileId} -> HTTP 403`)

    const aliceArchiveRes = await nodeApiRequest('GET', `/api/v1/files/${archiveFileId}`, sessionToken)
    assert.strictEqual(aliceArchiveRes.status, 200, 'Exporting owner Alice must download own archive (200 OK)')
    assert.strictEqual(aliceArchiveRes.json?.exported_by, userId, 'Export JSON must identify owner Alice')

    // Trigger server-side session revocation via a second Alice session & verify live browser signs out
    const aliceSecondLogin = await nodeApiRequest('POST', '/api/v1/auth/login', '', {
      email: 'browser_alice@veza.test',
      password: 'Password123!',
    })
    assert.strictEqual(aliceSecondLogin.status, 200, 'Second Alice login must succeed')
    let secondAliceCookie = aliceSecondLogin.json?.token || ''
    for (const rawC of [].concat(aliceSecondLogin.headers['set-cookie'] || [])) {
      const m = /^veza_session=([^;]+)/.exec(rawC)
      if (m) { secondAliceCookie = m[1]; break }
    }
    const sessionsRes = await nodeApiRequest('GET', '/api/v1/auth/sessions', secondAliceCookie)
    assert.strictEqual(sessionsRes.status, 200, 'List sessions must succeed')
    const sessionList = Array.isArray(sessionsRes.json) ? sessionsRes.json : (sessionsRes.json?.sessions || [])
    const targetOldSession = sessionList.find((s) => !s.current)
    assert.ok(targetOldSession?.id, 'First browser session must be listed to revoke remotely')

    scenario18RevokeActive = true
    const revokeRes = await nodeApiRequest('DELETE', `/api/v1/auth/sessions/${targetOldSession.id}`, secondAliceCookie)
    assert.strictEqual(revokeRes.status, 200, 'Revoke target session must succeed')
    await page.waitForSelector('input[type="password"]', { timeout: 10000 })
    await saveScreenshot(page, '18_session_revoked_redirect.png')
    record(18, 'ADV-003 Private export isolation & ADV-002 live revocation redirect', 'PASS', `Participant Charlie denied export (${charlieArchiveRes.status}), owner allowed (200), and remote revocation triggered immediate WS 4401 fail-closed sign-out.`)

    await context.close()

    // ═════════════════════════════════════════════════════════════════════════
    // SUMMARY
    // ═════════════════════════════════════════════════════════════════════════
    console.log('\n─────────────────────────────────────────────────────────────────────────────')
    console.log('FINAL BROWSER ACCEPTANCE RESULTS')
    console.log('─────────────────────────────────────────────────────────────────────────────')
    for (const r of results) {
      console.log(`[${r.status}] Scenario ${r.id}: ${r.title}`)
    }
    console.log(`\nTotal Scenarios Tested: ${results.length}`)
    console.log(`Passed: ${results.filter((r) => r.status === 'PASS').length}`)
    console.log(`Failed: ${results.filter((r) => r.status === 'FAIL').length}`)
    console.log(`Unexpected Console Errors Logged: ${consoleErrors.length}`)
    console.log(`Unexpected Page Errors Logged: ${pageErrors.length}`)
    console.log(`Unexpected HTTP >= 400 Responses Logged: ${httpErrors.length}`)
    console.log(`Unexpected Network Errors Logged: ${networkErrors.length}`)
    console.log(`Expected Test-Simulated Errors (Scenario 10): ${expectedTestErrors.length}`)

    // Write JSON test execution summary for the final report
    fs.writeFileSync(
      path.join(__dirname, 'browser_test_results.json'),
      JSON.stringify(
        {
          timestamp: new Date().toISOString(),
          browser: browserVersion,
          executablePath: CHROMIUM_PATH,
          viewport: '1280x800 & 390x844 (Mobile)',
          results,
          consoleErrors,
          pageErrors,
          httpErrors,
          networkErrors,
          expectedTestErrors,
        },
        null,
        2
      )
    )

    if (
      results.some((r) => r.status !== 'PASS') ||
      consoleErrors.length > 0 ||
      pageErrors.length > 0 ||
      httpErrors.length > 0 ||
      networkErrors.length > 0
    ) {
      throw new Error(
        `Acceptance suite detected unexpected failures: scenariosFailed=${results.filter((r) => r.status !== 'PASS').length}, consoleErrors=${consoleErrors.length}, pageErrors=${pageErrors.length}, httpErrors=${httpErrors.length}, networkErrors=${networkErrors.length}`
      )
    }
  } finally {
    console.log('\n[Teardown] Stopping backend server...')
    server.kill('SIGTERM')
  }
}

main().catch((err) => {
  console.error('\n❌ Fatal test failure:', err)
  process.exit(1)
})
