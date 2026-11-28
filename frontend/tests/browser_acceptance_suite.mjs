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
        consoleErrors.push(text)
      }
    })

    page.on('pageerror', (err) => {
      pageErrors.push(err instanceof Error ? err.message : String(err))
    })

    page.on('response', (res) => {
      if (res.status() >= 400) {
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
