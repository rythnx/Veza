import test from 'node:test'
import assert from 'node:assert'

const BASE_URL = 'http://127.0.0.1:8080/api/v1'

// Minimal valid 1x1 PNG bytes (RGBA)
const VALID_PNG_BYTES = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, // PNG Signature
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, // IHDR header
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, // 1x1
  0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89,
  0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, // IDAT header
  0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01,
  0x0d, 0x0a, 0x2d, 0xb4,
  0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, // IEND header
  0xae, 0x42, 0x60, 0x82
])

test('GOOGLE DRIVE CLOUD STORAGE & AVATAR END-TO-END FLOW', async (t) => {
  const ts = Date.now()
  const username = `avatar_tester_${ts}`
  const email = `avatar_${ts}@veza.local`
  const password = 'Password123!'

  let token = ''
  let userId = ''
  let avatarId = ''
  let avatarUrl = ''

  await t.test('1. Register and Authenticate User', async () => {
    // Register
    const regRes = await fetch(`${BASE_URL}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username,
        email,
        password,
        display_name: 'Avatar Tester',
      }),
    })
    const regData = await regRes.json()
    assert.strictEqual(regRes.status, 201, `Register failed: ${JSON.stringify(regData)}`)
    assert.ok(regData.user_id)
    assert.ok(regData.dev_otp)

    // Verify
    const verifyRes = await fetch(`${BASE_URL}/auth/verify-email`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        user_id: regData.user_id,
        otp: regData.dev_otp,
      }),
    })
    const verifyData = await verifyRes.json()
    assert.strictEqual(verifyRes.status, 200)
    assert.ok(verifyData.token)

    token = verifyData.token
    userId = verifyData.user.id
  })

  await t.test('2. Upload Avatar Image via POST /api/v1/users/me/avatar', async () => {
    const formData = new FormData()
    const blob = new Blob([VALID_PNG_BYTES], { type: 'image/png' })
    formData.append('avatar', blob, 'avatar.png')

    const uploadRes = await fetch(`${BASE_URL}/users/me/avatar`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
      },
      body: formData,
    })

    const uploadData = await uploadRes.json()
    assert.strictEqual(uploadRes.status, 200, `Upload failed: ${JSON.stringify(uploadData)}`)
    assert.ok(uploadData.avatar_id, 'Response contains avatar_id')
    assert.ok(uploadData.avatar_url, 'Response contains avatar_url')
    assert.strictEqual(uploadData.avatar_url, `/api/v1/files/${uploadData.avatar_id}`)

    avatarId = uploadData.avatar_id
    avatarUrl = uploadData.avatar_url
  })

  await t.test('3. Verify Profile Persistence on GET /api/v1/users/me', async () => {
    const meRes = await fetch(`${BASE_URL}/users/me`, {
      headers: { Authorization: `Bearer ${token}` },
    })
    const meData = await meRes.json()
    assert.strictEqual(meRes.status, 200)
    assert.strictEqual(meData.avatar_url, avatarUrl, 'avatar_url matches in snake_case')
    assert.strictEqual(meData.avatarUrl, avatarUrl, 'avatarUrl matches in camelCase')
    assert.strictEqual(meData.displayName, 'Avatar Tester')
  })

  await t.test('4. Verify Public Retrieval via GET /api/v1/files/{fileID} without Bearer Token', async () => {
    // Unauthenticated GET (simulating browser <img src="/api/v1/files/..." />)
    const fileRes = await fetch(`http://127.0.0.1:8080${avatarUrl}`, {
      method: 'GET',
    })
    assert.strictEqual(fileRes.status, 200, `File fetch returned ${fileRes.status}`)
    assert.strictEqual(fileRes.headers.get('content-type'), 'image/png')

    const arrayBuf = await fileRes.arrayBuffer()
    const receivedBuf = Buffer.from(arrayBuf)
    assert.deepStrictEqual(receivedBuf, VALID_PNG_BYTES, 'Downloaded avatar bytes match uploaded PNG exactly')
  })

  await t.test('5. Verify Public Profile Retrieval as Another User', async () => {
    const pubRes = await fetch(`${BASE_URL}/users/${userId}`, {
      headers: { Authorization: `Bearer ${token}` },
    })
    const pubData = await pubRes.json()
    assert.strictEqual(pubRes.status, 200)
    assert.strictEqual(pubData.avatar_url, avatarUrl, 'Other users see updated avatar_url')
    assert.strictEqual(pubData.displayName, 'Avatar Tester')
  })

  await t.test('6. Security Verification: No GitHub Token Leaked in Responses or Headers', async () => {
    const meRes = await fetch(`${BASE_URL}/users/me`, {
      headers: { Authorization: `Bearer ${token}` },
    })
    const meText = await meRes.text()
    assert.strictEqual(meText.includes('ghp_'), false, 'No GitHub PAT in profile response')
    assert.strictEqual(meText.includes('github_pat_'), false, 'No fine-grained PAT in profile response')

    const fileRes = await fetch(`http://127.0.0.1:8080${avatarUrl}`)
    const headersStr = JSON.stringify(Object.fromEntries(fileRes.headers.entries()))
    assert.strictEqual(headersStr.includes('ghp_'), false, 'No GitHub PAT in file headers')
  })
})
