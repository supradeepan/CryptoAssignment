export async function aesEncrypt(plaintext, password) {
  const enc = new TextEncoder()
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const iv = crypto.getRandomValues(new Uint8Array(12))

  const keyMaterial = await crypto.subtle.importKey(
    'raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']
  )

  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    keyMaterial, { name: 'AES-GCM', length: 256 }, false, ['encrypt','decrypt']
  )

  const cipher = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv }, key, enc.encode(plaintext)
  )

  return {
    cipher: btoa(String.fromCharCode(...new Uint8Array(cipher))),
    iv: Array.from(iv),
    salt: Array.from(salt)
  }
}

export async function aesDecrypt(ciphertext, password, iv, salt) {
  try {
    const enc = new TextEncoder()
    const data = Uint8Array.from(atob(ciphertext), c => c.charCodeAt(0))

    const keyMaterial = await crypto.subtle.importKey(
      'raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']
    )

    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: new Uint8Array(salt), iterations: 100000, hash: 'SHA-256' },
      keyMaterial, { name: 'AES-GCM', length: 256 }, false, ['encrypt','decrypt']
    )

    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: new Uint8Array(iv) }, key, data
    )

    return new TextDecoder().decode(plain)
  } catch {
    return 'Decryption failed'
  }
}
