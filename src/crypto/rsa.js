export async function generateRSAKeys() {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1,0,1]), hash: 'SHA-256' },
    true, ['encrypt','decrypt']
  )
  return {
    publicKey: await crypto.subtle.exportKey('jwk', keyPair.publicKey),
    privateKey: await crypto.subtle.exportKey('jwk', keyPair.privateKey)
  }
}

export async function rsaEncrypt(text, publicKeyJwk) {
  const key = await crypto.subtle.importKey('jwk', publicKeyJwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt'])
  const data = new TextEncoder().encode(text)
  const cipher = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, data)
  return btoa(String.fromCharCode(...new Uint8Array(cipher)))
}

export async function rsaDecrypt(ciphertext, privateKeyJwk) {
  const key = await crypto.subtle.importKey('jwk', privateKeyJwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt'])
  const data = Uint8Array.from(atob(ciphertext), c => c.charCodeAt(0))
  const plain = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, key, data)
  return new TextDecoder().decode(plain)
}
