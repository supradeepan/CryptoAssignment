export async function generateECCKeys() {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true, ['sign','verify']
  )
  return {
    publicKey: await crypto.subtle.exportKey('jwk', keyPair.publicKey),
    privateKey: await crypto.subtle.exportKey('jwk', keyPair.privateKey)
  }
}

export async function eccSign(data, privateKeyJwk) {
  const key = await crypto.subtle.importKey('jwk', privateKeyJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign'])
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(data))
  return btoa(String.fromCharCode(...new Uint8Array(sig)))
}

export async function eccVerify(data, signature, publicKeyJwk) {
  const key = await crypto.subtle.importKey('jwk', publicKeyJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
  const sigBytes = Uint8Array.from(atob(signature), c => c.charCodeAt(0))
  return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sigBytes, new TextEncoder().encode(data))
}

let blockchain = []

export function addBlock(data, signature) {
  const prevHash = blockchain.length ? blockchain[blockchain.length-1].hash : '0'
  const block = {
    index: blockchain.length + 1,
    timestamp: new Date().toISOString(),
    data,
    signature,
    prevHash,
    hash: simpleHash(data + signature + prevHash)
  }
  blockchain.push(block)
  return block
}

export function getBlockchain() {
  return blockchain
}

function simpleHash(str) {
  let hash = 0
  for (let i = 0; i < str.length; i++) {
    hash = (hash << 5) - hash + str.charCodeAt(i)
    hash |= 0
  }
  return hash.toString()
}
