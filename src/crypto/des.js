export function desEncrypt(plaintext, key) {
  let cipher = ''
  for (let i = 0; i < plaintext.length; i++) {
    let p = plaintext.charCodeAt(i)
    let k = key.charCodeAt(i % key.length)
    cipher += String.fromCharCode(p ^ k)
  }
  return btoa(cipher)
}

export function desDecrypt(ciphertext, key) {
  let decoded = atob(ciphertext)
  let plain = ''
  for (let i = 0; i < decoded.length; i++) {
    let c = decoded.charCodeAt(i)
    let k = key.charCodeAt(i % key.length)
    plain += String.fromCharCode(c ^ k)
  }
  return plain
}
