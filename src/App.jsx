import { useState } from 'react'
import { desEncrypt, desDecrypt } from './crypto/des'
import { aesEncrypt, aesDecrypt } from './crypto/aes'
import { generateRSAKeys, rsaEncrypt, rsaDecrypt } from './crypto/rsa'
import { generateECCKeys, eccSign, eccVerify, addBlock, getBlockchain } from './crypto/eccBlockchain'

export default function App() {
  const [agriData, setAgriData] = useState('')
  const [agriKey, setAgriKey] = useState('')
  const [agriCipher, setAgriCipher] = useState('')
  const [agriOutput, setAgriOutput] = useState('')

  const [bankData, setBankData] = useState('')
  const [bankKey, setBankKey] = useState('')
  const [aesData, setAesData] = useState(null)
  const [bankOutput, setBankOutput] = useState('')

  const [rsaData, setRsaData] = useState('')
  const [rsaKeys, setRsaKeys] = useState(null)
  const [rsaCipher, setRsaCipher] = useState('')
  const [rsaOutput, setRsaOutput] = useState('')

  const [record, setRecord] = useState('')
  const [eccKeys, setEccKeys] = useState(null)
  const [signature, setSignature] = useState('')
  const [verified, setVerified] = useState(null)
  const [blocks, setBlocks] = useState([])

  return (
    <div className="container">
      <h1>✍🏼 Cryptography Assignment Submission</h1>
      <h2> Group Details</h2>
      <h3>
        <ul>
          <li>Supradeepan K 2024PD14528</li>
          <li>Gayathri K 2024PD14523</li>
          <li>Deepika Tellapuram 2024PD14515</li>
          <li>J Vishnuvardhan Reddy 2024PD14527</li>
          <li>Sandhya Durga P B 2024PD14505</li>
        </ul>
      </h3>
      {/* DES */}
      <div className="card">
        <h2>DES - Crop Data</h2>
        <input placeholder="Crop / Soil Data" value={agriData} onChange={e => setAgriData(e.target.value)} />
        <input placeholder="Secret Key" value={agriKey} onChange={e => setAgriKey(e.target.value)} />
        <button onClick={() => setAgriCipher(desEncrypt(agriData, agriKey))}>Encrypt</button>
        <button onClick={() => setAgriOutput(desDecrypt(agriCipher, agriKey))}>Decrypt</button>
        <p><b>Encrypted:</b></p>
        <textarea readOnly value={agriCipher} />
        <p><b>Decrypted:</b> {agriOutput}</p>
      </div>

      {/* AES */}
      <div className="card">
        <h2>AES - Farm Financial Data</h2>
        <input placeholder="Transaction / Subsidy" value={bankData} onChange={e => setBankData(e.target.value)} />
        <input placeholder="Password" value={bankKey} onChange={e => setBankKey(e.target.value)} />
        <button onClick={async () => {
          const data = await aesEncrypt(bankData, bankKey)
          setAesData(data)
          setBankOutput('')
        }}>Encrypt</button>
        <button disabled={!aesData} onClick={async () =>
          setBankOutput(await aesDecrypt(aesData.cipher, bankKey, aesData.iv, aesData.salt))
        }>Decrypt</button>
        <p><b>Encrypted:</b></p>
        <textarea readOnly value={aesData?.cipher || ''} />
        <p><b>Decrypted:</b> {bankOutput}</p>
      </div>

      {/* RSA */}
      <div className="card">
        <h2>RSA - Govt / Legal Docs</h2>
        <input placeholder="Document Data" value={rsaData} onChange={e => setRsaData(e.target.value)} />
        <button onClick={async () => {
          const keys = await generateRSAKeys()
          setRsaKeys(keys)
          setRsaCipher('')
          setRsaOutput('')
        }}>🔑 Generate Key</button>
        <button disabled={!rsaKeys} onClick={async () =>
          setRsaCipher(await rsaEncrypt(rsaData, rsaKeys.publicKey))
        }>Encrypt</button>
        <button disabled={!rsaKeys} onClick={async () =>
          setRsaOutput(await rsaDecrypt(rsaCipher, rsaKeys.privateKey))
        }>Decrypt</button>

        <p><b>Public Key:</b></p>
        <pre>{rsaKeys ? JSON.stringify(rsaKeys.publicKey, null, 2) : 'Not generated'}</pre>

        <p><b>Private Key:</b></p>
        <pre>{rsaKeys ? JSON.stringify(rsaKeys.privateKey, null, 2) : 'Not generated'}</pre>

        <p><b>Encrypted:</b></p>
        <textarea readOnly value={rsaCipher} />
        <p><b>Decrypted:</b> {rsaOutput}</p>
      </div>

      {/* ECC + Blockchain */}
      <div className="card">
        <h2>ECC + Blockchain - Crop Ledger</h2>
        <input placeholder="Crop Record" value={record} onChange={e => setRecord(e.target.value)} />
        <button onClick={async () => setEccKeys(await generateECCKeys())}>🔑 Generate Key</button>
        <button disabled={!eccKeys} onClick={async () => {
          const sig = await eccSign(record, eccKeys.privateKey)
          setSignature(sig)
          addBlock(record, sig)
          setBlocks([...getBlockchain()])
        }}>Sign + Add Block</button>
        <button disabled={!eccKeys || !signature} onClick={async () =>
          setVerified(await eccVerify(record, signature, eccKeys.publicKey))
        }>Verify</button>
        <p><b>Verified:</b> {verified?.toString()}</p>
        <pre>{JSON.stringify(blocks, null, 2)}</pre>
      </div>
    </div>
  )
}
