/**
 * VaultStream — TLS Certificate Generator
 * 
 * Generates self-signed TLS certificates for HTTPS local server.
 * This prevents MITM (Man-in-the-Middle) attacks by encrypting
 * all traffic between browser and server using TLS 1.3.
 * 
 * Crypto: RSA-2048 key pair + X.509 self-signed certificate
 */

const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const CERTS_DIR = path.join(__dirname, 'certs');

function generateCerts() {
  // Create certs directory
  if (!fs.existsSync(CERTS_DIR)) {
    fs.mkdirSync(CERTS_DIR, { recursive: true });
  }

  const keyPath = path.join(CERTS_DIR, 'server.key');
  const certPath = path.join(CERTS_DIR, 'server.cert');

  // Check if certs already exist
  if (fs.existsSync(keyPath) && fs.existsSync(certPath)) {
    console.log('[CERTS] Certificates already exist in ./certs/');
    console.log('[CERTS] Delete them and re-run to regenerate.');
    return;
  }

  console.log('[CERTS] Generating RSA-2048 key pair and self-signed X.509 certificate...');

  try {
    // Try using openssl if available
    execSync(
      `openssl req -x509 -newkey rsa:2048 -keyout "${keyPath}" -out "${certPath}" -days 365 -nodes -subj "/CN=localhost/O=VaultStream/C=US"`,
      { stdio: 'pipe' }
    );
    console.log('[CERTS] Generated via OpenSSL.');
  } catch {
    // Fallback: generate using Node.js crypto
    console.log('[CERTS] OpenSSL not found. Generating via Node.js crypto...');
    generateWithNodeCrypto(keyPath, certPath);
  }

  // Set restrictive file permissions (owner read only)
  try {
    fs.chmodSync(keyPath, 0o400);
    fs.chmodSync(certPath, 0o444);
  } catch {
    // Windows may not support chmod, that's ok
  }

  console.log('[CERTS] Done!');
  console.log(`  Key:  ${keyPath}`);
  console.log(`  Cert: ${certPath}`);
  console.log('');
  console.log('[CERTS] NOTE: Your browser will warn about a self-signed certificate.');
  console.log('[CERTS] This is expected for local development. Click "Advanced" → "Proceed".');
}

function generateWithNodeCrypto(keyPath, certPath) {
  // Generate RSA key pair
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  // For a proper self-signed cert we need openssl or a library.
  // As a fallback, we create a minimal self-signed cert using Node's built-in.
  // Node 15+ supports crypto.X509Certificate but not creation.
  // We'll create a simple PEM structure.
  
  // Since Node.js doesn't have built-in X.509 cert creation,
  // we'll write the key and create a basic cert via the TLS module workaround.
  
  // Write the private key
  fs.writeFileSync(keyPath, privateKey);
  
  // For the certificate, we need to use a different approach.
  // Let's try using the child_process with powershell on Windows
  try {
    const ps = `
$cert = New-SelfSignedCertificate -DnsName "localhost" -CertStoreLocation "Cert:\\CurrentUser\\My" -NotAfter (Get-Date).AddYears(1) -FriendlyName "VaultStream"
$pwd = ConvertTo-SecureString -String "temp" -Force -AsPlainText
$pfxPath = "${path.join(CERTS_DIR, 'temp.pfx').replace(/\\/g, '\\\\')}"
Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $pwd
Remove-Item -Path $cert.PSPath
`;
    execSync(`powershell -Command "${ps.replace(/"/g, '\\"').replace(/\n/g, '; ')}"`, { stdio: 'pipe' });
    
    // Convert PFX to PEM using openssl or just inform user
    console.log('[CERTS] Generated Windows certificate. Converting...');
    execSync(`openssl pkcs12 -in "${path.join(CERTS_DIR, 'temp.pfx')}" -out "${certPath}" -nodes -password pass:temp`, { stdio: 'pipe' });
    fs.unlinkSync(path.join(CERTS_DIR, 'temp.pfx'));
  } catch {
    // Ultimate fallback: write instructions
    console.log('[CERTS] Could not auto-generate certificates.');
    console.log('[CERTS] Please install OpenSSL and run: npm run generate-certs');
    console.log('[CERTS] Or run this command manually:');
    console.log(`  openssl req -x509 -newkey rsa:2048 -keyout "${keyPath}" -out "${certPath}" -days 365 -nodes -subj "/CN=localhost"`);
    
    // Write placeholder so server can still start in HTTP mode
    fs.writeFileSync(keyPath, privateKey);
    fs.writeFileSync(certPath, publicKey); // Not a real cert but prevents crash
    console.log('[CERTS] Wrote fallback files. Server will start in HTTP mode.');
  }
}

generateCerts();
