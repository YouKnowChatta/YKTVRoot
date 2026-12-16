

const fs = require('fs');
const path = require('path');
const os = require('os');
const base = process.env.YKTVROOT_CONFIG_DIR || path.join(os.homedir(), '.config', 'yktvroot');
const cfgPath = process.env.YKTVROOT_SIGNER_CERT || path.join(base, 'private', 'tizenbrewInstallerConfig.json');
const forge = require(path.join(__dirname, 'tizenjs', 'node_modules', 'node-forge'));
const JSZip = require(path.join(__dirname, 'tizenjs', 'node_modules', 'jszip'));
const { Signature } = require(path.join(__dirname, 'tizenjs', 'index.js'));
(async () => {
  const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
  if (!cfg.authorCert || !cfg.distributorCert || !cfg.password) throw new Error('certificate bundle is missing required fields');
  const input = process.argv[2], output = process.argv[3];
  if (!input || !output) throw new Error('usage: node sign.js <input-unsigned.wgt> <output-signed.wgt>');
  const zip = await JSZip.loadAsync(fs.readFileSync(input));
  const files = [];
  for (const name of Object.keys(zip.files)) {
    const f = zip.files[name];
    if (f.dir) continue;
    if (name.includes('signature') && name.endsWith('.xml')) continue;
    files.push({ uri: encodeURIComponent(name), data: await f.async('nodebuffer') });
  }
  const authorP12 = forge.pkcs12.pkcs12FromAsn1(forge.asn1.fromDer(Buffer.from(cfg.authorCert, 'base64').toString('binary')), false, cfg.password);
  const distP12 = forge.pkcs12.pkcs12FromAsn1(forge.asn1.fromDer(Buffer.from(cfg.distributorCert, 'base64').toString('binary')), false, cfg.password);
  const a = await new Signature('AuthorSignature', files).sign(authorP12);
  const d = await new Signature('DistributorSignature', a).sign(distP12);
  const out = new JSZip();
  for (const f of d) out.file(decodeURIComponent(f.uri), f.data);
  const buf = await out.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' });
  fs.writeFileSync(output, buf);
  console.log('written', path.basename(output), buf.length, 'bytes,', d.length, 'files');
})().catch(e => { console.error('ERR', e && e.message ? e.message : e); process.exit(1); });
