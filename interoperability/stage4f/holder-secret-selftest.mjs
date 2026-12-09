// Dedicated non-secret operational selftest; never a holder key or verifier.
import fs from "node:fs";
const input=fs.readFileSync(0,"utf8");
if(input!=="NONSECRET_HOLDER_KEYCHAIN_SELFTEST")process.exit(1);
const fd=fs.openSync("/holder/selftest-receipt","wx",0o600);
fs.writeFileSync(fd,"NONSECRET_PIPE_DELIVERY");fs.fsyncSync(fd);fs.closeSync(fd);
console.log(JSON.stringify({stdinDelivery:true,privateKeysGenerated:false}));
