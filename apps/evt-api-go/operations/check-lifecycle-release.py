"""Fail closed on new advisories for the exact owner-only lifecycle binary."""
import json,pathlib,sys
root=pathlib.Path(sys.argv[1]);build=(root/'lifecycle-control-build.txt').read_text()
if not all(x in build for x in ['go1.26.12','GOOS=linux','GOARCH=amd64']):raise SystemExit('Unexpected lifecycle toolchain/target')
raw=(root/'lifecycle-control-vuln.json').read_text();decoder=json.JSONDecoder();findings=set();binary=sbom=False
while raw.strip():
 value,end=decoder.raw_decode(raw.lstrip());raw=raw.lstrip()[end:]
 if 'config' in value:binary=value['config'].get('scan_mode')=='binary'
 if 'SBOM' in value:sbom=value['SBOM'].get('go_version')=='go1.26.12'
 if 'finding' in value:findings.add(value['finding']['osv'])
# Existing reviewed RSA/TLS and dormant publisher dispositions apply only to
# the same reused paths; this is not a patched-version/zero-findings assertion.
# The public-client OAuth SDK path is not used by this fixed owner-only runner.
reviewed={'GO-2025-4017','GO-2025-4233','GO-2026-4771','GO-2026-4772','GO-2026-5004','GO-2026-5676','GO-2026-5764','GO-2026-5932','GO-2026-6860','GO-2026-6866'}
if not binary or not sbom or findings-reviewed:raise SystemExit('Lifecycle advisory applicability review required: '+', '.join(sorted(findings-reviewed)))
print('Owner-only lifecycle binary advisory dispositions rechecked:',sorted(findings))
