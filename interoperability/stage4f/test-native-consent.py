#!/usr/bin/env python3
"""Non-interactive macOS parsing/privacy checks; not human consent acceptance."""
import json, os, pathlib, subprocess, sys, tempfile, time
binary = pathlib.Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix='cvera-holder-preview-') as directory:
    root = pathlib.Path(directory)
    root.chmod(0o700)
    path, receipt = root/'preview.json', root/'receipt.json'
    # Exercise the real producer/consumer boundary, not invented hex-shaped IDs.
    producer = pathlib.Path(__file__).resolve().parents[2]/'tests/fixtures/holder-preview-contract.mjs'
    subprocess.run(['node',str(producer),'--write',str(path)],check=True,timeout=30)
    preview=json.loads(path.read_text())
    assert all(len(preview[k])==64 and all(c in '0123456789abcdef' for c in preview[k])
               for k in ['id','credentialFingerprint','requestHash'])
    def run(data=preview, mode=0o600):
        path.write_text(json.dumps(data)); path.chmod(mode)
        result = subprocess.run([str(binary),'validate',str(path),str(receipt)],capture_output=True,text=True,timeout=10)
        assert 'synthetic-holder' not in result.stdout+result.stderr
        assert not receipt.exists()
        return result
    result = run()
    assert result.returncode==0
    assert json.loads(result.stdout)=={'previewValidated':True,'authorizationObtained':False}
    receipt_check=subprocess.run(['node',str(producer),'--check-receipt',str(path)],
                                 check=True,capture_output=True,text=True,timeout=10)
    assert json.loads(receipt_check.stdout)=={'syntheticReceiptValidation':True,'humanConsentObtained':False}
    for patch in [dict(expires=int(time.time())-1),dict(id='invalid'),dict(claims=[]),dict(verifier='')]:
        assert run({**preview,**patch}).returncode!=0
    import base64
    for field in ['id','credentialFingerprint','requestHash']:
        for value in [base64.urlsafe_b64encode(bytes.fromhex(preview[field])).rstrip(b'=').decode(),
                      preview[field].upper(),preview[field][1:],'g'*64]:
            assert run({**preview,field:value}).returncode!=0
    assert run(mode=0o644).returncode!=0
    run()
    link = root/'linked-preview.json'; link.symlink_to(path)
    result = subprocess.run([str(binary),'validate',str(link),str(receipt)],capture_output=True,text=True,timeout=10)
    assert result.returncode!=0 and not receipt.exists()
    mcp_path=root/'mcp-preview.json'
    subprocess.run(['node',str(producer),'--write-mcp',str(mcp_path)],check=True,timeout=30)
    result=subprocess.run([str(binary),'validate',str(mcp_path),str(receipt)],capture_output=True,text=True,timeout=10)
    assert result.returncode==0 and not receipt.exists()
    subprocess.run(['node',str(producer),'--check-receipt',str(mcp_path)],check=True,capture_output=True,timeout=10)
    print(json.dumps(dict(classification='SYNTHETIC_ACTUAL_PRODUCER_NATIVE_PARSER',cases=20,allPass=True,humanConsentObtained=False,claimsPrinted=False)))
