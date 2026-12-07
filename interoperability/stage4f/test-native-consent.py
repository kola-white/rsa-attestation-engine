#!/usr/bin/env python3
"""Non-interactive macOS parsing/privacy checks; not human consent acceptance."""
import json, os, pathlib, subprocess, sys, tempfile, time
binary = pathlib.Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix='cvera-holder-preview-') as directory:
    root = pathlib.Path(directory)
    root.chmod(0o700)
    path, receipt = root/'preview.json', root/'receipt.json'
    preview = dict(id='a'*64, verifier='verifier.synthetic.invalid',
                   credentialFingerprint='b'*64, requestHash='c'*64,
                   expires=int(time.time())+120, scope='Entire signed credential',
                   claims={'synthetic': True, 'private_fixture': 'NOT_FOR_OUTPUT'})
    def run(data=preview, mode=0o600):
        path.write_text(json.dumps(data)); path.chmod(mode)
        result = subprocess.run([str(binary),'validate',str(path),str(receipt)],capture_output=True,text=True,timeout=10)
        assert 'NOT_FOR_OUTPUT' not in result.stdout+result.stderr
        assert not receipt.exists()
        return result
    result = run()
    assert result.returncode==0
    assert json.loads(result.stdout)=={'previewValidated':True,'authorizationObtained':False}
    for patch in [dict(expires=int(time.time())-1),dict(id='invalid'),dict(claims=[]),dict(verifier='')]:
        assert run({**preview,**patch}).returncode!=0
    assert run(mode=0o644).returncode!=0
    run()
    link = root/'linked-preview.json'; link.symlink_to(path)
    result = subprocess.run([str(binary),'validate',str(link),str(receipt)],capture_output=True,text=True,timeout=10)
    assert result.returncode!=0 and not receipt.exists()
    print(json.dumps(dict(classification='SYNTHETIC_NATIVE_PARSER',cases=7,allPass=True,humanConsentObtained=False,claimsPrinted=False)))
