#!/usr/bin/env python3
"""Offline distribution contract checks, not a platform approval or network test."""
import hashlib, json, pathlib, subprocess, sys, tempfile, unittest, zipfile
ROOT=pathlib.Path(__file__).resolve().parents[2]

class PackageContract(unittest.TestCase):
 def test_zip_is_deterministic_public_only_and_honestly_unpublished(self):
  with tempfile.TemporaryDirectory(prefix='cvera-mcp03-package-') as temporary:
   outputs=[]
   for name in ['first.zip','second.zip']:
    out=pathlib.Path(temporary)/name
    subprocess.run([sys.executable,str(ROOT/'distribution/mcp03/build-plugin.py'),'--output',str(out)],check=True,stdout=subprocess.PIPE)
    outputs.append(out.read_bytes())
    manifest=json.loads(out.with_suffix('.manifest.json').read_text())
    self.assertEqual(manifest['status'],'ENGINEERING_DRAFT_NOT_SUBMISSION_READY')
    self.assertFalse(any(manifest[k] for k in ['registered','submitted','published','externalActivation']))
    self.assertEqual(manifest['archiveSHA256'],hashlib.sha256(outputs[-1]).hexdigest())
    with zipfile.ZipFile(out) as archive:
     self.assertEqual(set(archive.namelist()),{'plugin.json','mcp.json','LICENSE','assets/icon.png','assets/logo.png'})
     for item in archive.namelist():
      raw=archive.read(item)
      self.assertNotIn(b'PRIVATE KEY',raw)
      self.assertEqual(hashlib.sha256(raw).hexdigest(),manifest['filesSHA256'][item])
     plugin=json.loads(archive.read('plugin.json'));mcp=json.loads(archive.read('mcp.json'))
     self.assertEqual(plugin['license'],json.loads((ROOT/'package.json').read_text())['license'])
     self.assertEqual(plugin['license'],'Apache-2.0')
     self.assertNotIn('hooks',plugin['extensions']['com.openai'])
     server=mcp['mcpServers']['cvera'];auth=server['extensions']['com.openai']['auth']
     self.assertEqual(server['url'],'https://api.cvera.app/mcp')
     self.assertEqual(server['type'],'streamable-http')
     self.assertFalse(server.get('headers'))
     self.assertEqual(auth['client'],{'mode':'dcr'})
     self.assertEqual(auth['type'],'oauth')
     self.assertEqual(auth['resource'],server['url'])
     self.assertEqual(set(auth['baseScopes']),{'cvera:verify','cvera:transactions','offline_access'})
   self.assertEqual(outputs[0],outputs[1])

if __name__=='__main__':unittest.main()
