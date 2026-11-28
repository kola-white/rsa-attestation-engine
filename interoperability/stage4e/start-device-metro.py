#!/usr/bin/env python3
"""Serve/bundle a development fixture; never load genuine dotenv credentials."""
import json,os,pathlib,subprocess,sys
root=pathlib.Path(__file__).resolve().parents[2]
def environment(directory):
 fixture=json.loads((directory/'device-fixture.json').read_text())
 if fixture.get('synthetic')is not True or not fixture.get('credential','').endswith('~'):raise RuntimeError('Synthetic fixture missing')
 env={k:v for k,v in os.environ.items()if not k.startswith(('EXPO_PUBLIC_','DO_','AWS_','KRATOS_','CVERA_'))}
 env.update(EXPO_NO_DOTENV='1',EXPO_NO_TELEMETRY='1',EXPO_OFFLINE='1',EXPO_PUBLIC_STAGE4E_DEVICE='1',EXPO_PUBLIC_STAGE4E_DEVICE_FIXTURE=json.dumps(fixture,separators=(',',':')),EXPO_PUBLIC_EVT_API_BASE_URL='https://stage4e-device.invalid',EXPO_PUBLIC_KRATOS_BASE_URL='https://stage4e-device.invalid',EXPO_PUBLIC_API_BASE_URL='https://stage4e-device.invalid')
 return env
if __name__=='__main__':
 directory=pathlib.Path(sys.argv[1]).resolve()
 # Standard native development-server bundling preserves the pinned NativeWind configuration.
 cmd=['npx','expo','start','--dev-client','--scheme','exp+cvera-stage4e-test','--lan','--port','8081','--clear']
 raise SystemExit(subprocess.run(cmd,cwd=root/'apps/evt-ui-expo',env=environment(directory)).returncode)
