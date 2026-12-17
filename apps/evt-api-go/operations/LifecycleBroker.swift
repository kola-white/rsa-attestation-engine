// Fixed-purpose owner-only credential delivery. Existing DB and holder helpers
// are untouched. macOS must authorize this distinct signed application's access
// to the existing migration credential; choose Allow once, never export a secret.
import Foundation
import Security
import CryptoKit
import LocalAuthentication
import Darwin

let fm=FileManager.default
let root=fm.homeDirectoryForCurrentUser.appendingPathComponent("Cvera-Recovery/stage4f/lifecycle-operator")
struct Denied:Error {}
func hash(_ data:Data)->String {SHA256.hash(data:data).map{String(format:"%02x",$0)}.joined()}
func privateRead(_ url:URL)throws->Data {
 let a=try fm.attributesOfItem(atPath:url.path)
 guard url.resolvingSymlinksInPath().path==url.path,a[.type] as? FileAttributeType == .typeRegular,
       (a[.ownerAccountID] as? NSNumber)?.uint32Value==getuid(),(a[.posixPermissions] as? NSNumber)?.intValue == 0o600 else {throw Denied()}
 return try Data(contentsOf:url)
}
func main()throws {
 guard CommandLine.arguments.count==3,["check","execute","reconcile"].contains(CommandLine.arguments[1]),
       let parsed=UUID(uuidString:CommandLine.arguments[2]),parsed.uuidString.lowercased()==CommandLine.arguments[2] else {throw Denied()}
 let attrs=try fm.attributesOfItem(atPath:root.path)
 guard root.resolvingSymlinksInPath().path==root.path,(attrs[.ownerAccountID] as? NSNumber)?.uint32Value==getuid(),(attrs[.posixPermissions] as? NSNumber)?.intValue==0o700 else {throw Denied()}
 let manifest=try JSONSerialization.jsonObject(with:privateRead(root.appendingPathComponent("broker.json"))) as? [String:Any]
 guard let m=manifest,let expected=m["brokerSHA256"] as? String,
       hash(try Data(contentsOf:URL(fileURLWithPath:CommandLine.arguments[0])))==expected,
       let allowed=m["operations"] as? [String],allowed.contains(parsed.uuidString.lowercased()),
       let until=m["validUntil"] as? Double,Date().timeIntervalSince1970<until,
       let knownHash=m["knownHostsSHA256"] as? String else {throw Denied()}
 let known=root.appendingPathComponent("ssh-known-hosts")
 guard hash(try privateRead(known))==knownHash else {throw Denied()}
 // No store/export mode and no arbitrary account/program/path/host parameters.
 let auth=LAContext();auth.localizedReason="Authorize one bounded Cvera lifecycle operation using the existing migration credential."
 let query:[String:Any]=[kSecClass as String:kSecClassGenericPassword,
  kSecAttrService as String:"app.cvera.infrastructure.cvera-prod-db",
  kSecAttrAccount as String:"cvera_migration_admin",kSecReturnData as String:true,
  kSecMatchLimit as String:kSecMatchLimitOne,kSecUseAuthenticationContext as String:auth]
 var item:CFTypeRef?
 guard SecItemCopyMatching(query as CFDictionary,&item)==errSecSuccess,
       let password=item as? Data,let value=String(data:password,encoding:.utf8),!value.isEmpty else {throw Denied()}
 guard Date().timeIntervalSince1970<until else {throw Denied()}
 var delivery=try JSONSerialization.data(withJSONObject:["password":value])
 defer {delivery.resetBytes(in:0..<delivery.count)}
 let p=Process();p.executableURL=URL(fileURLWithPath:"/usr/bin/ssh")
 p.arguments=["-T","-o","BatchMode=yes","-o","IdentitiesOnly=yes","-o","StrictHostKeyChecking=yes",
  "-o","UserKnownHostsFile="+known.path,"-o","ConnectTimeout=10","-o","ServerAliveInterval=15","-o","ServerAliveCountMax=4","-i",fm.homeDirectoryForCurrentUser.appendingPathComponent(".ssh/id_ed25519").path,
  "root@137.184.224.228","exec /opt/cvera/operations/lifecycle-control/lifecycle-control "+CommandLine.arguments[1]+" "+parsed.uuidString.lowercased()]
 p.environment=["HOME":fm.homeDirectoryForCurrentUser.path,"PATH":"/usr/bin:/bin"]
 let input=Pipe(),output=Pipe();p.standardInput=input;p.standardOutput=output;p.standardError=FileHandle.nullDevice
 try p.run();try input.fileHandleForWriting.write(contentsOf:delivery);try input.fileHandleForWriting.close()
 let raw=output.fileHandleForReading.readDataToEndOfFile();p.waitUntilExit()
 let expectedOutcome=CommandLine.arguments[1]=="check" ? "PREFLIGHT_VALIDATED_NO_MUTATION" : "COMMITTED_RESULT_RETAINED"
 guard p.terminationStatus==0,raw.count<=16384,let result=try JSONSerialization.jsonObject(with:raw) as? [String:Any],
       result["operation"] as? String==parsed.uuidString.lowercased(),result["outcome"] as? String==expectedOutcome else {throw Denied()}
 // Runner emits only IDs/outcome; credentials and diagnostics remain protected
 // on the server. Do not forward arbitrary remote text to terminal/log output.
 let safe:[String:Any]=["operation":parsed.uuidString.lowercased(),"outcome":expectedOutcome,"secretExported":false]
 print(String(data:try JSONSerialization.data(withJSONObject:safe,options:.sortedKeys),encoding:.utf8)!)
}
do {try main()}catch{print("{\"outcome\":\"DENIED_OR_UNCERTAIN_RECONCILE_ORIGINAL_OPERATION\",\"secretExported\":false}");exit(1)}
