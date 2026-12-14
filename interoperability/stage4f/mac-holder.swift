// macOS-only operational broker for the existing Stage 4E encrypted vault and
// Stage 4F CLI. No secret export command, API token, issuer key or network
// endpoint. Install/configure under the holder's private recovery directory.
import Foundation
import Security
import CryptoKit
import Darwin

struct Denied: Error {}
let fm = FileManager.default
let root = fm.homeDirectoryForCurrentUser.appendingPathComponent("Cvera-Recovery/stage4f/holder-control")
let service = "app.cvera.stage4f.holder-vault"
func hash(_ d: Data) -> String { SHA256.hash(data:d).map{String(format:"%02x",$0)}.joined() }
func privateDir(_ p: URL) throws {
    let a=try fm.attributesOfItem(atPath:p.path)
    guard a[.type] as? FileAttributeType == .typeDirectory,
          (a[.posixPermissions] as? NSNumber)?.intValue == 0o700,
          (a[.ownerAccountID] as? NSNumber)?.uint32Value == getuid(),
          p.resolvingSymlinksInPath().path == p.path else {throw Denied()}
}
func readPrivate(_ p: URL) throws -> Data {
    let a=try fm.attributesOfItem(atPath:p.path)
    guard a[.type] as? FileAttributeType == .typeRegular,
          ((a[.posixPermissions] as? NSNumber)?.intValue ?? 0o777) & 0o077 == 0,
          (a[.ownerAccountID] as? NSNumber)?.uint32Value == getuid(),
          ((a[.size] as? NSNumber)?.intValue ?? Int.max) <= (2 << 20),
          p.resolvingSymlinksInPath().path == p.path else {throw Denied()}
    return try Data(contentsOf:p)
}
func writeNew(_ p: URL,_ data: Data) throws {
    try privateDir(p.deletingLastPathComponent())
    let fd=open(p.path,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0o600)
    guard fd>=0 else {throw Denied()}
    let h=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
    try h.write(contentsOf:data);try h.synchronize();try h.close()
    let dir=open(p.deletingLastPathComponent().path,O_RDONLY);guard dir>=0 else {throw Denied()};defer{close(dir)}
    guard fsync(dir)==0 else {throw Denied()}
}
func query(_ account:String)->[String:Any] { [kSecClass as String:kSecClassGenericPassword,kSecAttrService as String:service,kSecAttrAccount as String:account] }
func store(_ account:String,_ secret:Data) throws {
    var trusted:SecTrustedApplication?;var access:SecAccess?
    guard SecTrustedApplicationCreateFromPath(CommandLine.arguments[0],&trusted)==errSecSuccess,let trusted=trusted,
          SecAccessCreate("Cvera holder vault passphrase" as CFString,[trusted] as CFArray,&access)==errSecSuccess,let access=access else {throw Denied()}
    var q=query(account);q[kSecValueData as String]=secret;q[kSecAttrAccess as String]=access
    guard SecItemAdd(q as CFDictionary,nil)==errSecSuccess else {throw Denied()}
}
func lookup(_ account:String) throws -> Data {
    var q=query(account);q[kSecReturnData as String]=true;q[kSecMatchLimit as String]=kSecMatchLimitOne
    var value:CFTypeRef?
    guard SecItemCopyMatching(q as CFDictionary,&value)==errSecSuccess,let data=value as? Data else {throw Denied()}
    return data
}
func emit(_ value:[String:Any]) throws { print(String(data:try JSONSerialization.data(withJSONObject:value,options:.sortedKeys),encoding:.utf8)!) }
func main() throws {
    guard CommandLine.arguments.count>=2 else {throw Denied()}
    let requested=CommandLine.arguments[1]
    guard (CommandLine.arguments.count==2 && ["selftest","init","proof","preview","present"].contains(requested)) ||
          (CommandLine.arguments.count==3 && requested=="mcp-share" && CommandLine.arguments[2].range(of:"^[A-Za-z0-9_-]{43}$",options:.regularExpression) != nil) else {throw Denied()}
    let mode=CommandLine.arguments[1],data=root.appendingPathComponent("data"),runtime=root.appendingPathComponent("runtime")
    try privateDir(root);try privateDir(data);try privateDir(root.appendingPathComponent("bin"))
    guard let cfg=try JSONSerialization.jsonObject(with:readPrivate(root.appendingPathComponent("mechanism.json"))) as? [String:Any] else {throw Denied()}
    guard let image=cfg["imageID"] as? String,image.range(of:"^sha256:[a-f0-9]{64}$",options:.regularExpression) != nil,
          let socket=cfg["dockerSocket"] as? String,socket.hasPrefix(fm.homeDirectoryForCurrentUser.path+"/.docker/"),
          let files=cfg["runtimeSHA256"] as? [String:String],!files.isEmpty,
          let helperHash=cfg["helperSHA256"] as? String,hash(try Data(contentsOf:URL(fileURLWithPath:CommandLine.arguments[0])))==helperHash else {throw Denied()}
    for (name,expected) in files {
        guard !name.hasPrefix("/"), !name.split(separator:"/").contains("..") else {throw Denied()}
        let p=runtime.appendingPathComponent(name)
        guard p.resolvingSymlinksInPath().path==p.path,hash(try Data(contentsOf:p))==expected else {throw Denied()}
    }
    func child(_ arguments:[String],_ secret:Data?,_ directory:URL) throws -> Data {
        try privateDir(directory)
        let p=Process();p.executableURL=URL(fileURLWithPath:"/usr/local/bin/docker")
        p.arguments=["--host","unix://"+socket,"run","--rm","-i","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--user","\(getuid()):\(getgid())","--memory","256m","--cpus","1","--tmpfs","/tmp:rw,noexec,nosuid,size=16m","--mount","type=bind,source=\(runtime.path),target=/runtime,readonly","--mount","type=bind,source=\(directory.path),target=/holder",image,"/usr/bin/timeout","45s","node"]+arguments
        p.environment=["HOME":fm.homeDirectoryForCurrentUser.path,"PATH":"/usr/bin:/bin:/usr/local/bin"]
        let input=Pipe(),output=Pipe(),errors=Pipe();p.standardInput=input;p.standardOutput=output;p.standardError=errors
        try p.run();if let secret=secret {try input.fileHandleForWriting.write(contentsOf:secret)};try input.fileHandleForWriting.close()
        let result=output.fileHandleForReading.readDataToEndOfFile();_ = errors.fileHandleForReading.readDataToEndOfFile();p.waitUntilExit()
        guard p.terminationStatus==0,result.count<=16384 else {throw Denied()};return result
    }
    if mode=="selftest" {
        let account="selftest-"+UUID().uuidString,fixture=Data("NONSECRET_HOLDER_KEYCHAIN_SELFTEST".utf8)
        let test=root.appendingPathComponent("selftest-"+UUID().uuidString)
        try fm.createDirectory(at:test,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        try store(account,fixture)
        defer{SecItemDelete(query(account) as CFDictionary);try? fm.removeItem(at:test)}
        let restored=try lookup(account);guard restored==fixture else {throw Denied()}
        let output=try child(["/runtime/stage4f/holder-secret-selftest.mjs"],restored,test)
        guard let result=try JSONSerialization.jsonObject(with:output) as? [String:Any],result["stdinDelivery"] as? Bool == true else {throw Denied()}
        try emit(["selftest":"PASS","dedicatedKeychainService":true,"helperAccessRestricted":true,"network":"none","privateKeysGenerated":false]);return
    }
    if mode=="init" {
        guard !fm.fileExists(atPath:data.appendingPathComponent("holder.vault").path),!fm.fileExists(atPath:data.appendingPathComponent("holder-public.json").path) else {throw Denied()}
        var bytes=Data(count:32)
        guard bytes.withUnsafeMutableBytes({SecRandomCopyBytes(kSecRandomDefault,32,$0.baseAddress!)})==errSecSuccess else {throw Denied()}
        let secret=Data(bytes.base64EncodedString().utf8);bytes.resetBytes(in:0..<bytes.count)
        try store("holder",secret) // Duplicate or ambiguous state is never overwritten.
        let result=try child(["/runtime/stage4e/cli.mjs","init","/holder/holder.vault"],secret,data)
        guard let jwk=try JSONSerialization.jsonObject(with:result) as? [String:Any],Set(jwk.keys)==Set(["kty","n","e"]),jwk["kty"] as? String == "RSA",jwk["e"] as? String == "AQAB" else {throw Denied()}
        try writeNew(data.appendingPathComponent("holder-public.json"),result)
        try emit(["holderVaultCreated":true,"publicKeyRetained":true,"secretExported":false]);return
    }
    if mode=="proof" {
        guard let challenge=try JSONSerialization.jsonObject(with:readPrivate(data.appendingPathComponent("challenge.json"))) as? [String:Any],challenge["issuer"] as? String == "https://cvera.app",let nonce=challenge["nonce"] as? String,
              nonce.range(of:"^[A-Za-z0-9_-]{32,128}$",options:.regularExpression) != nil,
              let stamp=challenge["now"] as? Int,abs(Int(Date().timeIntervalSince1970)-stamp)<=30,
              let approved=cfg["holderKeyApproved"] as? Bool,approved,
              let expected=cfg["approvedPublicJWK_SHA256"] as? String,
              hash(try readPrivate(data.appendingPathComponent("holder-public.json")))==expected else {throw Denied()}
        let result=try child(["/runtime/stage4e/cli.mjs","proof","/holder/holder.vault","/holder/challenge.json"],lookup("holder"),data)
        try writeNew(data.appendingPathComponent("holder-proof.jwt"),result)
        try emit(["holderProofWritten":true,"secretExported":false]);return
    }
    if mode=="mcp-share" {
        let name="mcp03-"+CommandLine.arguments[2],job=data.appendingPathComponent(name),prefix="/holder/"+name
        try privateDir(job)
        guard !fm.fileExists(atPath:job.appendingPathComponent("preview.json").path),
              !fm.fileExists(atPath:job.appendingPathComponent("consent.json").path),
              !fm.fileExists(atPath:job.appendingPathComponent("presentation.sd-jwt").path),
              let expected=cfg["consentHelperSHA256"] as? String else {throw Denied()}
        let consent=root.appendingPathComponent("bin/holder-consent")
        guard hash(try readPrivate(consent))==expected else {throw Denied()}
        _ = try child(["/runtime/stage4f/holder-cli.mjs","preview-mcp",prefix+"/holder-config.json",prefix+"/handoff.json",prefix+"/preview.json"],nil,data)
        // Existing native human dialog only; the connected transport cannot
        // call the keychain or replace this helper with an incoming executable.
        let dialog=Process();dialog.executableURL=consent
        dialog.arguments=["authorize",job.appendingPathComponent("preview.json").path,job.appendingPathComponent("consent.json").path]
        dialog.environment=["HOME":fm.homeDirectoryForCurrentUser.path,"PATH":"/usr/bin:/bin"]
        let output=Pipe(),errors=Pipe();dialog.standardOutput=output;dialog.standardError=errors
        try dialog.run();let result=output.fileHandleForReading.readDataToEndOfFile();_ = errors.fileHandleForReading.readDataToEndOfFile();dialog.waitUntilExit()
        guard dialog.terminationStatus==0,result.count<=16384 else {throw Denied()}
        guard fm.fileExists(atPath:job.appendingPathComponent("consent.json").path) else {
            try emit(["authorized":false,"presentationWritten":false]);return
        }
        _ = try child(["/runtime/stage4f/holder-cli.mjs","present-mcp-authorized",prefix+"/holder-config.json",prefix+"/handoff.json",prefix+"/preview.json",prefix+"/consent.json","/holder/holder.vault",prefix+"/presentation.sd-jwt"],lookup("holder"),data)
        try emit(["presentationWritten":true,"secretExported":false,"network":"none","transferRequired":true]);return
    }
    let args = mode=="preview" ? ["/runtime/stage4f/holder-cli.mjs","preview","/holder/holder-config.json","/holder/preview.json"] : ["/runtime/stage4f/holder-cli.mjs","present-authorized","/holder/holder-config.json","/holder/preview.json","/holder/consent.json","/holder/holder.vault","/holder/presentation.sd-jwt"]
    _ = try child(args,mode=="present" ? lookup("holder") : nil,data)
    try emit([mode+"Completed":true,"secretExported":false])
}
do {try main()} catch {
    fputs("Holder operation denied or incomplete. No secret output. Preserve and reconcile existing keychain, vault, state and output files before retrying.\n",stderr);exit(1)
}
