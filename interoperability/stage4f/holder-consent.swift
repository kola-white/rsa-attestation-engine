// Build locally: swiftc holder-consent.swift -o <private-directory>/holder-consent
// No network, key access or signing. Only the person operating this native
// dialog can authorize. Closing/cancelling does not produce authorization.
import AppKit
import CryptoKit
import Darwin

struct Denied: Error {}
let fm = FileManager.default
func privateFile(_ path: String) throws -> Data {
    let url = URL(fileURLWithPath: path)
    let attrs = try fm.attributesOfItem(atPath: path)
    let parent = try fm.attributesOfItem(atPath: url.deletingLastPathComponent().path)
    guard url.resolvingSymlinksInPath().path == url.path,
          attrs[.type] as? FileAttributeType == .typeRegular,
          (attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600,
          (attrs[.ownerAccountID] as? NSNumber)?.uint32Value == getuid(),
          ((attrs[.size] as? NSNumber)?.intValue ?? Int.max) <= (2 << 20),
          parent[.type] as? FileAttributeType == .typeDirectory,
          (parent[.posixPermissions] as? NSNumber)?.intValue == 0o700,
          (parent[.ownerAccountID] as? NSNumber)?.uint32Value == getuid() else { throw Denied() }
    return try Data(contentsOf: url)
}
func sha(_ bytes: Data) -> String { SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined() }
func isDigest(_ value: String) -> Bool { value.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil }
final class Acknowledgement: NSObject {
    var authorize: NSButton?
    @objc func changed(_ sender: NSButton) { authorize?.isEnabled = sender.state == .on }
}
func main() throws {
    guard CommandLine.arguments.count == 4, ["validate", "authorize"].contains(CommandLine.arguments[1]) else { throw Denied() }
    let mode = CommandLine.arguments[1], input = CommandLine.arguments[2], output = CommandLine.arguments[3]
    let data = try privateFile(input)
    guard let preview = try JSONSerialization.jsonObject(with: data) as? [String:Any],
          let id = preview["id"] as? String, isDigest(id),
          let verifier = preview["verifier"] as? String, !verifier.isEmpty, verifier.count <= 256,
          let credential = preview["credentialFingerprint"] as? String, isDigest(credential),
          let request = preview["requestHash"] as? String, isDigest(request),
          let expires = preview["expires"] as? Int,
          let scope = preview["scope"] as? String, !scope.isEmpty,
          preview["claims"] as? [String:Any] != nil,
          expires > Int(Date().timeIntervalSince1970),
          let plain = String(data: data, encoding: .utf8) else { throw Denied() }
    if mode == "validate" {
        // Bounded non-secret receipt only. Never prints the preview or claims.
        print("{\"previewValidated\":true,\"authorizationObtained\":false}")
        return
    }
    guard !fm.fileExists(atPath: output) else { throw Denied() }
    let outURL = URL(fileURLWithPath: output)
    let parent = outURL.deletingLastPathComponent()
    let attrs = try fm.attributesOfItem(atPath: parent.path)
    guard parent.resolvingSymlinksInPath().path == parent.path,
          attrs[.type] as? FileAttributeType == .typeDirectory,
          (attrs[.posixPermissions] as? NSNumber)?.intValue == 0o700,
          (attrs[.ownerAccountID] as? NSNumber)?.uint32Value == getuid() else { throw Denied() }
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let alert = NSAlert()
    alert.messageText = "Authorize this credential presentation?"
    alert.informativeText = "Verifier: \(verifier)\nThe entire signed credential will be disclosed. Read the complete preview below. A legitimate verifier can retain or copy disclosed information. Declining leaves the credential unchanged."
    alert.addButton(withTitle: "Decline")
    alert.addButton(withTitle: "Authorize this presentation")
    alert.buttons[0].keyEquivalent = "\r"
    alert.buttons[1].keyEquivalent = ""
    alert.buttons[1].isEnabled = false
    let accessory = NSView(frame: NSRect(x: 0, y: 0, width: 640, height: 420))
    let scroll = NSScrollView(frame: NSRect(x: 0, y: 48, width: 640, height: 372))
    scroll.hasVerticalScroller = true
    scroll.hasHorizontalScroller = false
    let text = NSTextView(frame: NSRect(x: 0, y: 0, width: 620, height: 372))
    text.isEditable = false; text.isRichText = false
    text.isVerticallyResizable = true; text.isHorizontallyResizable = false
    text.autoresizingMask = [.width]; text.textContainer?.widthTracksTextView = true
    text.textContainerInset = NSSize(width: 8, height: 8)
    text.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
    text.string = plain
    text.setAccessibilityLabel("Complete authenticated presentation disclosure preview")
    scroll.documentView = text; accessory.addSubview(scroll)
    let checkbox = NSButton(checkboxWithTitle: "I reviewed this verifier and the complete disclosure, and authorize this presentation.", target: nil, action: nil)
    checkbox.frame = NSRect(x: 0, y: 0, width: 640, height: 42)
    let action = Acknowledgement(); action.authorize = alert.buttons[1]
    checkbox.target = action; checkbox.action = #selector(Acknowledgement.changed(_:))
    accessory.addSubview(checkbox); alert.accessoryView = accessory
    app.activate(ignoringOtherApps: true)
    let response = alert.runModal()
    guard response == .alertSecondButtonReturn && checkbox.state == .on else {
        print("{\"authorized\":false,\"declined\":true}"); return
    }
    let now = Int(Date().timeIntervalSince1970)
    // Detect changed local files or expiry while the person was reading.
    guard now < expires, try privateFile(input) == data else { throw Denied() }
    let receipt: [String:Any] = ["version": 1, "decision": "AUTHORIZED", "ticketId": id, "previewSHA256": sha(data), "authorizedAt": now]
    let bytes = try JSONSerialization.data(withJSONObject: receipt, options: [.sortedKeys])
    let fd = open(output, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { throw Denied() }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    try handle.write(contentsOf: bytes); try handle.synchronize(); try handle.close()
    let dir = open(parent.path, O_RDONLY)
    guard dir >= 0 else { throw Denied() }
    defer { close(dir) }
    guard fsync(dir) == 0 else { throw Denied() }
    print("{\"authorized\":true,\"receiptWritten\":true}")
}
do { try main() } catch {
    fputs("Holder authorization denied or incomplete. Reconcile any existing receipt before retrying.\n", stderr)
    exit(1)
}
