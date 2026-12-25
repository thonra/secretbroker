import Darwin
import Foundation
import SecretBrokerCore
import Security

/// Installs only the broker's signed tool set, with one atomic publication step.
enum BundledToolInstaller {
  private static let appIdentifier = "com.secretbroker.app"
  private static let tools = [
    (name: "secretbroker", identifier: "com.secretbroker.cli"),
    (name: "secretbrokerd", identifier: "com.secretbroker.daemon"),
    (name: "secretbroker-mcp", identifier: "com.secretbroker.mcp"),
  ]

  static func installIfPackaged(teamID: String?) throws {
    let bundle = Bundle.main
    guard bundle.bundleIdentifier == appIdentifier else { return }
    let supportPath = Contract.supportDir
    let support = URL(fileURLWithPath: supportPath, isDirectory: true)
    if Contract.environmentValue("SECRETBROKER_HOME", legacy: "KEYBROKER_HOME") == nil,
      support.lastPathComponent == "KeyBroker"
    {
      throw failure("Found a legacy KeyBroker vault. Follow the KeyBroker migration guide first.")
    }
    let signer = try signerRequirement(teamID: teamID)
    guard verify(bundle.bundleURL, identifier: appIdentifier, signer: signer, nested: true) else {
      throw failure("Could not verify the app.", .toolSignature)
    }
    let contents = bundle.bundleURL.appendingPathComponent("Contents", isDirectory: true)
    let helpers = contents.appendingPathComponent("Helpers", isDirectory: true)
    guard try isDirectory(contents), try isDirectory(helpers) else {
      throw failure("SecretBroker.app has no tools directory.", .toolMissing)
    }
    for tool in tools {
      let source = helpers.appendingPathComponent(tool.name)
      guard try metadata(source) != nil else {
        throw failure("SecretBroker.app does not contain \(tool.name).", .toolMissing)
      }
      guard try safeFile(source, requireCurrentOwner: false),
        verify(source, identifier: tool.identifier, signer: signer)
      else {
        throw failure("Could not verify bundled \(tool.name).", .toolSignature)
      }
    }

    guard supportPath.hasPrefix("/"), try hasRealDirectoryAncestors(support) else {
      throw failure("Unsafe support path at \(support.path). Use an account-owned local directory.")
    }
    let files = FileManager.default
    try files.createDirectory(
      at: support, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    guard try safeDirectory(support) else {
      throw failure("Unsafe support directory at \(support.path). Check ownership and permissions.")
    }
    let descriptor = open(support.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
    guard descriptor >= 0 else { throw posixFailure("Could not open \(support.path)") }
    defer { close(descriptor) }
    guard flock(descriptor, LOCK_EX) == 0 else {
      throw posixFailure("Could not lock the SecretBroker support directory")
    }
    try install(from: helpers, in: support, descriptor: descriptor, signer: signer)
  }

  private static func install(from helpers: URL, in support: URL, descriptor: Int32, signer: String)
    throws
  {
    let files = FileManager.default
    let bin = support.appendingPathComponent("bin", isDirectory: true)
    let existing = try metadata(bin) != nil
    if existing {
      guard try safeDirectory(bin) else {
        throw failure(
          "Unsafe tool installation directory at \(bin.path). Check ownership and permissions.")
      }
      let entries = try files.contentsOfDirectory(atPath: bin.path)
      for name in entries {
        let path = bin.appendingPathComponent(name)
        guard let tool = tools.first(where: { $0.name == name }),
          try safeFile(path), verify(path, identifier: tool.identifier, signer: signer)
        else {
          throw failure(
            "Refusing to replace \(path.path) because it is not a matching signed SecretBroker "
              + "tool. Move it out of that folder.")
        }
      }
      if entries.count == tools.count,
        tools.allSatisfy({
          files.contentsEqual(
            atPath: helpers.appendingPathComponent($0.name).path,
            andPath: bin.appendingPathComponent($0.name).path)
        })
      {
        return
      }
    }

    let stage = support.appendingPathComponent(".tools-\(UUID().uuidString)", isDirectory: true)
    try files.createDirectory(
      at: stage, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer {
      do {
        try files.removeItem(at: stage)
      } catch let error as CocoaError where error.code == .fileNoSuchFile {
        // A successful first install moves the staged directory into place.
      } catch {
        NSLog("Could not remove staging directory %@: %@", stage.path, error.localizedDescription)
      }
    }
    for tool in tools {
      let source = helpers.appendingPathComponent(tool.name)
      let copy = stage.appendingPathComponent(tool.name)
      try files.copyItem(at: source, to: copy)
      try files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: copy.path)
      guard try safeFile(copy), files.contentsEqual(atPath: source.path, andPath: copy.path),
        verify(copy, identifier: tool.identifier, signer: signer)
      else {
        throw failure("Could not verify the copy of \(tool.name).")
      }
    }
    let renameFlags = UInt32(existing ? RENAME_SWAP : RENAME_EXCL)
    guard
      renameatx_np(
        descriptor, stage.lastPathComponent, descriptor, bin.lastPathComponent, renameFlags) == 0
    else {
      throw posixFailure("Could not publish the SecretBroker tools at \(bin.path)")
    }
  }

  private static func metadata(_ url: URL) throws -> stat? {
    var attributes = stat()
    if lstat(url.path, &attributes) == 0 { return attributes }
    if errno == ENOENT { return nil }
    throw posixFailure("Could not inspect \(url.path)")
  }

  private static func safeDirectory(_ url: URL) throws -> Bool {
    guard let item = try metadata(url) else { return false }
    return item.st_mode & S_IFMT == S_IFDIR && item.st_uid == getuid() && item.st_mode & 0o022 == 0
  }

  private static func isDirectory(_ url: URL) throws -> Bool {
    guard let item = try metadata(url) else { return false }
    return item.st_mode & S_IFMT == S_IFDIR
  }

  private static func hasRealDirectoryAncestors(_ url: URL) throws -> Bool {
    var path = URL(fileURLWithPath: "/", isDirectory: true)
    for component in url.pathComponents.dropFirst() {
      guard component != ".", component != ".." else { return false }
      path.appendPathComponent(component, isDirectory: true)
      guard let item = try metadata(path) else { return true }
      guard item.st_mode & S_IFMT == S_IFDIR else { return false }
    }
    return true
  }

  private static func safeFile(_ url: URL, requireCurrentOwner: Bool = true) throws -> Bool {
    guard let item = try metadata(url) else { return false }
    return item.st_mode & S_IFMT == S_IFREG && (!requireCurrentOwner || item.st_uid == getuid())
      && item.st_mode & 0o022 == 0 && item.st_mode & 0o111 != 0
  }

  private static func signerRequirement(teamID: String?) throws -> String {
    if let teamID {
      return "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
        + " and certificate leaf[subject.OU] = \"\(teamID)\" and "
    }
    #if DEBUG
      let environment = ProcessInfo.processInfo.environment
      if Contract.devAllowUnsigned, environment["SECRETBROKER_DEV_FILEKEY"] == "1",
        let home = environment["SECRETBROKER_HOME"], !home.isEmpty,
        let socket = environment["SECRETBROKER_SOCK"], !socket.isEmpty
      {
        // Automated first-launch checks use an ad-hoc signed debug bundle and an isolated vault.
        return ""
      }
    #endif
    throw failure("This app has no Developer ID signature.", .toolSignature)
  }

  private static func verify(_ url: URL, identifier: String, signer: String, nested: Bool = false)
    -> Bool
  {
    var code: SecStaticCode?
    var requirement: SecRequirement?
    var flags = SecCSFlags(rawValue: kSecCSStrictValidate | kSecCSCheckAllArchitectures)
    if nested { flags.insert(SecCSFlags(rawValue: kSecCSCheckNestedCode)) }
    return SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess
      && SecRequirementCreateWithString(
        "\(signer)identifier \"\(identifier)\"" as CFString, [], &requirement)
        == errSecSuccess
      && code.map { SecStaticCodeCheckValidity($0, flags, requirement) == errSecSuccess } == true
  }

  private static func failure(_ message: String, _ kind: DaemonProblem.Kind = .setup)
    -> DaemonProblem
  {
    DaemonProblem(kind, message)
  }

  private static func posixFailure(_ message: String) -> DaemonProblem {
    let reason = String(cString: strerror(errno))
    return failure("\(message). \(reason). Check its permissions.")
  }
}
