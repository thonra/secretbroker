import Darwin
import Foundation
import SecretBrokerCore
import SecretBrokerVault

let fm = FileManager.default
/// Names the step that failed, so the app can explain it.
var startupFailure: StartupFailure?
func opening<T>(_ failure: StartupFailure, _ body: () throws -> T) throws -> T {
  startupFailure = failure
  let value = try body()
  startupFailure = nil
  return value
}

do {
  for dir in [Contract.supportDir, Contract.materialDir] {
    try fm.createDirectory(
      atPath: dir, withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700])
  }
  // Before anything else: cleanup and the socket would disturb another daemon.
  guard try InstanceLock.acquire() else {
    startupFailure = .anotherInstance
    throw SBError(.policyForbidden, "another secretbrokerd is using this support directory")
  }
  // Remove material left by a previous crash before accepting requests.
  MaterialWriter.shredAll()

  if Contract.devApprove {
    log("WARNING: SECRETBROKER_DEV_APPROVE=1 — biometric approval is bypassed (dev only)")
  }
  if Contract.devAllowUnsigned {
    log("WARNING: SECRETBROKER_DEV_ALLOW_UNSIGNED=1 — unsigned socket peers are trusted (dev only)")
  }

  let vault = try opening(.vault) { try Vault() }
  let externalStore = try opening(.externalSecrets) { try ExternalSecretStore() }
  let policies = try opening(.policies) { try PolicyStore() }
  let audit = try opening(.auditLog) { try AuditLog() }
  let registry = ApproverRegistry()
  audit.onNotices = { registry.publish($0) }
  registry.publish(audit.notices)
  let acquisitions = AcquisitionManager(registry: registry, audit: audit)
  let externalLoaderManager = ExternalSecretManager(registry: registry, audit: audit)
  let proxyStore = ProxyGrantStore()
  let proxy = ProxyServer(store: proxyStore)
  try proxy.start()
  let broker = Broker(
    vault: vault, externalStore: externalStore, policies: policies, audit: audit,
    registry: registry, proxyPort: proxy.port, proxyStore: proxyStore,
    acquisitions: acquisitions, externalLoaderManager: externalLoaderManager)
  proxy.taskPushes = TaskPushServer(broker: broker)
  let server = SocketServer(
    path: Contract.socketPath, broker: broker, registry: registry,
    acquisitions: acquisitions, externalLoaderManager: externalLoaderManager)
  broker.startExternalSecretLifecycle()
  if Contract.appBoundDaemon {
    Thread.detachNewThread {
      var byte: UInt8 = 0
      while read(STDIN_FILENO, &byte, 1) > 0 {}
      log("owner app exited; shutting down app-bound daemon")
      if broker.shutdown() {
        // Allow cancellation to escalate from TERM to KILL for running providers.
        Thread.sleep(forTimeInterval: 1.2)
      }
      unlink(Contract.socketPath)
      exit(0)
    }
  }
  try server.run()
} catch {
  let known = error as? SBError
  // The vault reports unreadable contents as locked; anything else is its key.
  if startupFailure == .vault, known?.code != .vaultLocked { startupFailure = .keychain }
  if let exact = known?.detail?[StartupFailure.detailKey].flatMap(StartupFailure.init) {
    startupFailure = exact
  }
  switch startupFailure {
  case nil, .auditLog, .lockFile, .anotherInstance: break  // The log is not ours or not usable.
  case let failure?: (try? AuditLog())?.recordFailedStart(failure)
  }
  let step = startupFailure.map { " (\($0.rawValue))" } ?? ""
  log("fatal\(step): " + (known.map { "\($0.code.rawValue): \($0.message)" } ?? "\(error)"))
  exit(known?.code.exitCode ?? 1)
}
