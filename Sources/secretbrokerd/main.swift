import Darwin
import Foundation
import SecretBrokerCore
import SecretBrokerVault

let fm = FileManager.default
do {
  for dir in [Contract.supportDir, Contract.materialDir] {
    try fm.createDirectory(
      atPath: dir, withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700])
  }
  // Remove material left by a previous crash before accepting requests.
  MaterialWriter.shredAll()

  if Contract.devApprove {
    log("WARNING: SECRETBROKER_DEV_APPROVE=1 — biometric approval is bypassed (dev only)")
  }
  if Contract.devAllowUnsigned {
    log("WARNING: SECRETBROKER_DEV_ALLOW_UNSIGNED=1 — unsigned socket peers are trusted (dev only)")
  }

  let vault = try Vault()
  let externalStore = try ExternalSecretStore()
  let policies = try PolicyStore()
  let audit = try AuditLog()
  let registry = ApproverRegistry()
  let acquisitions = AcquisitionManager(registry: registry, audit: audit)
  let externalSecrets = ExternalSecretManager(registry: registry, audit: audit)
  let proxyStore = ProxyGrantStore()
  let proxy = ProxyServer(store: proxyStore)
  try proxy.start()
  let broker = Broker(
    vault: vault, externalStore: externalStore, policies: policies, audit: audit,
    registry: registry, proxyPort: proxy.port, proxyStore: proxyStore,
    acquisitions: acquisitions, externalSecrets: externalSecrets)
  let server = SocketServer(
    path: Contract.socketPath, broker: broker, registry: registry,
    acquisitions: acquisitions, externalSecrets: externalSecrets)
  broker.startExternalSecretLifecycle()
  if Contract.appBoundDaemon {
    Thread.detachNewThread {
      var byte: UInt8 = 0
      while read(STDIN_FILENO, &byte, 1) > 0 {}
      log("owner app exited; shutting down app-bound daemon")
      let cancelled = acquisitions.cancelAll(message: "owner app exited")
      let externalCleared = externalSecrets.clearAll(message: "owner app exited")
      if cancelled > 0 || externalCleared.activeFlights > 0 {
        // Command cancellation escalates TERM to KILL after one second. Keep
        // the daemon alive long enough to reap stubborn provider descendants.
        Thread.sleep(forTimeInterval: 1.2)
      }
      _ = proxyStore.revokeAll()
      MaterialWriter.shredAll()
      unlink(Contract.socketPath)
      exit(0)
    }
  }
  try server.run()
} catch let e as SBError {
  log("fatal: \(e.code.rawValue): \(e.message)")
  exit(e.code.exitCode)
} catch {
  log("fatal: \(error)")
  exit(1)
}
