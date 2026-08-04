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
  let policies = try PolicyStore()
  let audit = try AuditLog()
  let registry = ApproverRegistry()
  let proxyStore = ProxyGrantStore()
  let proxy = ProxyServer(store: proxyStore)
  try proxy.start()
  let broker = Broker(
    vault: vault, policies: policies, audit: audit, registry: registry,
    proxyPort: proxy.port, proxyStore: proxyStore)
  let server = SocketServer(path: Contract.socketPath, broker: broker, registry: registry)
  try server.run()
} catch let e as SBError {
  log("fatal: \(e.code.rawValue): \(e.message)")
  exit(e.code.exitCode)
} catch {
  log("fatal: \(error)")
  exit(1)
}
