import Darwin
import Foundation
import SecretBrokerCore

func runProviderSession(acquisitionID: String, challenge: String) -> Never {
  let cancellation = CommandCancellation()
  var signalSources: [DispatchSourceSignal] = []
  for signalNumber in [SIGINT, SIGTERM, SIGHUP] {
    signal(signalNumber, SIG_IGN)
    let source = DispatchSource.makeSignalSource(signal: signalNumber, queue: .global())
    source.setEventHandler { cancellation.cancel() }
    source.resume()
    signalSources.append(source)
  }
  _ = signalSources  // keep signal sources alive for the session

  do {
    let fd = try sbConnectUnix(path: Contract.socketPath, timeoutSeconds: nil)
    defer { close(fd) }
    let hello = ProviderHello(acquisitionID: acquisitionID, challenge: challenge)
    guard sbWriteLine(fd, try WireJSON.encoder.encode(hello)),
      let first = sbReadLine(fd)
    else { throw SBError(.daemonUnavailable, "provider session handshake failed") }

    if let failure = try? WireJSON.decoder.decode(RPCResponse.self, from: first), !failure.ok {
      throw failure.error ?? SBError(.policyForbidden, "provider session rejected")
    }
    guard let control = try? WireJSON.decoder.decode(ProviderControl.self, from: first),
      control.action == .run, (try? control.validate()) != nil
    else { throw SBError(.invalidArgs, "invalid provider recipe") }

    Thread.detachNewThread {
      while let line = sbReadLine(fd),
        let next = try? WireJSON.decoder.decode(ProviderControl.self, from: line)
      {
        if next.action == .cancel, (try? next.validate()) != nil {
          cancellation.cancel()
          break
        }
      }
    }

    sendProviderEvent(fd, ProviderEvent(acquisitionID: acquisitionID, state: .started))
    FileHandle.standardError.write(
      Data("SecretBroker: complete the approved credential flow in this window.\n".utf8))

    if let external = control.externalRecipe {
      guard external.acquisitionID == acquisitionID else {
        throw SBError(.invalidArgs, "external provider recipe does not match this session")
      }
      let result = try ExternalLoaderExecution.authenticate(
        program: external.program, environment: external.environment,
        deadline: external.deadline, cancellation: cancellation)
      if result.cancelled || result.timedOut {
        sendProviderEvent(
          fd,
          ProviderEvent(
            acquisitionID: acquisitionID,
            state: result.timedOut ? .timedOut : .cancelled))
        exit(result.timedOut ? 11 : 10)
      }
      guard result.exitCode == 0 else {
        sendProviderEvent(
          fd,
          ProviderEvent(
            acquisitionID: acquisitionID, state: .failed,
            exitCode: result.exitCode, message: "External authentication failed"))
        exit(13)
      }
      sendProviderEvent(fd, ProviderEvent(acquisitionID: acquisitionID, state: .succeeded))
      FileHandle.standardError.write(
        Data("SecretBroker: authentication completed. You may close this window.\n".utf8))
      exit(0)
    }

    guard let recipe = control.recipe, recipe.acquisitionID == acquisitionID else {
      throw SBError(.invalidArgs, "invalid command provider recipe")
    }

    for step in recipe.interactive {
      let result = try CommandExecution.run(
        step, interactive: true, workingDirectory: recipe.workingDirectory,
        deadline: recipe.deadline, cancellation: cancellation)
      if result.cancelled || result.timedOut {
        sendProviderEvent(
          fd,
          ProviderEvent(
            acquisitionID: acquisitionID,
            state: result.timedOut ? .timedOut : .cancelled))
        exit(result.timedOut ? 11 : 10)
      }
      guard result.exitCode == 0 else {
        sendProviderEvent(
          fd,
          ProviderEvent(
            acquisitionID: acquisitionID, state: .failed,
            exitCode: result.exitCode, message: "Sign-in command failed"))
        exit(13)
      }
    }

    let captureDeadline = min(
      recipe.deadline,
      Date().addingTimeInterval(TimeInterval(Contract.captureTimeoutSecs)))
    let value: String
    do {
      value = try CommandExecution.credential(
        capture: recipe.capture, parse: recipe.parse,
        workingDirectory: recipe.workingDirectory,
        deadline: captureDeadline, cancellation: cancellation)
    } catch let error as SBError {
      sendProviderEvent(
        fd,
        ProviderEvent(
          acquisitionID: acquisitionID,
          state: error.code == .approvalTimeout ? .timedOut : .failed,
          message: error.message))
      exit(error.code.exitCode)
    }
    sendProviderEvent(
      fd, ProviderEvent(acquisitionID: acquisitionID, state: .succeeded, value: value))
    FileHandle.standardError.write(
      Data("SecretBroker: credential acquired. You may close this window.\n".utf8))
    exit(0)
  } catch let error as SBError {
    FileHandle.standardError.write(Data("SecretBroker: \(error.message)\n".utf8))
    exit(error.code.exitCode)
  } catch {
    FileHandle.standardError.write(Data("SecretBroker: provider session failed\n".utf8))
    exit(20)
  }
}

private func sendProviderEvent(_ fd: Int32, _ event: ProviderEvent) {
  if let data = try? WireJSON.encoder.encode(event) { _ = sbWriteLine(fd, data) }
}
