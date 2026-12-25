import AppKit
import Foundation
import SecretBrokerCore
import XCTest

@testable import SecretBrokerApp

/// Runs a stand-in daemon in a temporary directory. It records each launch and
/// fails like a damaged vault does until a file named `repaired` exists.
final class DaemonControllerTests: XCTestCase {
  private static let daemonSource = """
    #!/usr/bin/perl
    use IO::Socket::UNIX;
    my ($home, $path) = ($ENV{SECRETBROKER_HOME}, $ENV{SECRETBROKER_SOCK});
    open(my $launches, '>>', "$home/launches");
    print $launches "x";
    close($launches);
    unless (-e "$home/repaired") {
      print STDERR "fatal (vault): VAULT_LOCKED: synthetic failure\\n";
      exit 16;
    }
    unlink $path;
    my $server = IO::Socket::UNIX->new(Local => $path, Listen => 64) or die;
    1 while sysread(STDIN, my $byte, 1);
    unlink $path;

    """

  private var directory: URL!
  private var controller: DaemonController!

  override func setUpWithError() throws {
    // A Unix socket path must be short.
    directory = URL(fileURLWithPath: "/private/tmp/sb-dc.\(UUID().uuidString.prefix(8))")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    let daemon = directory.appendingPathComponent("daemon")
    try Data(Self.daemonSource.utf8).write(to: daemon)
    try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: daemon.path)
    setenv("SECRETBROKER_HOME", directory.path, 1)
    setenv("SECRETBROKER_SOCK", directory.appendingPathComponent("s").path, 1)
    setenv("SECRETBROKER_DAEMON", daemon.path, 1)
    setenv("SECRETBROKER_DEV_ALLOW_UNSIGNED", "1", 1)
    controller = DaemonController(restartDelay: 0.05, instanceWait: 0.5)
  }

  override func tearDownWithError() throws {
    controller.stop()
    for name in ["HOME", "SOCK", "DAEMON", "DEV_ALLOW_UNSIGNED"] {
      unsetenv("SECRETBROKER_\(name)")
    }
    try FileManager.default.removeItem(at: directory)
  }

  func testRetryLaunchesAgainAfterAutomaticRestartsEnd() throws {
    controller.start()
    wait { self.launches == 6 }
    settle()
    XCTAssertEqual(launches, 6, "one launch and five automatic restarts")
    XCTAssertEqual(problem?.kind, .reported(.vault))

    controller.retry()
    XCTAssertEqual(controller.state, .starting)
    wait { self.launches == 12 }
    settle()
    XCTAssertEqual(problem?.kind, .reported(.vault))

    FileManager.default.createFile(
      atPath: directory.appendingPathComponent("repaired").path, contents: nil)
    controller.retry()
    wait { self.controller.state == .running }
    XCTAssertEqual(launches, 13)

    // Also true for a daemon that runs but does not answer requests.
    controller.retry()
    wait { self.launches == 14 && self.controller.state == .running }
  }

  func testAnotherInstanceIsReportedAndRetryWorksOnceItIsGone() throws {
    FileManager.default.createFile(
      atPath: directory.appendingPathComponent("repaired").path, contents: nil)
    let other = DaemonController()
    other.start()
    wait { other.state == .running }

    controller.start()
    wait { self.problem != nil }
    XCTAssertEqual(problem?.kind, .reported(.anotherInstance))
    XCTAssertEqual(other.state, .running)
    XCTAssertEqual(launches, 1)

    other.stop()
    controller.retry()
    wait { self.controller.state == .running }
    XCTAssertEqual(launches, 2)
  }

  func testMissingToolIsReported() throws {
    setenv("SECRETBROKER_DAEMON", directory.appendingPathComponent("absent").path, 1)
    controller.start()
    wait { self.problem != nil }
    XCTAssertEqual(problem?.kind, .toolMissing)
  }

  func testDaemonOutputIsClassifiedAndUnknownTextIsNotRepeated() {
    func read(_ output: String) -> DaemonProblem {
      DaemonProblem(daemonOutput: output, exitDescription: "exit status 1")
    }
    for failure in StartupFailure.allCases {
      let problem = read("noise\nfatal (\(failure.rawValue)): INTERNAL: a: b\n")
      XCTAssertEqual(problem.kind, .reported(failure))
      XCTAssertEqual(problem.reason, "a: b (exit status 1)")
    }
    let unnamed = read("fatal: INTERNAL: bind() failed errno 1\n")
    XCTAssertEqual(unnamed.kind, .stopped)
    XCTAssertTrue(unnamed.explanation.contains("bind() failed errno 1"))
    for output in ["", "synthetic-secret\n", "fatal: synthetic-secret: x: y\n"] {
      let problem = read(output)
      XCTAssertEqual(problem.kind, .stopped)
      XCTAssertFalse(problem.diagnostics.contains("synthetic-secret"))
    }
  }

  /// The current file may be the only complete copy, so it must be kept first.
  func testAdviceNeverStartsWithReplacingAFile() {
    for failure in StartupFailure.allCases {
      let step = DaemonProblem(.reported(failure), "synthetic").nextStep
      guard let restore = step.range(of: "backup") else { continue }
      let keep = step.range(of: "to another folder")
      XCTAssertTrue(
        keep.map { $0.lowerBound < restore.lowerBound } == true, "\(failure): \(step)")
    }
    for failure in [StartupFailure.vaultUnreadable, .externalSecretsUnreadable] {
      let step = DaemonProblem(.reported(failure), "synthetic").nextStep
      XCTAssertFalse(step.contains("backup"))
      XCTAssertTrue(step.contains("Sharing & Permissions"))
    }
  }

  func testEveryProblemTextIsShownCompletely() async {
    await MainActor.run {
      let path = "/Users/someone/Library/Application Support/SecretBroker/daemon.lock"
      let kinds =
        StartupFailure.allCases.map(DaemonProblem.Kind.reported)
        + [.toolMissing, .toolSignature, .setup, .notResponding, .stopped]
      let reasons = [
        "could not open the instance lock: Is a directory (exit status 20)",
        "Could not open the daemon log at \(path) because it is a folder",
        String(repeating: "x", count: 180),
      ]
      for kind in kinds {
        for reason in reasons {
          let view = DaemonProblemView(problem: DaemonProblem(kind, reason)) {}
          view.frame = NSRect(x: 0, y: 0, width: 720, height: 340)
          view.layoutSubtreeIfNeeded()
          let labels = view.subviews[0].subviews.compactMap { $0 as? NSTextField }
          XCTAssertEqual(labels.count, 3)
          for label in labels {
            let bounds = NSRect(
              x: 0, y: 0, width: label.bounds.width, height: .greatestFiniteMagnitude)
            let needed = label.cell?.cellSize(forBounds: bounds) ?? .zero
            XCTAssertLessThanOrEqual(needed.height, label.bounds.height + 1, label.stringValue)
            XCTAssertLessThanOrEqual(needed.width, label.bounds.width + 1, label.stringValue)
          }
        }
      }
    }
  }

  func testDiagnosticsHideTheHomeDirectory() {
    let problem = DaemonProblem(.setup, "Unsafe daemon log at \(NSHomeDirectory())/x")
    XCTAssertTrue(problem.diagnostics.contains("Unsafe daemon log at ~/x"))
    XCTAssertFalse(problem.diagnostics.contains(NSHomeDirectory()))
  }

  private var problem: DaemonProblem? {
    if case .stopped(let problem) = controller.state { return problem }
    return nil
  }

  private var launches: Int {
    (try? Data(contentsOf: directory.appendingPathComponent("launches")).count) ?? 0
  }

  /// Time for an unwanted extra restart to show up.
  private func settle() { RunLoop.main.run(until: Date().addingTimeInterval(0.5)) }

  private func wait(line: UInt = #line, until condition: () -> Bool) {
    let deadline = Date().addingTimeInterval(15)
    while !condition() {
      guard Date() < deadline else { return XCTFail("condition timed out", line: line) }
      RunLoop.main.run(until: Date().addingTimeInterval(0.02))
    }
  }
}
