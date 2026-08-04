import Foundation
import SecretBrokerTestSupport

let failures = runCoreChecks()

if failures.isEmpty {
  print("All core checks passed.")
  exit(EXIT_SUCCESS)
}

for failure in failures {
  fputs("FAIL: \(failure)\n", stderr)
}
exit(EXIT_FAILURE)
