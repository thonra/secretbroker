import Foundation

func shortID() -> String {
  String(UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased().prefix(20))
}

func log(_ message: String) {
  FileHandle.standardError.write(Data((message + "\n").utf8))
}
