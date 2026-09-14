import Foundation

/// Append-only public-callback journal for a test app you own.
final class RaspObservation {
    private let handle: FileHandle
    private let lock = NSLock()
    private let runID = UUID().uuidString
    private let startUptime = ProcessInfo.processInfo.systemUptime
    private var sequence = 0

    init(fileURL: URL, metadata: [String: String]) throws {
        guard !FileManager.default.fileExists(atPath: fileURL.path) else {
            throw NSError(domain: "RaspObservation", code: 1)
        }
        guard FileManager.default.createFile(atPath: fileURL.path, contents: nil) else {
            throw NSError(domain: "RaspObservation", code: 2)
        }
        handle = try FileHandle(forWritingTo: fileURL)
        try record(kind: "run_start", fields: metadata)
    }

    deinit { try? handle.close() }

    func threat(caseName: String, rawValue: String) throws {
        try record(kind: "threat", fields: ["case": caseName, "raw_value": rawValue])
    }

    func allChecksFinished() throws { try record(kind: "all_checks_finished") }

    func mark(_ name: String, fields: [String: String] = [:]) throws {
        var fields = fields
        fields["name"] = name
        try record(kind: "observation", fields: fields)
    }

    private func record(kind: String, fields: [String: String] = [:]) throws {
        lock.lock()
        defer { lock.unlock() }
        let next = sequence + 1
        let row: [String: Any] = [
            "schema": 1,
            "run_id": runID,
            "sequence": next,
            "kind": kind,
            "wall_time_unix": Date().timeIntervalSince1970,
            "uptime_seconds": ProcessInfo.processInfo.systemUptime - startUptime,
            "is_main_thread": Thread.isMainThread,
            "fields": fields
        ]
        var data = try JSONSerialization.data(withJSONObject: row, options: [.sortedKeys])
        data.append(0x0A)
        try handle.write(contentsOf: data)
        try handle.synchronize()
        sequence = next
    }
}
