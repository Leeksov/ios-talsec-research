import UIKit
import TalsecRuntime

private enum ProbeRuntime {
    static var journal: RaspObservation?
    static var statusLabel: UILabel?

    static func record(_ name: String, fields: [String: String] = [:]) {
        do { try journal?.mark(name, fields: fields) }
        catch { NSLog("TalsecRuntimeProbe journal error: \(error)") }
    }

    static func show(_ message: String) {
        DispatchQueue.main.async { statusLabel?.text = message }
        NSLog("TalsecRuntimeProbe: \(message)")
    }
}

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?

    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let journalURL = documents.appendingPathComponent("rasp-observation-\(UUID().uuidString).jsonl")
        let frameworkVersion = Bundle(for: Talsec.self).object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "unknown"
        let teamID = Bundle.main.object(forInfoDictionaryKey: "ProbeTeamID") as? String ?? ""
        let metadata = [
            "framework_version": frameworkVersion,
            "bundle_id": Bundle.main.bundleIdentifier ?? "unknown",
            "team_id_present": String(!teamID.isEmpty),
            "mode": "observation_only"
        ]
        do {
            ProbeRuntime.journal = try RaspObservation(fileURL: journalURL, metadata: metadata)
            ProbeRuntime.record("journal_path", fields: ["path": journalURL.lastPathComponent])
        } catch {
            NSLog("TalsecRuntimeProbe could not create journal: \(error)")
        }

        let view = UIViewController()
        view.view.backgroundColor = .systemBackground
        let label = UILabel()
        label.numberOfLines = 0
        label.textAlignment = .center
        label.translatesAutoresizingMaskIntoConstraints = false
        label.text = "Starting observation-only TalsecRuntime probe…"
        view.view.addSubview(label)
        NSLayoutConstraint.activate([
            label.leadingAnchor.constraint(equalTo: view.view.layoutMarginsGuide.leadingAnchor),
            label.trailingAnchor.constraint(equalTo: view.view.layoutMarginsGuide.trailingAnchor),
            label.centerYAnchor.constraint(equalTo: view.view.centerYAnchor)
        ])
        ProbeRuntime.statusLabel = label
        let window = UIWindow(frame: UIScreen.main.bounds)
        window.rootViewController = view
        window.makeKeyAndVisible()
        self.window = window

        ProbeRuntime.record("sdk_start_requested", fields: ["is_prod": "false"])
        let config = TalsecConfig(
            appBundleIds: [Bundle.main.bundleIdentifier ?? "org.example.talsec-runtime-probe"],
            appTeamId: teamID,
            watcherMailAddress: nil,
            isProd: false
        )
        Talsec.start(config: config)
        ProbeRuntime.show("Monitoring. Journal: \(journalURL.lastPathComponent)")
        return true
    }

    func applicationDidBecomeActive(_ application: UIApplication) {
        ProbeRuntime.record("application_did_become_active")
    }
}

extension SecurityThreatCenter: SecurityThreatHandler, RaspExecutionState {
    public func threatDetected(_ securityThreat: TalsecRuntime.SecurityThreat) {
        let caseName = String(describing: securityThreat)
        let rawValue = securityThreat.rawValue
        do { try ProbeRuntime.journal?.threat(caseName: caseName, rawValue: rawValue) }
        catch { NSLog("TalsecRuntimeProbe threat journal error: \(error)") }
        ProbeRuntime.show("Threat: \(caseName) [\(rawValue)]")
    }

    public func onAllChecksFinished() {
        do { try ProbeRuntime.journal?.allChecksFinished() }
        catch { NSLog("TalsecRuntimeProbe completion journal error: \(error)") }
        ProbeRuntime.show("Initial checks finished; monitoring continues")
    }
}
