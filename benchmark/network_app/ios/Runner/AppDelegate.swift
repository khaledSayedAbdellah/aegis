import CryptoKit
import Flutter
import UIKit

/// The native calls; lib/main.dart has the others.
@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    // Pinned in Info.plist (NSPinnedDomains), which pin_info_plist.sh fills.
    get("www.example.org", .shared)
    get("example.edu", URLSession(configuration: .ephemeral))
    get("www.example.edu", URLSession(
      configuration: .ephemeral, delegate: Pinning("www.example.edu"), delegateQueue: nil))
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
  }

  private func get(_ host: String, _ session: URLSession) {
    session.dataTask(with: URL(string: "https://\(host)/")!) { _, _, error in
      NSLog("%@", "NETBENCH \(host) " + (error.map { "FAIL \($0.localizedDescription)" } ?? "OK"))
    }.resume()
  }
}

/// Accepts the server only with the certificate in assets/pins.json.
class Pinning: NSObject, URLSessionDelegate {
  private let sha256: String

  init(_ host: String) {
    let asset = FlutterDartProject.lookupKey(forAsset: "assets/pins.json")
    let file = Bundle.main.url(forResource: asset, withExtension: nil)!
    let pins = try! JSONSerialization.jsonObject(with: Data(contentsOf: file))
      as! [String: [String: String]]
    sha256 = pins[host]!["sha256"]!
  }

  func urlSession(
    _ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
  ) {
    guard let trust = challenge.protectionSpace.serverTrust,
      SecTrustEvaluateWithError(trust, nil),
      let leaf = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first,
      SHA256.hash(data: SecCertificateCopyData(leaf) as Data)
        .map({ String(format: "%02x", $0) }).joined() == sha256
    else { return completionHandler(.cancelAuthenticationChallenge, nil) }
    completionHandler(.useCredential, URLCredential(trust: trust))
  }
}
