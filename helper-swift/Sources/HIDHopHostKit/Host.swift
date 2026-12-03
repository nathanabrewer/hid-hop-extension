import Foundation

/// Where cards come from: the Mac's readers in the real program, a software
/// card in the tests.
public protocol CardSource {
    /// The first reader's name, and whether a FIDO2 card is on any reader.
    func status() async -> (reader: String?, card: Bool)
    /// Runs `body` with the first card that answers as a FIDO2 card, or
    /// returns nil when there is none.
    func withCard<T>(_ body: (CardLink) async throws -> T) async throws -> T?
}

/// Answers the browser extension's messages. One message in, one out:
///
///     {"op": "status"}                       -> {"reader": name | null, "card": bool}
///     {"op": "create" | "get", "origin": ..., "publicKey": {...}, "pin": optional}
///         -> a WebAuthn JSON response, or {"fallback": true, "why"},
///            or {"need": "pin", "wrong": bool}, or {"error", "name", "hint"}
///     {"op": "version"}                      -> {"version": "..."}
///
/// The origin is the one Chrome reported for the calling frame. The
/// extension passes it on; a page cannot set it.
public struct Host {
    public static let version = "0.4.0"

    let cards: CardSource
    /// How long to wait for a card to be put on the reader.
    let cardWait: TimeInterval
    let log: (String) -> Void

    public init(cards: CardSource, cardWait: TimeInterval = 30, log: @escaping (String) -> Void = { _ in }) {
        self.cards = cards
        self.cardWait = cardWait
        self.log = log
    }

    public func handle(_ request: [String: Any]) async -> [String: Any] {
        let op = request["op"] as? String ?? ""
        let reply = await answer(op, request)
        if !op.hasPrefix("dongle.") { record(op, request, reply) }
        return reply
    }

    private func answer(_ op: String, _ request: [String: Any]) async -> [String: Any] {
        switch op {
        case "status":
            let state = await cards.status()
            return ["reader": state.reader ?? NSNull(), "card": state.card]
        case "version":
            return ["version": Self.version]
        case "create", "get":
            guard let origin = request["origin"] as? String, let options = request["publicKey"] as? [String: Any] else {
                return Self.error("NotAllowedError", "The request is incomplete.")
            }
            return await run(op, origin: origin, options: options, pin: request["pin"] as? String)
        case "dongle.status":
            // The phone relay through a HID-HOP stick is not part of this
            // program; it only does cards.
            return ["dongle": NSNull()]
        case "dongle.send":
            return ["op": "dongle.sent", "ok": false, "error": "no dongle"]
        default:
            return Self.error("NotSupportedError", "unknown op")
        }
    }

    private func run(_ op: String, origin: String, options: [String: Any], pin: String?) async -> [String: Any] {
        let deadline = Date().addingTimeInterval(cardWait)
        while true {
            do {
                let result = try await cards.withCard { card -> [String: Any] in
                    let client = WebAuthnClient(card: card, origin: origin, pin: pin)
                    return op == "create" ? try await client.create(options) : try await client.get(options)
                }
                if let result { return result }
            } catch let outcome as ClientOutcome {
                switch outcome {
                case .needPin(let wrong): return ["need": "pin", "wrong": wrong]
                case .fallback(let why): return ["fallback": true, "why": why]
                case .failed(let name, let message, let hint):
                    var out = Self.error(name, message)
                    if let hint { out["hint"] = hint }
                    return out
                }
            } catch let error as CardError {
                return Self.error("NotAllowedError", error.message)
            } catch {
                return Self.error("NotAllowedError", "The card could not be read.")
            }
            guard Date() < deadline else { return Self.error("NotAllowedError", "No FIDO2 card on the reader.") }
            try? await Task.sleep(nanoseconds: 300_000_000)
        }
    }

    static func error(_ name: String, _ message: String) -> [String: Any] { ["error": message, "name": name] }

    /// One line per request: what was asked, for which site, how it ended.
    /// Never the PIN, the challenge or the credential.
    private func record(_ op: String, _ request: [String: Any], _ reply: [String: Any]) {
        var outcome: [String] = []
        for key in ["reader", "card", "fallback", "why", "error", "name", "need", "wrong", "hint"] {
            if let value = reply[key], !(value is NSNull) { outcome.append("\(key)=\(value)") }
        }
        if let id = reply["id"] as? String { outcome.append("credential=\(id.prefix(12))…") }
        log("\(op) \(request["origin"] as? String ?? "") \(outcome.joined(separator: " "))")
    }
}

/// The browser's native-messaging format: a 4-byte length in the machine's
/// byte order, then that many bytes of JSON.
public enum NativeMessage {
    /// A message larger than this is not from a browser.
    static let limit = 1 << 20

    public static func read(from input: FileHandle) -> [String: Any]? {
        guard let head = try? input.read(upToCount: 4), head.count == 4 else { return nil }
        let length = Int(head.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) })
        guard length > 0, length <= limit else { return nil }
        var body = Data()
        while body.count < length {
            guard let more = try? input.read(upToCount: length - body.count), !more.isEmpty else { return nil }
            body.append(more)
        }
        return (try? JSONSerialization.jsonObject(with: body)) as? [String: Any]
    }

    public static func encode(_ message: [String: Any]) -> Data {
        let body = (try? JSONSerialization.data(withJSONObject: message)) ?? Data("{}".utf8)
        var length = UInt32(body.count)
        return Data(bytes: &length, count: 4) + body
    }
}
