// The program Chrome, Edge or Brave starts for the HID-HOP extension. It
// reads requests on its standard input, talks to a FIDO2 card through the
// Mac's smart card service, and writes the answers to its standard output.
//
//     hidhop-host --version      print the version and stop
//     hidhop-host --status       say which readers and cards are seen, and stop
//
// Otherwise it serves only the HID-HOP extension (see Callers).
import CPCSC
import Foundation
import HIDHopHostKit

/// One command to a card through the Mac's smart card service (PC/SC).
struct ReaderTransport: CardTransport {
    let card: SCARDHANDLE
    let cardProtocol: UInt32

    func transmit(_ apdu: Data) async throws -> Data {
        var request = SCARD_IO_REQUEST(dwProtocol: cardProtocol, cbPciLength: UInt32(MemoryLayout<SCARD_IO_REQUEST>.size))
        var reply = [UInt8](repeating: 0, count: 4096)
        var length = UInt32(reply.count)
        let bytes = [UInt8](apdu)
        let result = SCardTransmit(card, &request, bytes, UInt32(bytes.count), nil, &reply, &length)
        guard result == 0 else {
            throw CardError.malformed(String(format: "reader error %08X", UInt32(truncatingIfNeeded: result)))
        }
        return Data(reply.prefix(Int(length)))
    }
}

/// Every reader attached to this Mac. The first one holding a card that
/// answers as a FIDO2 card is the one used, whatever make the reader is.
struct MacReaders: CardSource {
    private static let systemScope: UInt32 = 2, shared: UInt32 = 2, anyProtocol: UInt32 = 1 | 2, leaveCard: UInt32 = 0

    private func names(_ context: SCARDCONTEXT) -> [String] {
        var size: UInt32 = 0
        guard SCardListReaders(context, nil, nil, &size) == 0, size > 1 else { return [] }
        var buffer = [CChar](repeating: 0, count: Int(size))
        guard SCardListReaders(context, nil, &buffer, &size) == 0 else { return [] }
        return buffer.split(separator: 0).map { String(decoding: $0.map { UInt8(bitPattern: $0) }, as: UTF8.self) }
    }

    /// Runs `body` on each reader's card in turn until one answers the FIDO
    /// application. Returns the readers seen and what `body` returned.
    private func scan<T>(_ body: (CardLink) async throws -> T) async throws -> (readers: [String], result: T?) {
        var context = SCARDCONTEXT()
        guard SCardEstablishContext(Self.systemScope, nil, nil, &context) == 0 else { return ([], nil) }
        defer { SCardReleaseContext(context) }
        let readers = names(context)
        for reader in readers {
            var card = SCARDHANDLE()
            var cardProtocol: UInt32 = 0
            guard SCardConnect(context, reader, Self.shared, Self.anyProtocol, &card, &cardProtocol) == 0 else { continue }
            defer { SCardDisconnect(card, Self.leaveCard) }
            let link = CardLink(ReaderTransport(card: card, cardProtocol: cardProtocol))
            guard (try? await link.select()) != nil else { continue }     // some other kind of card
            return (readers, try await body(link))
        }
        return (readers, nil)
    }

    func status() async -> (reader: String?, card: Bool) {
        guard let seen = try? await scan({ _ in true }) else { return (nil, false) }
        return (seen.readers.first?.trimmingCharacters(in: .whitespaces), seen.result == true)
    }

    func withCard<T>(_ body: (CardLink) async throws -> T) async throws -> T? {
        try await scan(body).result
    }
}

/// Appends one line to ~/Library/Logs/HID-HOP/helper.log, for working out
/// why a site got the browser's own sign-in and not the card. The folder and
/// file are private to the user (700 and 600), and the file is kept under
/// 256 KB with one older file beside it. Versions before 0.5.0 kept the
/// sites a card was used on in native-host.log; that file is removed.
func writeLog(_ line: String) {
    let files = FileManager.default
    let folder = files.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/HID-HOP", isDirectory: true)
    try? files.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    try? files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path)
    try? files.removeItem(at: folder.appendingPathComponent("native-host.log"))
    let file = folder.appendingPathComponent("helper.log")
    if let size = (try? files.attributesOfItem(atPath: file.path))?[.size] as? Int, size > 256 * 1024 {
        let older = folder.appendingPathComponent("helper.log.1")
        try? files.removeItem(at: older)
        try? files.moveItem(at: file, to: older)
    }
    if !files.fileExists(atPath: file.path) {
        files.createFile(atPath: file.path, contents: nil, attributes: [.posixPermissions: 0o600])
    }
    try? files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    let stamp = ISO8601DateFormatter().string(from: Date())
    guard let data = "\(stamp) \(line)\n".data(using: .utf8), let handle = try? FileHandle(forWritingTo: file) else { return }
    defer { try? handle.close() }
    _ = try? handle.seekToEnd()
    try? handle.write(contentsOf: data)
}

let arguments = CommandLine.arguments.dropFirst()
if arguments.contains("--version") {
    print(Host.version)
    exit(0)
}
let readers = MacReaders()
if arguments.contains("--status") {
    let state = await readers.status()
    print("HID-HOP helper \(Host.version)")
    print("Reader: \(state.reader ?? "none found")")
    print("FIDO2 card on a reader: \(state.card ? "yes" : "no")")
    exit(state.card ? 0 : 1)
}

// Serve only the HID-HOP extension, as named by the browser that started us.
guard Callers.allowed(Array(arguments)) else {
    FileHandle.standardError.write(Data("hidhop-host: serves the HID-HOP browser extension only\n".utf8))
    exit(2)
}

let host = Host(cards: readers, log: writeLog)
let input = FileHandle.standardInput, output = FileHandle.standardOutput
// One request at a time until the browser closes the pipe.
while let request = NativeMessage.read(from: input) {
    let reply = await host.handle(request)
    try? output.write(contentsOf: NativeMessage.encode(reply))
}
