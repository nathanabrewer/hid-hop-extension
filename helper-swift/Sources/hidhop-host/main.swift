// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// The program Chrome, Edge or Brave starts for the HID-HOP extension. It
// reads requests on its standard input, talks to a FIDO2 card through the
// Mac's smart card service, and writes the answers to its standard output.
//
//     hidhop-host --version      print the version and stop
//     hidhop-host --status       say which reader is seen and whether a card is on it, and stop
//
// Debug builds also have bench checks (see "Bench checks" below).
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

/// The Mac's smart card service, for one status check or one operation.
/// The readers it lists keep it open until they are done with.
final class PCSC {
    static let systemScope: UInt32 = 2, shared: UInt32 = 2, anyProtocol: UInt32 = 1 | 2, leaveCard: UInt32 = 0
    static let present: UInt32 = 0x0020, mute: UInt32 = 0x0200
    let context: SCARDCONTEXT

    init?() {
        var context = SCARDCONTEXT()
        guard SCardEstablishContext(Self.systemScope, nil, nil, &context) == 0 else { return nil }
        self.context = context
    }
    deinit { SCardReleaseContext(context) }

    func readers() -> [Reader] {
        var size: UInt32 = 0
        guard SCardListReaders(context, nil, nil, &size) == 0, size > 1 else { return [] }
        var buffer = [CChar](repeating: 0, count: Int(size))
        guard SCardListReaders(context, nil, &buffer, &size) == 0 else { return [] }
        return buffer.split(separator: 0).map {
            MacReader(system: self, name: String(decoding: $0.map { UInt8(bitPattern: $0) }, as: UTF8.self))
        }
    }
}

struct MacReader: Reader {
    let system: PCSC
    let name: String

    /// From the reader's state: no connection, no command to the card.
    var holdsCard: Bool {
        name.withCString { reader -> Bool in
            var state = SCARD_READERSTATE()
            state.szReader = reader
            state.dwCurrentState = 0          // "unaware": report the state as it is now
            guard SCardGetStatusChange(system.context, 0, &state, 1) == 0 else { return false }
            return state.dwEventState & PCSC.present != 0 && state.dwEventState & PCSC.mute == 0
        }
    }

    func begin() -> HeldCard? {
        var card = SCARDHANDLE()
        var cardProtocol: UInt32 = 0
        guard SCardConnect(system.context, name, PCSC.shared, PCSC.anyProtocol, &card, &cardProtocol) == 0 else { return nil }
        guard SCardBeginTransaction(card) == 0 else {
            SCardDisconnect(card, PCSC.leaveCard)
            return nil
        }
        return MacCard(system: system, card: card, cardProtocol: cardProtocol)
    }
}

struct MacCard: HeldCard {
    let system: PCSC
    let card: SCARDHANDLE
    let cardProtocol: UInt32

    var transport: CardTransport { ReaderTransport(card: card, cardProtocol: cardProtocol) }

    func end() {
        SCardEndTransaction(card, PCSC.leaveCard)
        SCardDisconnect(card, PCSC.leaveCard)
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
let readers = ReaderCards { PCSC()?.readers() ?? [] }
if arguments.contains("--status") {
    let state = await readers.status()
    print("HID-HOP helper \(Host.version)")
    print("Reader: \(state.reader ?? "none found")")
    print("Card on a reader: \(state.card ? "yes" : "no")")
    exit(state.card ? 0 : 1)
}

#if DEBUG
// Bench checks, in debug builds only (the installer builds the release
// configuration). They show on a real reader what the card path relies on:
// while a card operation holds the card in a transaction, another program's
// command doesn't reach the card, and the status check still answers at once
// without touching it.
//
//     hidhop-host --hold-card 10   hold the FIDO2 card in a transaction for 10 s
//     hidhop-host --probe-card     from a second terminal: time how long this
//                                  program's SELECT takes to reach the card, with
//                                  no transaction of its own, then with one
//     hidhop-host --time-status    from a second terminal: time 20 status checks
func elapsed(since start: Date) -> String { String(format: "%.0f ms", Date().timeIntervalSince(start) * 1000) }
func code(_ result: Int32) -> String { String(format: "%08X", UInt32(truncatingIfNeeded: result)) }

if let at = arguments.firstIndex(of: "--hold-card") {
    let seconds = at + 1 < arguments.endIndex ? UInt32(arguments[at + 1]) ?? 10 : 10
    let start = Date()
    let held: Void?
    do {
        held = try await readers.withCard { _ in
            print("\(ISO8601DateFormatter().string(from: Date())) holding the card in a transaction for \(seconds) s (selected in \(elapsed(since: start)))")
            sleep(seconds)
        }
    } catch {
        print("could not hold the card: \(error)")
        exit(1)
    }
    print(held == nil ? "no FIDO2 card found" : "\(ISO8601DateFormatter().string(from: Date())) released")
    exit(held == nil ? 1 : 0)
}
if arguments.contains("--probe-card") {
    let select: [UInt8] = [0x00, 0xA4, 0x04, 0x00, 0x08, 0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01, 0x00]
    guard let system = PCSC() else { print("no smart card service"); exit(1) }
    for reader in system.readers() where reader.holdsCard {
        for transaction in [false, true] {
            let start = Date()
            print("\(ISO8601DateFormatter().string(from: start)) \(reader.name): SELECT \(transaction ? "in a transaction of its own" : "with no transaction")")
            var card = SCARDHANDLE(), cardProtocol: UInt32 = 0
            let connected = SCardConnect(system.context, reader.name, PCSC.shared, PCSC.anyProtocol, &card, &cardProtocol)
            print("  connect \(code(connected)) after \(elapsed(since: start))")
            guard connected == 0 else { continue }
            if transaction { print("  begin transaction \(code(SCardBeginTransaction(card))) after \(elapsed(since: start))") }
            var request = SCARD_IO_REQUEST(dwProtocol: cardProtocol, cbPciLength: UInt32(MemoryLayout<SCARD_IO_REQUEST>.size))
            var reply = [UInt8](repeating: 0, count: 258), length = UInt32(reply.count)
            let sent = SCardTransmit(card, &request, select, UInt32(select.count), nil, &reply, &length)
            let status = length >= 2 ? String(format: "%02X%02X", reply[Int(length) - 2], reply[Int(length) - 1]) : "-"
            print("  transmit \(code(sent)), card answered \(status), after \(elapsed(since: start))")
            if transaction { SCardEndTransaction(card, PCSC.leaveCard) }
            SCardDisconnect(card, PCSC.leaveCard)
        }
    }
    exit(0)
}
if arguments.contains("--time-status") {
    var times: [Double] = []
    var seen = 0
    for _ in 0..<20 {
        let start = Date()
        if await readers.status().card { seen += 1 }
        times.append(Date().timeIntervalSince(start) * 1000)
    }
    print(String(format: "20 status checks: card seen %d times, fastest %.1f ms, slowest %.1f ms", seen, times.min() ?? 0, times.max() ?? 0))
    exit(0)
}
#endif

// Serve only the HID-HOP extension, as named by the browser that started us.
guard Callers.allowed(Array(arguments)) else {
    FileHandle.standardError.write(Data("hidhop-host: serves the HID-HOP browser extension only\n".utf8))
    exit(2)
}

let host = Host(cards: readers, log: writeLog)
let input = FileHandle.standardInput, output = FileHandle.standardOutput
// One request at a time until the browser closes the pipe.
while let request = NativeMessage.read(from: input) {
    // A card operation gets a watchdog before anything connects to the card
    // (see Watchdog). The log line names only the version, the operation and
    // "timeout"; there is no retry and no other card.
    let op = request["op"] as? String
    let card = op == "create" ? "create" : op == "get" ? "get" : nil
    let watchdog = card.map { name in
        Watchdog(seconds: Watchdog.cardOperation) {
            writeLog("\(Host.version) \(name) timeout")
            exit(3)
        }
    }
    let reply = await host.handle(request)
    watchdog?.cancel()
    try? output.write(contentsOf: NativeMessage.encode(reply))
}
