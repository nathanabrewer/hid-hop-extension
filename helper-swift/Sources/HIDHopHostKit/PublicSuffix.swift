// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

import Foundation

/// The public suffix list (publicsuffix.org): which parts of a host name are
/// registries ("com", "co.uk", "github.io") and so which part is one site.
///
/// A login saved for `www.example.co.uk` may be offered on
/// `login.example.co.uk`, but a login for `someone.github.io` must never be
/// offered on `evil.github.io`. That line is drawn here.
public final class PublicSuffixList {
    public static let shared: PublicSuffixList = {
        guard let url = Bundle.module.url(forResource: "public_suffix_list", withExtension: "dat"),
              let text = try? String(contentsOf: url, encoding: .utf8) else {
            // Without the list every host is treated as its own site: nothing
            // is ever matched across subdomains.
            return PublicSuffixList(text: "")
        }
        return PublicSuffixList(text: text)
    }()

    private var exact = Set<String>()
    private var wildcard = Set<String>()     // "*.ck" is stored as "ck"
    private var exceptions = Set<String>()   // "!www.ck" is stored as "www.ck"
    private var parents = Set<String>()      // every name with at least one rule below it
    public let isEmpty: Bool

    public init(text: String) {
        for raw in text.split(whereSeparator: \.isNewline) {
            guard let token = raw.split(separator: " ", maxSplits: 1).first, !token.hasPrefix("//") else { continue }
            var rule = token.lowercased()
            guard !rule.isEmpty else { continue }
            let isException = rule.hasPrefix("!")
            if isException { rule.removeFirst() }
            let isWildcard = rule.hasPrefix("*.")
            if isWildcard { rule.removeFirst(2) }
            guard let ascii = Punycode.asciiHost(rule) else { continue }
            if isException {
                exceptions.insert(ascii)
                continue
            }
            if isWildcard { wildcard.insert(ascii) } else { exact.insert(ascii) }
            // Everything above this rule has a rule below it; a wildcard also
            // puts rules directly below its own base.
            let labels = ascii.split(separator: ".")
            for i in (isWildcard ? 0 : 1)..<labels.count {
                parents.insert(labels[i...].joined(separator: "."))
            }
        }
        isEmpty = exact.isEmpty && wildcard.isEmpty
    }

    /// The registry part of `host`, e.g. "co.uk". `host` is lowercase ASCII.
    public func publicSuffix(of host: String) -> String {
        let labels = host.split(separator: ".").map(String.init)
        for i in labels.indices {
            let candidate = labels[i...].joined(separator: ".")
            if exceptions.contains(candidate) { return labels[(i + 1)...].joined(separator: ".") }
            if exact.contains(candidate) { return candidate }
            if i + 1 < labels.count, wildcard.contains(labels[(i + 1)...].joined(separator: ".")) { return candidate }
        }
        return labels.last ?? ""        // the default rule: the last label
    }

    /// The site `host` belongs to (registry part plus one label), or nil when
    /// the host is itself a registry or has a single label.
    public func registrableDomain(of host: String) -> String? {
        let labels = host.split(separator: ".").map(String.init)
        let suffixLabels = publicSuffix(of: host).split(separator: ".").count
        guard !isEmpty, labels.count > suffixLabels, suffixLabels > 0 else { return nil }
        return labels[(labels.count - suffixLabels - 1)...].joined(separator: ".")
    }

    /// True when some rule lies below `domain`. Then a host under `domain` can
    /// be a different site (as `x.s3.amazonaws.com` is under `amazonaws.com`),
    /// so knowing only that a host ends in `domain` is not enough to call it
    /// the same site.
    public func hasRulesBelow(_ domain: String) -> Bool { parents.contains(domain) }
}

/// Just enough of IDNA to compare host names: lowercase, and non-ASCII labels
/// in their `xn--` form (RFC 3492), which is how a browser reports them.
public enum Punycode {
    public static func asciiHost(_ host: String) -> String? {
        var out: [String] = []
        for label in host.lowercased().split(separator: ".", omittingEmptySubsequences: false) {
            if label.unicodeScalars.allSatisfy({ $0.isASCII }) {
                out.append(String(label))
            } else {
                guard let encoded = encode(String(label)) else { return nil }
                out.append("xn--" + encoded)
            }
        }
        return out.joined(separator: ".")
    }

    public static func encode(_ input: String) -> String? {
        let base: UInt32 = 36, tMin: UInt32 = 1, tMax: UInt32 = 26, skew: UInt32 = 38, damp: UInt32 = 700
        var n: UInt32 = 128, delta: UInt32 = 0, bias: UInt32 = 72
        let scalars = input.unicodeScalars.map { $0.value }
        var output = scalars.filter { $0 < 128 }.map { Character(UnicodeScalar($0)!) }
        let basicCount = UInt32(output.count)
        var handled = basicCount
        if basicCount > 0 { output.append("-") }

        func digit(_ d: UInt32) -> Character { Character(UnicodeScalar(d < 26 ? d + 97 : d - 26 + 48)!) }
        func adapt(_ delta: UInt32, _ points: UInt32, _ first: Bool) -> UInt32 {
            var delta = first ? delta / damp : delta / 2
            delta += delta / points
            var k: UInt32 = 0
            while delta > ((base - tMin) * tMax) / 2 {
                delta /= base - tMin
                k += base
            }
            return k + (base - tMin + 1) * delta / (delta + skew)
        }

        while handled < UInt32(scalars.count) {
            guard let m = scalars.filter({ $0 >= n }).min() else { return nil }
            let (step, overflow) = (m - n).multipliedReportingOverflow(by: handled + 1)
            guard !overflow, delta <= UInt32.max - step else { return nil }
            delta += step
            n = m
            for c in scalars {
                if c < n { delta += 1 }
                if c == n {
                    var q = delta
                    var k = base
                    while true {
                        let t = k <= bias ? tMin : (k >= bias + tMax ? tMax : k - bias)
                        if q < t { break }
                        output.append(digit(t + (q - t) % (base - t)))
                        q = (q - t) / (base - t)
                        k += base
                    }
                    output.append(digit(q))
                    bias = adapt(delta, handled + 1, handled == basicCount)
                    delta = 0
                    handled += 1
                }
            }
            delta += 1
            n += 1
        }
        return String(output)
    }
}
