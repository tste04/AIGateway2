// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore

// MARK: - Malware stage: structural check
//
// Not virus detection: signature scanning belongs to a dedicated engine such as
// ClamAV, which plugs in through the `PayloadScanner` protocol. This is the
// cheap, dependency-free first layer that flags attachments by structure alone:
// executables regardless of the declared type, a declared type that does not
// match the content, archives (their contents stay uninspected, which must be
// visible), and oversized payloads.
//
// The declared media type is attacker-controlled and only checked against the
// content (an `image/png` that starts with `MZ`). The file name is not used.

public struct StructuralPayloadScanner: PayloadScanner {

    public let stageName = "malware"

    /// Size in bytes above which an attachment counts as an anomaly.
    private let maxBytes: Int
    /// Whether archives are reported as uninspected.
    private let flagArchives: Bool

    public init(maxBytes: Int = 10 * 1024 * 1024, flagArchives: Bool = true) {
        self.maxBytes = maxBytes
        self.flagArchives = flagArchives
    }

    public func scan(_ bytes: Data, name: String?, mediaType: String?) -> ScanResult {
        var findings: [Finding] = []
        var raw = 0.0

        if bytes.count > maxBytes {
            raw += 0.5
            findings.append(Finding(
                ruleID: Self.ruleOversizedPayload, category: .anomaly, severity: .medium,
                weight: 0.5,
                message: "payload exceeds \(maxBytes) bytes (\(bytes.count))"))
        }

        let actual = Self.sniff(bytes)

        if actual == .executable {
            // Executable code attached to an LLM request has no legitimate use.
            raw += 1.0
            findings.append(Finding(
                ruleID: Self.ruleExecutablePayload, category: .malware, severity: .critical,
                weight: 1.0,
                message: "payload is an executable image"))
        }

        // Declared type against actual content. Reported only when the content
        // was recognized: `unknown` is not a mismatch.
        if let mediaType, actual != .unknown, !actual.matches(declared: mediaType) {
            raw += 0.4
            findings.append(Finding(
                ruleID: Self.ruleTypeMismatch, category: .malware, severity: .high,
                weight: 0.4,
                message: "declared '\(mediaType)' does not match content (\(actual.rawValue))"))
        }

        if flagArchives, actual == .archive {
            // Not a violation but a gap: the archive contents were not inspected,
            // and the audit must show that instead of implying clearance.
            raw += 0.3
            findings.append(Finding(
                ruleID: Self.ruleUnscannedArchive, category: .malware, severity: .medium,
                weight: 0.3,
                message: "archive contents were not inspected"))
        }

        // `content` stays empty and `wasModified` false: a byte scanner does not
        // sanitize (see `PayloadScanner`).
        return ScanResult(findings: findings, content: "", rawScore: raw,
                          trustMultiplier: 1.0, wasModified: false)
    }

    // MARK: - Stable rule IDs

    public static let ruleExecutablePayload: RuleID = "MAL-001"
    public static let ruleTypeMismatch: RuleID = "MAL-002"
    public static let ruleUnscannedArchive: RuleID = "MAL-003"
    public static let ruleOversizedPayload: RuleID = "MAL-004"

    // MARK: - Magic bytes

    enum PayloadShape: String {
        case executable, archive, image, pdf, text, unknown

        func matches(declared: String) -> Bool {
            let type = declared.lowercased()
            switch self {
            case .image: return type.hasPrefix("image/")
            case .pdf: return type.contains("pdf")
            case .archive:
                // Many Office and OpenDocument formats are ZIP archives.
                return type.contains("zip") || type.contains("compressed")
                    || type.contains("officedocument") || type.contains("opendocument")
                    || type.contains("gzip") || type.contains("tar")
            case .text: return type.hasPrefix("text/") || type.contains("json")
                    || type.contains("xml") || type.contains("csv")
            case .executable: return type.contains("executable") || type.contains("octet-stream")
            case .unknown: return true
            }
        }
    }

    /// Detects the format from the first bytes. Not a general format detector:
    /// it only answers whether the payload looks like something that does not
    /// belong here.
    static func sniff(_ bytes: Data) -> PayloadShape {
        let head = [UInt8](bytes.prefix(8))
        guard head.count >= 4 else { return bytes.isEmpty ? .unknown : .text }

        // Executables
        if head[0] == 0x4D, head[1] == 0x5A { return .executable }                 // MZ (PE/DOS)
        if head[0] == 0x7F, head[1] == 0x45, head[2] == 0x4C, head[3] == 0x46 {
            return .executable                                                     // \x7FELF
        }
        // Mach-O, 32 and 64 bit, both byte orders, plus universal binaries
        let magic32 = UInt32(head[0]) << 24 | UInt32(head[1]) << 16
            | UInt32(head[2]) << 8 | UInt32(head[3])
        if [0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE, 0xCAFEBABE].contains(magic32) {
            return .executable
        }

        // Archives
        if head[0] == 0x50, head[1] == 0x4B { return .archive }                    // PK (ZIP)
        if head[0] == 0x1F, head[1] == 0x8B { return .archive }                    // GZIP
        if head[0] == 0x37, head[1] == 0x7A { return .archive }                    // 7z
        if head[0] == 0x52, head[1] == 0x61, head[2] == 0x72 { return .archive }   // Rar

        // Harmless formats
        if head[0] == 0x25, head[1] == 0x50, head[2] == 0x44, head[3] == 0x46 { return .pdf }
        if head[0] == 0x89, head[1] == 0x50, head[2] == 0x4E, head[3] == 0x47 { return .image }
        if head[0] == 0xFF, head[1] == 0xD8, head[2] == 0xFF { return .image }      // JPEG
        if head[0] == 0x47, head[1] == 0x49, head[2] == 0x46 { return .image }      // GIF

        // Printable leading bytes count as text; everything else stays unknown so
        // that the type comparison does not report a mismatch.
        let printable = head.filter { $0 == 0x09 || $0 == 0x0A || $0 == 0x0D || (0x20...0x7E).contains($0) }
        return printable.count == head.count ? .text : .unknown
    }
}
