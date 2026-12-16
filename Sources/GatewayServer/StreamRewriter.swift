// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import InputFirewall

// MARK: - Unmasking in the response stream
//
// A placeholder can arrive split across chunks:
//
//   Chunk 1: "I have noted [Pers"
//   Chunk 2: "on-1]."
//
// Unmasking each chunk on its own would miss the placeholder and deliver it
// unresolved. The rewriter therefore holds back any tail that could be the
// start of a known placeholder (prefix check). Ordinary text passes without
// delay.

public struct StreamRewriter {

    private let session: MaskingSession
    /// All proper prefixes of all placeholders. Built once, then an O(1) check.
    private let prefixes: Set<String>
    private let maxKeyLength: Int
    private var buffer = ""

    public init(session: MaskingSession) {
        self.session = session
        var prefixes = Set<String>()
        var maxLength = 0
        for key in session.mapping.keys {
            maxLength = max(maxLength, key.count)
            var partial = ""
            // Proper prefixes only: a complete key is replaced right away.
            for ch in key.dropLast() {
                partial.append(ch)
                prefixes.insert(partial)
            }
        }
        self.prefixes = prefixes
        self.maxKeyLength = maxLength
    }

    /// With nothing to replace, the rewriter passes chunks through unbuffered.
    public var isPassthrough: Bool { session.isEmpty }

    /// Takes a chunk and returns the text that is safe to deliver, already
    /// unmasked.
    public mutating func push(_ chunk: String) -> String {
        guard !isPassthrough else { return chunk }
        buffer += chunk

        let holdback = pendingPrefixLength()
        guard holdback < buffer.count else { return "" }

        let splitIndex = buffer.index(buffer.endIndex, offsetBy: -holdback)
        let emittable = String(buffer[..<splitIndex])
        buffer = String(buffer[splitIndex...])
        return session.unmask(emittable)
    }

    /// Releases the rest at the end of the stream. A tail still held back was
    /// not a placeholder after all.
    public mutating func flush() -> String {
        guard !buffer.isEmpty else { return "" }
        let rest = session.unmask(buffer)
        buffer = ""
        return rest
    }

    /// Length of the buffer tail that could be the start of a placeholder.
    private func pendingPrefixLength() -> Int {
        guard maxKeyLength > 1 else { return 0 }
        let limit = min(maxKeyLength - 1, buffer.count)
        guard limit > 0 else { return 0 }
        // Longest candidate first: the first match is the safe length to hold back.
        for length in stride(from: limit, through: 1, by: -1) {
            let suffix = String(buffer.suffix(length))
            if prefixes.contains(suffix) { return length }
        }
        return 0
    }
}
