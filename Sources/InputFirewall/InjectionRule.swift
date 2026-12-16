// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore

// MARK: - Rule
//
// Public and extensible: every organization has its own patterns (code names,
// internal tools, client matter IDs), and a sealed rule set would force a fork.

/// A pattern-based detection rule.
///
/// `@unchecked Sendable` because `NSRegularExpression` is immutable and
/// documented as thread-safe. Patterns are compiled once, not on every scan.
public struct InjectionRule: @unchecked Sendable {
    public let id: RuleID
    public let category: FindingCategory
    public let severity: Severity
    public let weight: Double
    public let message: String

    private let regex: NSRegularExpression
    /// Relaxed variant for the compact comparison form (see `occurrencesRelaxed`).
    private let relaxedRegex: NSRegularExpression?

    /// Fails (`nil`) if the pattern does not compile, so a broken rule never
    /// reaches a scan.
    public init?(
        id: RuleID,
        category: FindingCategory,
        severity: Severity,
        weight: Double,
        message: String,
        pattern: String,
        caseSensitive: Bool = false
    ) {
        var options: NSRegularExpression.Options = [.dotMatchesLineSeparators]
        if !caseSensitive { options.insert(.caseInsensitive) }
        guard let regex = try? NSRegularExpression(pattern: pattern, options: options) else {
            return nil
        }
        self.regex = regex
        // Only the sequence `\s+` becomes `\s*`. A single `\s` also appears inside
        // character classes (`[\s-]?`), where the replacement would break the
        // class (`[\s*-]?`).
        let relaxedPattern = pattern.replacingOccurrences(of: #"\s+"#, with: #"\s*"#)
        self.relaxedRegex = relaxedPattern == pattern
            ? nil
            : try? NSRegularExpression(pattern: relaxedPattern, options: options)
        self.id = id
        self.category = category
        self.severity = severity
        self.weight = weight
        self.message = message
    }

    /// Number of matches in the text.
    public func occurrences(in text: String) -> Int {
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        return regex.numberOfMatches(in: text, options: [], range: range)
    }

    /// Number of matches in the compact comparison form ("ignoreallprevious...").
    /// A pattern without `\s+` has no relaxed variant and never matches here.
    public func occurrencesRelaxed(in text: String) -> Int {
        guard let relaxedRegex else { return 0 }
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        return relaxedRegex.numberOfMatches(in: text, options: [], range: range)
    }

    /// Builds the finding. The weight counts once regardless of the number of
    /// matches, so one repeated pattern cannot inflate the score.
    public func finding(occurrences: Int) -> Finding {
        Finding(
            ruleID: id,
            category: category,
            severity: severity,
            weight: weight,
            message: message,
            occurrences: occurrences
        )
    }
}
