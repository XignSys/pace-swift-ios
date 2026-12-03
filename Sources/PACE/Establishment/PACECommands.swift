internal import SwiftASN1

/// The commands of PACE: MSE:Set AT and the General Authenticate chain (TR-03110 Part 3, B.1, B.11.1 and B.14.1).
enum PACECommands {
    /// CLA of a command without chaining.
    private static let plainClass: UInt8 = 0x00

    /// CLA of a command with command chaining (TR-03110 Part 3, B.13).
    private static let chainingClass: UInt8 = 0x10

    /// INS of Manage Security Environment.
    private static let manageSecurityEnvironment: UInt8 = 0x22

    /// INS of General Authenticate.
    private static let generalAuthenticate: UInt8 = 0x86

    /// P1 of MSE:Set AT for mutual authentication (TR-03110 Part 3, B.14.1).
    private static let setForMutualAuthentication: UInt8 = 0xC1

    /// P2 of MSE:Set AT, the authentication template (TR-03110 Part 3, B.14.1).
    private static let authenticationTemplate: UInt8 = 0xA4

    /// P1 and P2 of General Authenticate: keys and protocol implicitly known (TR-03110 Part 3, B.14.2).
    private static let implicit: UInt8 = 0x00

    /// Tag number of the cryptographic mechanism reference `80`.
    private static let mechanismReference: UInt = 0x00

    /// Tag number of the password reference `83`.
    private static let passwordReference: UInt = 0x03

    /// Tag number of the domain parameter reference `84`.
    private static let domainParameterReference: UInt = 0x04

    /// MSE:Set AT for PACE: `00 22 C1 A4` with the cryptographic mechanism reference `80` (the object identifier of the
    /// protocol, value only), the password reference `83`, the domain parameter reference `84`, then the CHAT `7F4C`
    /// and the certificate extensions `65` unchanged if there are any, in the order TR-03110 Part 3, B.1, and ICAO
    /// 9303-11, section 4.4.4.1, list them.
    ///
    /// Short length only: MSE:Set AT is not among the commands that may use extended length (TR-03110 Part 3, B.12.2).
    ///
    /// The domain parameter reference is always sent: TR-03110 Part 3, B.14.1, and ICAO 9303-11, section 4.4.4.1,
    /// require it when the domain parameters are ambiguous and do not forbid it otherwise, and it tells the chip
    /// exactly which parameters the terminal chose.
    static func mseSetAT(
        protocol paceProtocol: PACEProtocol,
        passwordReference reference: UInt8,
        domainParameterReference parameterID: UInt8,
        chat: [UInt8]?,
        certificateExtensions: [UInt8]?
    ) throws -> CommandAPDU {
        var serializer = DER.Serializer()
        let oid = try ASN1ObjectIdentifier(dotted: paceProtocol.oid)

        // Implicit context-specific tag [0] on the object identifier gives 80 with the value only, as B.14.1 requires.
        try oid.serialize(
            into: &serializer,
            withIdentifier: ASN1Identifier(tagWithNumber: mechanismReference, tagClass: .contextSpecific)
        )
        serializer.appendContextPrimitive(tag: passwordReference, value: [reference])
        serializer.appendContextPrimitive(tag: domainParameterReference, value: [parameterID])

        return try CommandAPDU(
            cla: plainClass,
            ins: manageSecurityEnvironment,
            p1: setForMutualAuthentication,
            p2: authenticationTemplate,
            data: serializer.serializedBytes + (chat ?? []) + (certificateExtensions ?? [])
        )
    }

    /// General Authenticate with the dynamic authentication data `data` (`7C`) and `Le` `00`.
    ///
    /// Every step but the last is sent with command chaining (TR-03110 Part 3, B.13; ICAO 9303-11, section 4.4.4.3).
    static func generalAuthenticate(data: [UInt8], isLast: Bool) throws -> CommandAPDU {
        try CommandAPDU(
            cla: isLast ? plainClass : chainingClass,
            ins: generalAuthenticate,
            p1: implicit,
            p2: implicit,
            data: data,
            ne: CommandAPDU.LengthForm.short.maxNe
        )
    }

    /// Whether MSE:Set AT for `paceProtocol` with `chat` and `certificateExtensions` fits short length, also when
    /// protected by Secure Messaging for a run through a channel (TR-03110 Part 3, B.12.2 and F.3).
    ///
    /// The password and domain parameter references take one byte each, whatever their values.
    static func mseSetATFitsShortLength(
        protocol paceProtocol: PACEProtocol,
        chat: [UInt8]?,
        certificateExtensions: [UInt8]?
    ) -> Bool {
        guard
            let command = try? mseSetAT(
                protocol: paceProtocol,
                passwordReference: 0,
                domainParameterReference: 0,
                chat: chat,
                certificateExtensions: certificateExtensions
            )
        else {
            return false
        }

        return SecureMessaging.refusal(of: command) == nil
    }
}

/// The status words of the PACE commands other than `90 00` (TR-03110 Part 3, B.14.1 for MSE:Set AT, B.14.2 for General
/// Authenticate) and what they mean for a run.
enum PACEStatusWords {
    /// SW1 of `63 CX` (B.14.1, B.14.2).
    private static let warning: UInt8 = 0x63

    /// The high nibble of SW2 of `63 CX`, whose low nibble X is the number of verification tries left.
    private static let counter: UInt8 = 0xC0

    /// The high nibble of a byte.
    private static let highNibble: UInt8 = 0xF0

    /// The low nibble of a byte.
    private static let lowNibble: UInt8 = 0x0F

    /// X of `63 CX` for a suspended password (B.14.1, B.14.2; TR-03110 Part 2, section 2.2.3).
    private static let triesSuspended = 1

    /// X of `63 CX` for a blocked password (B.14.1, B.14.2; TR-03110 Part 2, section 2.2.3).
    private static let triesBlocked = 0

    /// General Authenticate: authentication failed, without a retry counter (B.14.2).
    private static let authenticationFailed = StatusWord(0x6300)

    /// MSE:Set AT: the password is deactivated (B.14.1).
    private static let deactivatedWarning = StatusWord(0x6283)

    /// General Authenticate: the password is blocked (B.14.2).
    private static let blocked = StatusWord(0x6983)

    /// General Authenticate: the password is deactivated (B.14.2).
    private static let deactivated = StatusWord(0x6984)

    /// General Authenticate: the password is suspended (B.14.2).
    private static let suspended = StatusWord(0x6985)

    /// What the answer `statusWord` to `step` means: `nil` if the run goes on, otherwise the failure that ends it.
    ///
    /// MSE:Set AT goes on with `90 00` and with the warning `63 CX` for X of 2 or more, because the card has selected
    /// the password (B.14.1); `63 C0` and `62 83` end the run before General Authenticate, which the card would refuse.
    /// So does `63 C1`, unless the run goes `throughChannel`, the open channel of an earlier run: X is the number of
    /// tries left, which stays 1 until the suspended password has been entered correctly (TR-03110 Part 2, section
    /// 2.2.3), so a card whose password the earlier run has temporarily resumed (section 2.4.1) still answers `63 C1`,
    /// and the run goes on. A card that has not resumed the password refuses General Authenticate. A General
    /// Authenticate step goes on with `90 00` only.
    static func failure(step: PACEStep, statusWord: StatusWord, throughChannel: Bool) -> PACEResult.Failure? {
        if statusWord == .noError {
            return nil
        }

        if step == .setAuthenticationTemplate {
            return selectionFailure(statusWord: statusWord, throughChannel: throughChannel)
        }

        return authenticationFailure(step: step, statusWord: statusWord)
    }

    /// What an answer other than `90 00` to MSE:Set AT means: `nil` if the run goes on.
    private static func selectionFailure(statusWord: StatusWord, throughChannel: Bool) -> PACEResult.Failure? {
        let step = PACEStep.setAuthenticationTemplate

        switch (remainingTries(statusWord), statusWord) {
        case (triesSuspended, _) where !throughChannel:
            return .passwordNotUsable(step: step, state: .suspended)
        case (triesBlocked, _):
            return .passwordNotUsable(step: step, state: .blocked)
        case (.some, _):
            return nil
        case (nil, deactivatedWarning):
            return .passwordNotUsable(step: step, state: .deactivated)
        default:
            return .cardError(step: step, statusWord: statusWord)
        }
    }

    /// What an answer other than `90 00` to a General Authenticate step means.
    private static func authenticationFailure(step: PACEStep, statusWord: StatusWord) -> PACEResult.Failure {
        if let tries = remainingTries(statusWord) {
            return .authenticationFailed(step: step, remainingTries: tries)
        }

        switch statusWord {
        case authenticationFailed:
            return .authenticationFailed(step: step, remainingTries: nil)
        case suspended:
            return .passwordNotUsable(step: step, state: .suspended)
        case blocked:
            return .passwordNotUsable(step: step, state: .blocked)
        case deactivated:
            return .passwordNotUsable(step: step, state: .deactivated)
        default:
            return .cardError(step: step, statusWord: statusWord)
        }
    }

    /// X of `63 CX`, or `nil` for any other status word.
    private static func remainingTries(_ statusWord: StatusWord) -> Int? {
        guard statusWord.sw1 == warning, statusWord.sw2 & highNibble == counter else {
            return nil
        }

        return Int(statusWord.sw2 & lowNibble)
    }
}
