# Using the library

How to run PACE with a card and use the Secure Messaging channel. Adding the package is in the
[README](README.md).

## 1. Running PACE

Create an implementation of the PACE crypto interface and a terminal with it, implement
`CardTransport` on the connection to the card, read EF.CardAccess, build the password and call
`establish`. The example uses the implementation on OpenSSL (`PACECryptoOpenSSL`); creating it loads
its algorithms, so create it once. The passwords are checked when they are built, so that wrong input fails before
anything is sent; the initializers overwrite the array they take.

```swift
import PACE
import PACECryptoOpenSSL

struct Card: CardTransport {
    func transceive(_ command: [UInt8]) async throws -> [UInt8] {
        // Send the command APDU to the card; return the response data followed by SW1 SW2.
    }
}

var digits = Array("123456".utf8)
let terminal = PACETerminal(provider: try OpenSSLCryptoProvider())
// The SecurityInfos data object of EF.CardAccess alone: a file can be larger than the object it holds.
let cardAccess = try CardAccess(encoded: fileContent)

if let parameters = try PACEParameters.defaultChoice(for: cardAccess) {
    let result = try await terminal.establish(
        transport: Card(),
        cardAccess: cardAccess,
        parameters: parameters,
        password: .can(try CAN(takingOver: &digits))
    )

    switch consume result {
    case .established(let channel, let established):
        // established.chipEphemeralPublicKey and established.certificationAuthorityReferences (octets)
        // are for Terminal Authentication.
        let readBinary = try CommandAPDU(cla: 0x00, ins: 0xB0, p1: 0x81, p2: 0x00, ne: 256)

        if case .response(let response) = try await channel.transceive(readBinary) {
            // response.data and response.statusWord, checked and unprotected.
        }

        channel.close()
    case .failed(let failure):
        // Why PACE failed, for example a wrong password.
        print(failure)
    }
}
```

`PACEParameters.defaultChoice` returns `nil` if the card offers no PACE the library implements. To
choose the parameters yourself, build `PACEParameters` with a protocol and a domain parameter ID
that EF.CardAccess offers.

## 2. Using the channel

The channel refuses commands it cannot protect without sending them (`.refused`), and closes for
good when a response fails Secure Messaging (`.failed`) or the transport throws. `handOver()` ends
Secure Messaging without sending anything and returns the transport. The channel is noncopyable:
after `close()` or `handOver()` the compiler refuses any further use. It sends one command at a
time.

## 3. Resuming a suspended PIN

To resume a suspended PIN (TR-03110 Part 2, sections 2.4.1 and 3.2.2), run PACE with the CAN first,
then PACE with the PIN through the channel of that run. In the second run the card may still answer
MSE:Set AT with the warning `63 C1`, because the retry counter is reset only by the correct PIN; the
library goes on, and a card that has not resumed the PIN refuses General Authenticate:

```swift
let pinResult = try await terminal.establish(
    through: canChannel,
    cardAccess: cardAccess,
    parameters: parameters,
    password: .pin(try PIN(takingOver: &pinDigits))
)
```

On success `canChannel` closes and the result holds the new channel; otherwise `canChannel` stays
open, as the card continues with its keys.

## 4. PACE before Terminal Authentication

When Terminal Authentication version 2 follows PACE, pass the CHAT and, if the card supports
Authorization Extensions, the certificate extensions to `PACEParameters`, both DER-encoded
(TR-03110 Part 3, B.14.1). MSE:Set AT sends them after the domain parameter reference. The library
checks their structure and that MSE:Set AT fits short length, also protected; it does not read
whether the card supports Authorization Extensions.
