import PACECrypto
import Testing

@testable import PACE

/// The Secure Messaging channel: what it sends, when it refuses, closes and hands over, and that an actor can keep it.
@Suite("SecureMessagingChannel")
struct SecureMessagingChannelTests {
    private static let provider: any CryptoProvider = {
        do {
            return try makeTestCryptoProvider()
        } catch {
            preconditionFailure("The crypto library could not be loaded.")
        }
    }()

    @Test("sends the protected command and returns the checked response")
    func sendsTheProtectedCommandAndReturnsTheCheckedResponse() async throws {
        // Worked Example, section 4.1: the first command after PACE.
        let transport = FakeCardTransport([
            .respond(command: WorkedExample.smMseSetDstProtected, response: WorkedExample.smMseSetDstResponseProtected)
        ])
        let channel = try Self.channel(transport)

        let result = try await channel.transceive(CommandAPDU(encoded: WorkedExample.smMseSetDst))

        #expect(result == .response(ResponseAPDU(data: [], statusWord: .noError)))
        let isOpen = channel.isOpen

        #expect(isOpen)
        #expect(await transport.isExhausted)
    }

    @Test("refuses without sending and stays open with its counter unchanged")
    func refusesWithoutSendingAndStaysOpen() async throws {
        // After the refusals, the Worked Example's first command still verifies at SSC 1.
        let transport = FakeCardTransport([
            .respond(command: WorkedExample.smMseSetDstProtected, response: WorkedExample.smMseSetDstResponseProtected)
        ])
        let channel = try Self.channel(transport)

        #expect(
            try await channel.transceive(CommandAPDU(cla: 0x00, ins: 0xB1, p1: 0x00, p2: 0x00, ne: 1))
                == .refused(.oddInstruction)
        )
        #expect(
            try await channel.transceive(CommandAPDU(cla: 0x80, ins: 0xB0, p1: 0x00, p2: 0x00, ne: 1))
                == .refused(.unsupportedClass)
        )
        #expect(
            try await channel.transceive(
                CommandAPDU(cla: 0x00, ins: 0x2A, p1: 0x00, p2: 0xBE, data: [UInt8](repeating: 0, count: 240))
            ) == .refused(.tooLongForShortLength(protectedDataLength: 271))
        )
        #expect(await transport.commands.isEmpty)
        let isOpen = channel.isOpen

        #expect(isOpen)
        #expect(
            try await channel.transceive(CommandAPDU(encoded: WorkedExample.smMseSetDst))
                == .response(ResponseAPDU(data: [], statusWord: .noError))
        )
    }

    @Test("closes when a response fails Secure Messaging")
    func closesWhenAResponseFails() async throws {
        // TR-03110 Part 3, F.6: the card answers 69 88 without Secure Messaging when it has aborted it.
        let transport = FakeCardTransport([
            .respond(command: WorkedExample.smMseSetDstProtected, response: hex("69 88"))
        ])
        let channel = try Self.channel(transport)

        #expect(try await channel.transceive(CommandAPDU(encoded: WorkedExample.smMseSetDst)) == .failed)
        let isOpen = channel.isOpen

        #expect(!isOpen)

        await #expect(throws: SecureMessagingChannel.ClosedError()) {
            try await channel.transceive(CommandAPDU(encoded: WorkedExample.smMseSetDst))
        }
        #expect(await transport.commands.count == 1)
    }

    @Test("closes when the transport fails and passes its error on")
    func closesWhenTheTransportFails() async throws {
        let transport = FakeCardTransport([.fail(command: WorkedExample.smMseSetDstProtected)])
        let channel = try Self.channel(transport)

        await #expect(throws: LostConnection()) {
            try await channel.transceive(CommandAPDU(encoded: WorkedExample.smMseSetDst))
        }
        let isOpen = channel.isOpen

        #expect(!isOpen)

        await #expect(throws: SecureMessagingChannel.ClosedError()) {
            try await channel.transceive(CommandAPDU(encoded: WorkedExample.smMseSetDst))
        }
        #expect(await transport.commands.count == 1)
    }

    @Test("sends nothing for a cancelled task and stays open")
    func sendsNothingForACancelledTask() async throws {
        let transport = FakeCardTransport([])
        let channel = try Self.channel(transport)

        unsafe withUnsafeCurrentTask { unsafe $0?.cancel() }

        await #expect(throws: CancellationError.self) {
            try await channel.transceive(CommandAPDU(encoded: WorkedExample.smMseSetDst))
        }
        let isOpen = channel.isOpen

        #expect(isOpen)
        #expect(await transport.commands.isEmpty)
    }

    @Test("hands over the transport without sending anything")
    func handsOverTheTransportWithoutSendingAnything() async throws {
        let transport = FakeCardTransport([])
        let channel = try Self.channel(transport)

        let handedOver = channel.handOver()

        #expect((handedOver as? FakeCardTransport) === transport)
        #expect(await transport.commands.isEmpty)
    }

    @Test("hands over the transport after it has closed itself")
    func handsOverAfterClosingItself() async throws {
        let transport = FakeCardTransport([
            .respond(command: WorkedExample.smMseSetDstProtected, response: hex("69 87"))
        ])
        let channel = try Self.channel(transport)

        #expect(try await channel.transceive(CommandAPDU(encoded: WorkedExample.smMseSetDst)) == .failed)
        #expect((channel.handOver() as? FakeCardTransport) === transport)
        #expect(await transport.commands.count == 1)
    }

    @Test("closes without sending anything")
    func closesWithoutSendingAnything() async throws {
        let transport = FakeCardTransport([])
        let channel = try Self.channel(transport)

        channel.close()

        #expect(await transport.commands.isEmpty)
    }

    @Test("can be kept and used by an actor")
    func canBeKeptByAnActor() async throws {
        // Compiles only if transceive runs on the caller's actor, without sending the channel elsewhere.
        let transport = FakeCardTransport([
            .respond(command: WorkedExample.smMseSetDstProtected, response: WorkedExample.smMseSetDstResponseProtected)
        ])
        let holder = try ChannelHolder(channel: Self.channel(transport))

        #expect(
            try await holder.transceive(CommandAPDU(encoded: WorkedExample.smMseSetDst))
                == .response(ResponseAPDU(data: [], statusWord: .noError))
        )
    }

    @Test("describes results and errors without data")
    func describesResultsAndErrorsWithoutData() {
        let response = SecureMessagingResult.response(ResponseAPDU(data: hex("54 7E 4E AB"), statusWord: .noError))

        #expect(!String(describing: response).contains("547E"))
        #expect(String(describing: response).contains("dataLength=4"))
        #expect(
            SecureMessagingChannel.ClosedError().description
                == "The Secure Messaging channel has closed after a failed response or a transport error."
        )
        #expect(
            SecureMessagingChannel.BusyError().description
                == "The Secure Messaging channel sends one command at a time."
        )
    }

    @Test("refuses a second command while one is waiting for the card")
    func refusesASecondCommandWhileOneIsWaiting() async throws {
        // An actor can enter the channel again while a command waits for the card; the second sends nothing.
        let transport = GatedTransport(response: WorkedExample.smMseSetDstResponseProtected)
        let holder = try ChannelHolder(channel: Self.channel(transport))
        let command = try CommandAPDU(encoded: WorkedExample.smMseSetDst)

        async let first = holder.transceive(command)

        await transport.waitUntilCalled()

        await #expect(throws: SecureMessagingChannel.BusyError()) {
            try await holder.transceive(command)
        }

        await transport.release()

        #expect(try await first == .response(ResponseAPDU(data: [], statusWord: .noError)))
        #expect(await transport.commands == [WorkedExample.smMseSetDstProtected])
    }

    /// A channel at SSC 0 with the keys of the Worked Example, section 3.4.
    private static func channel(_ transport: any CardTransport) throws -> SecureMessagingChannel {
        SecureMessagingChannel(
            transport: transport,
            secureMessaging: SecureMessaging(keys: try SecureMessagingTests.sessionKeys(), provider: provider)
        )
    }
}
