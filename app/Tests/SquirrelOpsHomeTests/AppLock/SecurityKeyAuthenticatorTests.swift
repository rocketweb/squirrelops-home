import Foundation
import Testing

@testable import SquirrelOpsHome

/// Enrolment and unlock against software authenticators speaking real
/// CTAPHID and CTAP2 with real cryptography.
@Suite("Security key enrolment and unlock", .serialized)
@MainActor
struct SecurityKeyAuthenticatorTests {
    private func authenticator(_ source: FakeDeviceSource, keyWait: Duration = .seconds(2)) -> SecurityKeyAuthenticator {
        SecurityKeyAuthenticator(source: source, keyWaitTimeout: keyWait)
    }

    private func enrolled(_ enrollment: SecurityKeyEnrollmentResult) -> EnrolledCredential {
        EnrolledCredential(
            credentialId: enrollment.credentialId,
            publicKey: enrollment.publicKey,
            signCount: enrollment.signCount,
            requiresUserVerification: enrollment.requiresUserVerification
        )
    }

    @Test("A key without a PIN enrols with two touches and then unlocks")
    func enrolAndUnlockWithoutPIN() async throws {
        let key = SoftwareAuthenticator()
        let source = FakeDeviceSource([key])
        let interaction = ScriptedInteraction()
        let enrollment = try await authenticator(source).enroll(excluding: [], interaction: interaction)
        #expect(!enrollment.requiresUserVerification)
        #expect(enrollment.signCount == 2) // makeCredential, then the confirming assertion
        #expect(key.commands.filter { $0 == 0x01 }.count == 1)
        #expect(key.commands.filter { $0 == 0x02 }.count == 1)
        #expect(interaction.pinRequests.isEmpty)
        #expect(interaction.statuses.contains(.touchKey))
        #expect(interaction.statuses.contains(.touchAgainToConfirm))

        let result = try await authenticator(source).authenticate(enrolled: [enrolled(enrollment)], interaction: interaction)
        #expect(result.credentialId == enrollment.credentialId)
        #expect(result.signCount == 3)
    }

    @Test("A key with a PIN uses protocol two, scoped tokens, and requires UV afterwards")
    func enrolAndUnlockWithPIN() async throws {
        let key = SoftwareAuthenticator(.init(pin: "4321"))
        let source = FakeDeviceSource([key])
        let interaction = ScriptedInteraction(pins: ["4321"])
        let enrollment = try await authenticator(source).enroll(excluding: [], interaction: interaction)
        #expect(enrollment.requiresUserVerification)
        #expect(interaction.pinRequests.count == 1)
        #expect(interaction.pinRequests.first?.attemptsRemaining == 8)
        // One PIN entry, two scoped tokens: the first is spent by makeCredential.
        #expect(key.pinSubcommands.filter { $0 == 0x09 }.count == 2)
        #expect(!key.pinSubcommands.contains(0x05))

        let unlock = ScriptedInteraction(pins: ["0000", "4321"])
        let result = try await authenticator(source).authenticate(enrolled: [enrolled(enrollment)], interaction: unlock)
        #expect(result.credentialId == enrollment.credentialId)
        #expect(unlock.pinRequests.count == 2)
        #expect(unlock.pinRequests[0].previousAttemptWasWrong == false)
        #expect(unlock.pinRequests[1].previousAttemptWasWrong == true)
        #expect(unlock.pinRequests[1].attemptsRemaining == 7)
        #expect(key.remainingPINRetries == 8)
    }

    @Test("A CTAP 2.0 key falls back to protocol one and getPinToken")
    func legacyKey() async throws {
        let key = SoftwareAuthenticator(.init(pin: "2468", ctap21: false, pinProtocols: [1]))
        let source = FakeDeviceSource([key])
        let enrollment = try await authenticator(source).enroll(excluding: [], interaction: ScriptedInteraction(pins: ["2468"]))
        #expect(key.pinSubcommands.contains(0x05))
        #expect(!key.pinSubcommands.contains(0x09))
        let result = try await authenticator(source).authenticate(
            enrolled: [enrolled(enrollment)], interaction: ScriptedInteraction(pins: ["2468"])
        )
        #expect(result.credentialId == enrollment.credentialId)
    }

    @Test("A blocked PIN fails without asking for the PIN")
    func pinBlocked() async throws {
        let key = SoftwareAuthenticator(.init(pin: "4321", pinRetries: 0))
        let interaction = ScriptedInteraction(pins: ["4321"])
        await #expect(throws: SecurityKeyError.pinBlocked) {
            _ = try await authenticator(FakeDeviceSource([key])).enroll(excluding: [], interaction: interaction)
        }
        #expect(interaction.pinRequests.isEmpty)
    }

    @Test("Three wrong PINs in a row ask the user to reinsert the key")
    func pinAuthBlocked() async throws {
        let key = SoftwareAuthenticator(.init(pin: "4321"))
        await #expect(throws: SecurityKeyError.pinAuthBlocked) {
            _ = try await authenticator(FakeDeviceSource([key])).enroll(
                excluding: [], interaction: ScriptedInteraction(pins: ["1111", "2222", "3333", "4321"])
            )
        }
    }

    @Test("Dismissing the PIN prompt cancels the operation")
    func pinPromptCancelled() async throws {
        let key = SoftwareAuthenticator(.init(pin: "4321"))
        await #expect(throws: CancellationError.self) {
            _ = try await authenticator(FakeDeviceSource([key])).enroll(excluding: [], interaction: ScriptedInteraction())
        }
    }

    @Test("A key that holds none of the enrolled credentials is refused")
    func notEnrolled() async throws {
        let enrolledKey = SoftwareAuthenticator()
        let enrollment = try await authenticator(FakeDeviceSource([enrolledKey])).enroll(
            excluding: [], interaction: ScriptedInteraction()
        )
        let strangerKey = SoftwareAuthenticator()
        await #expect(throws: SecurityKeyError.notEnrolledOnThisKey) {
            _ = try await authenticator(FakeDeviceSource([strangerKey])).authenticate(
                enrolled: [enrolled(enrollment)], interaction: ScriptedInteraction()
            )
        }
    }

    @Test("Enrolling the same key twice is caught")
    func alreadyEnrolled() async throws {
        let key = SoftwareAuthenticator()
        let source = FakeDeviceSource([key])
        let first = try await authenticator(source).enroll(excluding: [], interaction: ScriptedInteraction())
        await #expect(throws: SecurityKeyError.alreadyEnrolled) {
            _ = try await authenticator(source).enroll(excluding: [first.credentialId], interaction: ScriptedInteraction())
        }
        #expect(key.credentialCount == 1)
    }

    @Test("A key already enrolled is recognised when its credential is past the first list the key accepts")
    func alreadyEnrolledPastTheListLimit() async throws {
        let key = SoftwareAuthenticator(.init(maxCredentialCountInList: 1))
        let source = FakeDeviceSource([key])
        let elsewhere = Data(repeating: 1, count: 48)
        let first = try await authenticator(source).enroll(excluding: [elsewhere], interaction: ScriptedInteraction())
        #expect(key.credentialCount == 1)

        await #expect(throws: SecurityKeyError.alreadyEnrolled) {
            _ = try await authenticator(source).enroll(
                excluding: [elsewhere, first.credentialId], interaction: ScriptedInteraction()
            )
        }
        #expect(key.credentialCount == 1)
    }

    @Test("With a PIN set, a key enrolled among many others is recognised without asking for the PIN")
    func alreadyEnrolledAmongManyWithPIN() async throws {
        let key = SoftwareAuthenticator(.init(pin: "4321", maxCredentialCountInList: 2))
        let source = FakeDeviceSource([key])
        let first = try await authenticator(source).enroll(excluding: [], interaction: ScriptedInteraction(pins: ["4321"]))
        let others = (2...6).map { Data(repeating: UInt8($0), count: 48) }
        let interaction = ScriptedInteraction(pins: ["4321"])

        await #expect(throws: SecurityKeyError.alreadyEnrolled) {
            _ = try await authenticator(source).enroll(
                excluding: Array(others.prefix(3)) + [first.credentialId] + others.suffix(2),
                interaction: interaction
            )
        }
        #expect(key.credentialCount == 1)
        #expect(interaction.pinRequests.isEmpty)
        #expect(key.commands.filter { $0 == 0x01 }.count == 1) // only the first enrolment's
    }

    @Test("Every enrolled credential is checked, in lists the key accepts, before a new one is made")
    func everyCredentialIsCheckedInBatches() async throws {
        let key = SoftwareAuthenticator(.init(maxCredentialCountInList: 2))
        let elsewhere = (1...5).map { Data(repeating: UInt8($0), count: 48) }
        let interaction = ScriptedInteraction()
        let enrollment = try await authenticator(FakeDeviceSource([key])).enroll(
            excluding: elsewhere, interaction: interaction
        )
        #expect(key.credentialCount == 1)
        #expect(enrollment.signCount == 2) // makeCredential, then the confirming assertion
        // Pre-flights need no touch: the user touches twice, as always.
        #expect(key.preflights == [Array(elsewhere[0..<2]), Array(elsewhere[2..<4]), [elsewhere[4]]])
        #expect(key.excludeLists.allSatisfy { $0.count <= 2 })
    }

    @Test(
        "A key reporting an invalid credential list size still enrols and excludes every credential",
        arguments: [CBOR.int(-1), .int(Int.min), .unsigned(0)]
    )
    func invalidListSize(reported: CBOR) async throws {
        let key = SoftwareAuthenticator(.init(reportedMaxCredentialCountInList: reported))
        let source = FakeDeviceSource([key])
        let elsewhere = Data(repeating: 1, count: 48)
        let first = try await authenticator(source).enroll(excluding: [elsewhere], interaction: ScriptedInteraction())
        await #expect(throws: SecurityKeyError.alreadyEnrolled) {
            _ = try await authenticator(source).enroll(
                excluding: [elsewhere, first.credentialId], interaction: ScriptedInteraction()
            )
        }
        #expect(key.credentialCount == 1)
        let result = try await authenticator(source).authenticate(
            enrolled: [enrolled(first)], interaction: ScriptedInteraction()
        )
        #expect(result.credentialId == first.credentialId)
    }

    @Test("A PIN retry count outside its range is refused before the PIN is asked for", arguments: [-1, 256])
    func invalidPINRetries(retries: Int) async throws {
        let key = SoftwareAuthenticator(.init(pin: "4321", pinRetries: retries))
        let interaction = ScriptedInteraction(pins: ["4321"])
        await #expect(throws: SecurityKeyError.deviceError("unexpected response")) {
            _ = try await authenticator(FakeDeviceSource([key])).enroll(excluding: [], interaction: interaction)
        }
        #expect(interaction.pinRequests.isEmpty)
        #expect(key.credentialCount == 0)
    }

    @Test("With two keys attached, the one the user touches is used and the other is cancelled")
    func multipleKeys() async throws {
        let idle = SoftwareAuthenticator(.init(touchedForSelection: false), channel: 0x0A0A_0A0A)
        let touched = SoftwareAuthenticator(channel: 0x0B0B_0B0B)
        let source = FakeDeviceSource([idle, touched])
        let interaction = ScriptedInteraction()
        let enrollment = try await authenticator(source).enroll(excluding: [], interaction: interaction)
        #expect(interaction.statuses.contains(.choosingKey(count: 2)))
        #expect(touched.credentialCount == 1)
        #expect(idle.credentialCount == 0)
        #expect(idle.device.hostMessages.contains { $0.command == CTAPHID.Command.cancel.rawValue })
        #expect(enrollment.credentialId.count == 48)
    }

    @Test("Two CTAP 2.0 keys are told apart with the zero-length pinUvAuthParam touch")
    func multipleLegacyKeys() async throws {
        let first = SoftwareAuthenticator(.init(ctap21: false, pinProtocols: [1]), channel: 0x0A0A_0A0A)
        let second = SoftwareAuthenticator(.init(ctap21: false, pinProtocols: [1]), channel: 0x0B0B_0B0B)
        let source = FakeDeviceSource([first, second])
        _ = try await authenticator(source).enroll(excluding: [], interaction: ScriptedInteraction())
        #expect(first.credentialCount + second.credentialCount == 1)
    }

    @Test("Without a key the wait ends with noKeyFound")
    func noKey() async throws {
        let interaction = ScriptedInteraction()
        await #expect(throws: SecurityKeyError.noKeyFound) {
            _ = try await authenticator(FakeDeviceSource([]), keyWait: .milliseconds(300))
                .authenticate(enrolled: [], interaction: interaction)
        }
        #expect(interaction.statuses.first == .waitingForKey)
    }

    @Test("A key inserted while waiting is picked up")
    func keyInsertedLater() async throws {
        let key = SoftwareAuthenticator()
        let source = FakeDeviceSource([])
        Task {
            try await Task.sleep(for: .milliseconds(300))
            source.attach(key)
        }
        _ = try await authenticator(source).enroll(excluding: [], interaction: ScriptedInteraction())
        #expect(key.credentialCount == 1)
    }

    @Test("A declined touch is reported as such")
    func declined() async throws {
        let key = SoftwareAuthenticator(.init(declinesUserPresence: true))
        await #expect(throws: SecurityKeyError.userDeclined) {
            _ = try await authenticator(FakeDeviceSource([key])).enroll(excluding: [], interaction: ScriptedInteraction())
        }
    }

    @Test("A counter that goes backwards fails verification")
    func clonedKey() async throws {
        let key = SoftwareAuthenticator()
        let source = FakeDeviceSource([key])
        let enrollment = try await authenticator(source).enroll(excluding: [], interaction: ScriptedInteraction())
        key.resetCounter(to: 0)
        await #expect(throws: SecurityKeyError.verificationFailed(.counterDidNotAdvance(stored: 2, received: 1))) {
            _ = try await authenticator(source).authenticate(enrolled: [enrolled(enrollment)], interaction: ScriptedInteraction())
        }
    }

    @Test("More enrolled credentials than the key accepts in one list are sent in batches")
    func allowListBatches() async throws {
        let key = SoftwareAuthenticator(.init(maxCredentialCountInList: 1))
        let source = FakeDeviceSource([key])
        let enrollment = try await authenticator(source).enroll(excluding: [], interaction: ScriptedInteraction())
        let other = EnrolledCredential(
            credentialId: Data(repeating: 1, count: 48), publicKey: enrollment.publicKey,
            signCount: 0, requiresUserVerification: false
        )
        let result = try await authenticator(source).authenticate(
            enrolled: [other, other, enrolled(enrollment)], interaction: ScriptedInteraction()
        )
        #expect(result.credentialId == enrollment.credentialId)
    }

    @Test("A key with built-in user verification gets a UV token instead of a PIN")
    func builtInUV() async throws {
        let key = SoftwareAuthenticator(.init(builtInUV: true))
        let interaction = ScriptedInteraction()
        let enrollment = try await authenticator(FakeDeviceSource([key])).enroll(excluding: [], interaction: interaction)
        #expect(enrollment.requiresUserVerification)
        #expect(interaction.pinRequests.isEmpty)
        #expect(key.pinSubcommands.filter { $0 == 0x06 }.count == 2)
    }
}
