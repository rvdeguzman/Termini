import Foundation
import NIOSSH
import XCTest
@testable import TerminiSSH

final class TerminiSSHKnownHostsTests: XCTestCase {
    private let ed25519PublicKey =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJfkNV4OS33ImTXvorZr72q4v5XhVEQKfvqsxOEJ/XaR test@example"
    private let ecdsaPublicKey =
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBIZS1APJofiPeoATC/VC4kKi7xRPdz934nSkFLTc0whYi3A8hEKHAOX9edgL1UWxRqRGQZq2wvvAIjAO9kCeiQA= test@example"

    func testEd25519FingerprintMatchesOpenSSH() throws {
        let knownKey = try makeKnownHostKey(from: ed25519PublicKey)

        XCTAssertEqual(knownKey.algorithm, "ssh-ed25519")
        XCTAssertEqual(knownKey.fingerprint, "SHA256:BFlAu0a4IRDePBZATpvzbeWrjzjd9h2/tKqd//EWd1Q")
    }

    func testTrustOnFirstUseStoresAndReusesHostFingerprint() throws {
        let store = makeStore()
        let key = try makeKnownHostKey(from: ed25519PublicKey)

        let firstResult = try store.validate(
            presentedKey: key,
            host: "example.com",
            port: 22,
            policy: .trustOnFirstUse,
            pinnedFingerprint: nil
        )
        let secondResult = try store.validate(
            presentedKey: key,
            host: "example.com",
            port: 22,
            policy: .trustOnFirstUse,
            pinnedFingerprint: nil
        )

        guard case .trustedNewHost(let trustedEntry) = firstResult else {
            return XCTFail("Expected TOFU to trust a new host on the first connection.")
        }
        guard case .matchedStoredHost(let matchedEntry) = secondResult else {
            return XCTFail("Expected TOFU to match the stored host on the second connection.")
        }

        XCTAssertEqual(trustedEntry.fingerprint, key.fingerprint)
        XCTAssertEqual(matchedEntry.fingerprint, key.fingerprint)
        XCTAssertEqual(store.entry(for: "example.com", port: 22)?.fingerprint, key.fingerprint)
    }

    func testRequireStoredHostKeyRejectsUnknownHosts() throws {
        let store = makeStore()
        let key = try makeKnownHostKey(from: ed25519PublicKey)

        XCTAssertThrowsError(
            try store.validate(
                presentedKey: key,
                host: "example.com",
                port: 22,
                policy: .requireStoredHostKey,
                pinnedFingerprint: nil
            )
        ) { error in
            XCTAssertEqual(
                error as? TerminiSSHHostKeyValidationError,
                .unknownHost(
                    host: "example.com",
                    port: 22,
                    fingerprint: "SHA256:BFlAu0a4IRDePBZATpvzbeWrjzjd9h2/tKqd//EWd1Q"
                )
            )
        }
    }

    func testChangedHostKeyIsRejectedAfterTrustOnFirstUse() throws {
        let store = makeStore()
        let trustedKey = try makeKnownHostKey(from: ed25519PublicKey)
        let changedKey = try makeKnownHostKey(from: ecdsaPublicKey)

        _ = try store.validate(
            presentedKey: trustedKey,
            host: "example.com",
            port: 22,
            policy: .trustOnFirstUse,
            pinnedFingerprint: nil
        )

        XCTAssertThrowsError(
            try store.validate(
                presentedKey: changedKey,
                host: "example.com",
                port: 22,
                policy: .trustOnFirstUse,
                pinnedFingerprint: nil
            )
        ) { error in
            XCTAssertEqual(
                error as? TerminiSSHHostKeyValidationError,
                .changedHostKey(
                    host: "example.com",
                    port: 22,
                    expected: trustedKey.fingerprint,
                    presented: changedKey.fingerprint
                )
            )
        }
    }

    func testPinnedFingerprintOverridesStoreLookup() throws {
        let store = makeStore()
        let key = try makeKnownHostKey(from: ed25519PublicKey)

        let result = try store.validate(
            presentedKey: key,
            host: "example.com",
            port: 22,
            policy: .requireStoredHostKey,
            pinnedFingerprint: "BFlAu0a4IRDePBZATpvzbeWrjzjd9h2/tKqd//EWd1Q"
        )

        XCTAssertEqual(result, .matchedPinnedFingerprint(key.fingerprint))
        XCTAssertNil(store.entry(for: "example.com", port: 22))
    }

    func testPinnedFingerprintRejectsUnexpectedHostKey() throws {
        let store = makeStore()
        let key = try makeKnownHostKey(from: ed25519PublicKey)

        XCTAssertThrowsError(
            try store.validate(
                presentedKey: key,
                host: "example.com",
                port: 22,
                policy: .acceptAny,
                pinnedFingerprint: "SHA256:5BPSYTUyN1Skyhu7TzjF8/t7ElACWtto8AhvcXV/2Ow"
            )
        ) { error in
            XCTAssertEqual(
                error as? TerminiSSHHostKeyValidationError,
                .fingerprintMismatch(
                    expected: "SHA256:5BPSYTUyN1Skyhu7TzjF8/t7ElACWtto8AhvcXV/2Ow",
                    presented: key.fingerprint
                )
            )
        }
    }

    func testImportedRawHostKeyAcceptsSameKey() throws {
        let defaults = UserDefaults.standard
        let storageKey = "Termini.SSHKnownHosts"
        let savedEntries = defaults.data(forKey: storageKey)
        defer {
            if let savedEntries {
                defaults.set(savedEntries, forKey: storageKey)
            } else {
                defaults.removeObject(forKey: storageKey)
            }
        }

        let host = "imported-\(UUID().uuidString).example"
        let trustedKey = try makeKnownHostKey(from: ed25519PublicKey)

        try TerminiSSHKnownHosts.importTrustedHostKey(
            rawRepresentation: try rawRepresentation(from: ed25519PublicKey),
            host: host,
            port: 2200
        )

        let result = try TerminiSSHKnownHostsStore.shared.validate(
            presentedKey: trustedKey,
            host: host.uppercased(),
            port: 2200,
            policy: .requireStoredHostKey,
            pinnedFingerprint: nil
        )

        XCTAssertEqual(
            result,
            .matchedStoredHost(TerminiSSHKnownHostsStore.shared.entry(for: host, port: 2200)!)
        )
    }

    func testImportedRawHostKeyRejectsChangedKey() throws {
        let store = makeStore()
        let trustedKey = try makeKnownHostKey(from: ed25519PublicKey)
        let changedKey = try makeKnownHostKey(from: ecdsaPublicKey)

        try store.importTrustedHostKey(
            trustedKey,
            host: "imported.example",
            port: 2200
        )

        XCTAssertThrowsError(
            try store.validate(
                presentedKey: changedKey,
                host: "imported.example",
                port: 2200,
                policy: .trustOnFirstUse,
                pinnedFingerprint: nil
            )
        ) { error in
            XCTAssertEqual(
                error as? TerminiSSHHostKeyValidationError,
                .changedHostKey(
                    host: "imported.example",
                    port: 2200,
                    expected: trustedKey.fingerprint,
                    presented: changedKey.fingerprint
                )
            )
        }
    }

    private func makeKnownHostKey(from openSSHPublicKey: String) throws -> TerminiKnownHostKey {
        try TerminiKnownHostKey(hostKey: NIOSSHPublicKey(openSSHPublicKey: openSSHPublicKey))
    }

    private func rawRepresentation(from openSSHPublicKey: String) throws -> Data {
        let components = openSSHPublicKey.split(separator: " ", maxSplits: 2)
        return try XCTUnwrap(Data(base64Encoded: String(components[1])))
    }

    private func makeStore() -> TerminiSSHKnownHostsStore {
        let suiteName = "TerminiTests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
        return TerminiSSHKnownHostsStore(
            userDefaults: defaults,
            storageKey: "known-hosts"
        )
    }
}
