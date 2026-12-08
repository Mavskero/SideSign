//
//  SideSignTests.swift
//  SideSignTests
//
//  Created by Magesh K on 30/08/26.
//  Copyright © 2026 SideSign. All rights reserved.
//

import Foundation
import Testing
@testable import SideSign
import CodeSignKit
import GSACryptoKit

@Suite("SideSign Core Tests")
struct SideSignTests {

    @Test
    func deviceInitializationAndFiltering() throws {
        let device = Device(name: "My iPhone", identifier: "00008030-001234567890ABCD", type: .iPhone)
        #expect(device.name == "My iPhone")
        #expect(device.identifier == "00008030-001234567890ABCD")
        #expect(device.type == .iPhone)
    }

    @Test
    func certificateRequestCSRGeneration() throws {
        let request = try CertificateRequest(machineName: "TestMac")
        #expect(!request.csrData.isEmpty)
        #expect(!request.privateKey.isEmpty)
        #expect(request.machineName == "TestMac")
    }

    @Test
    func developerPortalSingleton() throws {
        let portal = DeveloperPortal.shared
        #expect(portal.baseURL == Constants.URLs.developerServicesBase)
        #expect(portal.servicesBaseURL == Constants.URLs.developerServicesV1Base)
    }

    @Test
    func archiveStoreRoundtrip() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let zipURL = tempDir.appendingPathComponent("test_store.zip")
        let writer = try Archive.Writer.create(at: zipURL)
        writer.setCompressLevel(0) // Store

        let testContent = "Hello from SideSign Archive Store!".data(using: .utf8)!
        try writer.writeFile(path: "test.txt", data: testContent, permissions: 0o644)
        try writer.writeFile(path: "bin/tool", data: testContent, permissions: 0o755)
        try writer.close()

        let reader = try Archive.Reader.open(at: zipURL)
        let entries = try reader.entries()
        #expect(entries.count == 2)

        let filenames = Set(entries.map(\.filename))
        #expect(filenames.contains("test.txt"))
        #expect(filenames.contains("bin/tool"))

        for entry in entries {
            if entry.filename == "bin/tool" {
                #expect(entry.posixPermissions == 0o755)
            } else if entry.filename == "test.txt" {
                #expect(entry.posixPermissions == 0o644)
            }
        }

        try reader.goToFirstFile()
        let readData = try reader.readCurrentFile()
        #expect(readData == testContent)
    }

    @Test
    func archiveDeflateRoundtrip() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let zipURL = tempDir.appendingPathComponent("test_deflate.zip")
        let writer = try Archive.Writer.create(at: zipURL)
        writer.setCompressLevel(1) // Deflate fastest

        let repeatedText = String(repeating: "SideStore high-performance libdeflate compression test ", count: 100)
        let testContent = repeatedText.data(using: .utf8)!
        try writer.writeFile(path: "compressed.txt", data: testContent, permissions: 0o644)
        try writer.close()

        let reader = try Archive.Reader.open(at: zipURL)
        let entries = try reader.entries()
        #expect(entries.count == 1)
        #expect(entries.first?.filename == "compressed.txt")
        #expect(entries.first?.compressionMethod == 8)

        try reader.goToFirstFile()
        let decompressed = try reader.readCurrentFile()
        #expect(decompressed == testContent)
    }

    private func makeProfile(
        name: String,
        appIdentifier: String,
        teamID: String = "ABC123DEF4",
        extraEntitlements: [String: Any] = [:]
    ) throws -> ProvisioningProfile {
        var entitlements: [String: Any] = [
            "application-identifier": appIdentifier,
            "com.apple.developer.team-identifier": teamID,
            "get-task-allow": true,
        ]
        for (key, value) in extraEntitlements {
            entitlements[key] = value
        }
        let plistDict: [String: Any] = [
            "Name": name,
            "UUID": UUID().uuidString,
            "TeamIdentifier": [teamID],
            "TeamName": "Test Team",
            "CreationDate": Date(),
            "ExpirationDate": Date().addingTimeInterval(365 * 24 * 3600),
            "Entitlements": entitlements,
        ]
        let xmlData = try PropertyListSerialization.data(fromPropertyList: plistDict, format: .xml, options: 0)
        // Real .mobileprovision files wrap the XML plist inside a CMS envelope (bytes before "<?xml").
        let cmsData = Data([0x30, 0x82, 0x00, 0x01]) + xmlData + Data([0x00, 0x00])
        return try ProvisioningProfile(data: cmsData)
    }

    @Test
    func wildcardProfileMatchingAndBundleIDResolution() throws {
        let fullWildcard = try makeProfile(name: "Wildcard", appIdentifier: "ABC123DEF4.*")
        let prefixWildcard = try makeProfile(name: "Google Wildcard", appIdentifier: "ABC123DEF4.com.google.*")
        let explicit = try makeProfile(name: "Explicit", appIdentifier: "ABC123DEF4.com.google.ios.youtube.ABC123DEF4")

        #expect(fullWildcard.isWildcard)
        #expect(fullWildcard.bundleIdentifier == "*")
        #expect(fullWildcard.matches(bundleIdentifier: "com.google.ios.youtube"))
        #expect(fullWildcard.matches(bundleIdentifier: "com.atebits.Tweetie2"))
        #expect(!fullWildcard.matches(bundleIdentifier: ""))
        #expect(fullWildcard.resolvedBundleIdentifier(for: "com.google.ios.youtube") == "com.google.ios.youtube")

        #expect(prefixWildcard.isWildcard)
        #expect(prefixWildcard.matches(bundleIdentifier: "com.google.ios.youtube"))
        #expect(!prefixWildcard.matches(bundleIdentifier: "com.google."))
        #expect(!prefixWildcard.matches(bundleIdentifier: "com.atebits.Tweetie2"))
        #expect(prefixWildcard.resolvedBundleIdentifier(for: "com.google.ios.youtube") == "com.google.ios.youtube")

        #expect(!explicit.isWildcard)
        #expect(explicit.matches(bundleIdentifier: "com.google.ios.youtube.ABC123DEF4"))
        #expect(!explicit.matches(bundleIdentifier: "com.google.ios.youtube"))
        #expect(explicit.resolvedBundleIdentifier(for: "com.google.ios.youtube") == "com.google.ios.youtube.ABC123DEF4")
    }

    @Test
    func wildcardProfileSelectionPrefersExactThenMostSpecificWildcard() throws {
        let fullWildcard = try makeProfile(name: "All", appIdentifier: "ABC123DEF4.*")
        let prefixWildcard = try makeProfile(name: "Google", appIdentifier: "ABC123DEF4.com.google.*")
        let exact = try makeProfile(name: "ExactYT", appIdentifier: "ABC123DEF4.com.google.ios.youtube")

        let pickedExact = AppBundleSigner.selectProfile(
            for: "com.google.ios.youtube",
            from: [fullWildcard, prefixWildcard, exact]
        )
        #expect(pickedExact?.name == "ExactYT")

        let pickedPrefix = AppBundleSigner.selectProfile(
            for: "com.google.ios.youtube.OpenInYTKACE",
            from: [fullWildcard, prefixWildcard, exact]
        )
        #expect(pickedPrefix?.name == "Google")

        let pickedFull = AppBundleSigner.selectProfile(
            for: "com.atebits.Tweetie2",
            from: [prefixWildcard, fullWildcard]
        )
        #expect(pickedFull?.name == "All")
    }

    @Test
    func wildcardEntitlementsMaterializeConcreteApplicationIdentifier() throws {
        let wildcard = try makeProfile(
            name: "Wildcard",
            appIdentifier: "PREFIX9999.*",
            teamID: "TEAM123456",
            extraEntitlements: [
                "keychain-access-groups": ["PREFIX9999.*"],
            ]
        )

        let appEntitlements: [String: any Sendable] = [
            "application-identifier": "EQHXZ8M8AV.com.google.ios.youtube",
            "keychain-access-groups": [
                "EQHXZ8M8AV.com.google.ios.youtube",
                "EQHXZ8M8AV.com.google.sso.shared",
            ],
            "com.apple.security.application-groups": ["group.com.google.common"],
            "aps-environment": "production",
        ]

        let resolved = try AppBundleSigner.filteredEntitlements(
            for: "com.google.ios.youtube",
            applicationEntitlements: appEntitlements,
            profile: wildcard
        )

        #expect(resolved["application-identifier"] as? String == "PREFIX9999.com.google.ios.youtube")
        #expect(resolved["com.apple.developer.team-identifier"] as? String == "TEAM123456")
        #expect(resolved["get-task-allow"] as? Bool == true)
        #expect(resolved["keychain-access-groups"] as? [String] == [
            "PREFIX9999.com.google.ios.youtube",
            "PREFIX9999.com.google.sso.shared",
        ])
        #expect(resolved["com.apple.security.application-groups"] == nil)
        #expect(resolved["aps-environment"] == nil)
    }

    @Test
    func prefixWildcardFiltersDisallowedKeychainGroups() throws {
        let prefixWildcard = try makeProfile(
            name: "GoogleOnly",
            appIdentifier: "TEAM123456.com.google.*",
            teamID: "TEAM123456",
            extraEntitlements: [
                "keychain-access-groups": ["TEAM123456.com.google.*"],
            ]
        )

        let resolved = try AppBundleSigner.filteredEntitlements(
            for: "com.google.ios.youtube",
            applicationEntitlements: [
                "keychain-access-groups": [
                    "OLDTEAM123.com.google.ios.youtube",
                    "OLDTEAM123.com.other.shared",
                ],
            ],
            profile: prefixWildcard
        )

        #expect(resolved["application-identifier"] as? String == "TEAM123456.com.google.ios.youtube")
        #expect(resolved["keychain-access-groups"] as? [String] == ["TEAM123456.com.google.ios.youtube"])
    }
}
