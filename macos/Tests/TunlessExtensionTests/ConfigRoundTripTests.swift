import XCTest
@testable import TunlessExtension

final class ConfigRoundTripTests: XCTestCase {
    /// The launcher encodes its configuration and the provider decodes it as
    /// ProviderConfiguration. A key that does not survive that hop silently
    /// leaves the provider on its previous rules.
    func testIncludeProcessesSurvivesTheWireFormat() throws {
        let json = """
        {"upstreamHost":"127.0.0.1","upstreamPort":7897,"dnsHost":"1.1.1.1","dnsPort":53,
         "includeProcesses":["/usr/bin/curl"],
         "excludeProcesses":["verge-mihomo","io.github.clash-verge-rev.*"],
         "captureBoundFlows":true,
         "expectUDPRelay":true}
        """
        let decoded = try JSONDecoder().decode(ProviderConfiguration.self, from: Data(json.utf8))
        XCTAssertEqual(decoded.includeProcesses, ["/usr/bin/curl"])
		XCTAssertEqual(decoded.captureBoundFlows, true)
        let validated = try decoded.validated()
        XCTAssertEqual(validated.includeProcesses, ["/usr/bin/curl"])
        XCTAssertFalse(validated.captures(
            host: "203.0.113.9", port: 443, signingIdentifier: "a.out",
            executablePath: "/Users/x/.queqiao/bin/queqiaod"),
            "an unlisted process must not be captured when an include list is set")
        XCTAssertTrue(validated.captures(
            host: "203.0.113.9", port: 443, signingIdentifier: "com.apple.curl",
            executablePath: "/usr/bin/curl"))
    }

	func testInterfaceBoundFlowsAreAnExplicitOptOutByDefault() throws {
		let decoded = try JSONDecoder().decode(
			ProviderConfiguration.self,
			from: Data(#"{"upstreamHost":"127.0.0.1","upstreamPort":7897}"#.utf8))

		XCTAssertNil(decoded.captureBoundFlows, "old saved configurations omit the new key")
		XCTAssertTrue(decoded.bypassesInterfaceBoundFlow(isBound: true, port: 443))
		XCTAssertFalse(decoded.bypassesInterfaceBoundFlow(isBound: false, port: 443))
		XCTAssertTrue(
			decoded.bypassesInterfaceBoundFlow(isBound: true, port: 53),
			"without a DNS override a bound resolver flow keeps the ordinary contract")
	}

	func testStrictModeCapturesInterfaceBoundFlows() {
		let configuration = ProviderConfiguration(
			upstreamHost: "127.0.0.1",
			upstreamPort: 7897,
			captureBoundFlows: true)

		XCTAssertFalse(configuration.bypassesInterfaceBoundFlow(isBound: true, port: 443))
		XCTAssertFalse(configuration.bypassesInterfaceBoundFlow(isBound: true, port: 53))
	}

	/// Issue #88. mDNSResponder scopes every unicast query to the interface of
	/// the resolver configuration it came from, so a `getaddrinfo` lookup
	/// arrives as a port-53 flow with `isBound` set. Honoring that bit left the
	/// override unable to see system-resolver queries at all.
	func testTheDNSOverrideClaimsInterfaceBoundResolverFlows() throws {
		let configuration = try ProviderConfiguration(
			upstreamHost: "127.0.0.1",
			upstreamPort: 1080,
			dnsHost: "127.0.0.1",
			dnsPort: 53).validated()

		XCTAssertNil(configuration.captureBoundFlows)
		XCTAssertFalse(
			configuration.bypassesInterfaceBoundFlow(isBound: true, port: 53),
			"a system-resolver query bound to en0 must reach the DNS override")
		XCTAssertTrue(
			configuration.captures(
				host: "223.5.5.5", port: 53,
				signingIdentifier: "com.apple.dscacheutil", isDatagram: true),
			"the flow from the issue is otherwise eligible")
		XCTAssertTrue(
			configuration.bypassesInterfaceBoundFlow(isBound: true, port: 443),
			"a bound transport socket on any other port still goes direct")
		XCTAssertFalse(configuration.bypassesInterfaceBoundFlow(isBound: false, port: 53))
	}

	/// The exemption is not a way around process selection: an excluded
	/// upstream's own bound resolver traffic is still declined before the bound
	/// bit is consulted, which is what keeps it out of its own datapath.
	func testAnExcludedUpstreamsBoundResolverFlowIsStillDeclined() throws {
		let configuration = try ProviderConfiguration(
			upstreamHost: "127.0.0.1",
			upstreamPort: 7897,
			dnsHost: "127.0.0.1",
			dnsPort: 53,
			excludeProcesses: ["verge-mihomo"]).validated()

		XCTAssertFalse(configuration.captures(
			host: "223.5.5.5", port: 53, signingIdentifier: "a.out",
			executablePath: "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo",
			isDatagram: true))
	}
}
