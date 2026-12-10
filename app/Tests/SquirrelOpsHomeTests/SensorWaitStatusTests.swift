import Foundation
import Testing

@testable import SquirrelOpsHome

@Suite("Waiting for the sensor")
struct SensorWaitStatusTests {
    private let start = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("Usable and terminal states need no waiting panel")
    func noPanelWhenAnswered() {
        for state in [ConnectionState.connected, .syncing, .live, .authFailed, .incompatible] {
            #expect(SensorWaitStatus.make(state: state, waitStartedAt: start, now: start, isLocalSensor: true) == nil)
        }
    }

    @Test("The first attempt reads as connecting, not as a failure")
    func firstAttemptIsConnecting() {
        let status = SensorWaitStatus.make(state: .connecting, waitStartedAt: nil, now: start, isLocalSensor: true)
        #expect(status?.kind == .connecting)
        #expect(status?.elapsedSeconds == nil)
    }

    @Test("A sensor on this Mac that has not answered yet is starting, with elapsed time")
    func localSensorIsStarting() {
        let status = SensorWaitStatus.make(
            state: .connecting, waitStartedAt: start, now: start.addingTimeInterval(192), isLocalSensor: true)
        #expect(status?.kind == .localStarting)
        #expect(status?.elapsedSeconds == 192)
        #expect(status?.title == "The sensor is starting")
        #expect(status?.menuBarText == "Sensor Starting")
        #expect(status?.message(sensorName: "Home").contains("several minutes") == true)
    }

    @Test("After 20 minutes a sensor on this Mac is reported as not responding")
    func localSensorStopsBeingStarting() {
        let status = SensorWaitStatus.make(
            state: .disconnected, waitStartedAt: start, now: start.addingTimeInterval(20 * 60), isLocalSensor: true)
        #expect(status?.kind == .localNotResponding)
        #expect(status?.menuBarText == "Sensor Not Responding")
    }

    @Test("A sensor on another Mac is unreachable, named, with the retry interval")
    func remoteSensorIsUnreachable() {
        let status = SensorWaitStatus.make(
            state: .disconnected, waitStartedAt: start, now: start.addingTimeInterval(45), isLocalSensor: false)
        #expect(status?.kind == .remoteUnreachable)
        #expect(status?.menuBarText == "Sensor Disconnected")
        let message = status?.message(sensorName: "Office Sensor") ?? ""
        #expect(message.contains("Office Sensor") && message.contains("30 seconds"))
    }

    @Test("Copy has no dashes")
    func copyHasNoDashes() {
        let kinds: [SensorWaitStatus.Kind] = [.connecting, .localStarting, .localNotResponding, .remoteUnreachable]
        for kind in kinds {
            let status = SensorWaitStatus(kind: kind, elapsedSeconds: 0)
            let text = [status.title, status.menuBarText, status.message(sensorName: "Home")].joined()
            #expect(!text.contains("\u{2014}") && !text.contains("\u{2013}"))
        }
    }

    @Test("AppState records when waiting began and clears it once the sensor answers")
    @MainActor
    func appStateTracksTheWait() {
        let appState = AppState()
        let first = Date(timeIntervalSince1970: 1_800_000_000)
        var now = first
        appState.waitClock = { now }

        appState.connectionState = .connecting
        #expect(appState.sensorWaitStartedAt == nil)
        appState.connectionState = .disconnected
        #expect(appState.sensorWaitStartedAt == first)
        now = first.addingTimeInterval(30)
        appState.connectionState = .connecting
        appState.connectionState = .disconnected
        #expect(appState.sensorWaitStartedAt == first)
        appState.connectionState = .live
        #expect(appState.sensorWaitStartedAt == nil)
        appState.connectionState = .disconnected
        appState.connectionState = .authFailed
        #expect(appState.sensorWaitStartedAt == nil)
    }

    @Test("A sensor paired on loopback is local")
    func loopbackIsLocal() {
        #expect(SensorWaitStatus.isLocal(URL(string: "https://127.0.0.1:8443")!))
        #expect(SensorWaitStatus.isLocal(URL(string: "https://localhost:8443")!))
        #expect(!SensorWaitStatus.isLocal(URL(string: "https://192.0.2.10:8443")!))
    }
}
