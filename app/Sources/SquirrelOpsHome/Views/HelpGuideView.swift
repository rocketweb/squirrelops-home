import Observation
import SwiftUI

struct HelpGuideSection: Identifiable, Sendable {
    let id: String
    let title: String
    let symbol: String
    let summary: String
    let blocks: [HelpGuideBlock]
}

struct HelpGuideBlock: Sendable {
    let heading: String
    let body: String
    let bullets: [String]

    init(_ heading: String, _ body: String, bullets: [String] = []) {
        self.heading = heading
        self.body = body
        self.bullets = bullets
    }
}

enum HelpGuideContent {
    static let sections: [HelpGuideSection] = [
        .init(
            id: "getting-started",
            title: "Getting Started",
            symbol: "play.circle",
            summary: "Pair the Mac app with your SquirrelOps sensor and confirm monitoring.",
            blocks: [
                .init(
                    "Pair the app",
                    "Choose Build Local Sensor for the sensor installed by the SquirrelOps Home package. The signed app enrolls automatically and stores its private key in macOS Keychain. Choose Connect to Another Sensor for a sensor elsewhere on your trusted network, then select it and enter its one-time setup key."
                ),
                .init(
                    "Switch sensors",
                    "Open the sensor menu at the bottom of the dashboard sidebar. Choose Add Sensor to pair another sensor, or select a saved one to switch. This Mac identifies the local sensor. You can switch even if the current sensor is offline. The dashboard, menu bar and Mac notifications follow your selection. Other sensors keep monitoring. The app remembers your last selection and checks each sensor’s own app lock."
                ),
                .init(
                    "Recover with the packaged Mac setup key",
                    "Normal local setup does not need a setup key. If automatic enrollment cannot finish, choose Use Setup Key. Open Terminal and run:\n\nsudo -u _squirrelops /Library/SquirrelOps/sensor/python/bin/python3 -m squirrelops_home_sensor --config /Library/SquirrelOps/sensor/config.yaml --show-pairing-code\n\nmacOS asks for an administrator password. The 20-character key expires after 10 minutes or after it is used. If it expired, run sudo launchctl kickstart -k system/com.squirrelops.sensor, then retrieve it again."
                ),
                .init(
                    "Confirm monitoring",
                    "A green Monitoring Active status means the app has a live authenticated connection. After an upgrade, Build Local Sensor keeps checking the local sensor for up to 20 minutes while persisted decoys are restored. It shows exact elapsed time and connects automatically when the sensor is ready. Automatic behavioral-baseline collection is not active in this version.",
                    bullets: [
                        "Open the menu bar squirrel at any time to see connection and unread-alert status.",
                        "If the sensor is disconnected, open the dashboard for the specific repair message.",
                        "Resource Profile controls how much scanning and analysis the sensor performs.",
                    ]
                ),
                .init(
                    "Use the Help menu",
                    "Choose SquirrelOps Home Help to open the guide. Every guide section also appears directly in the Help menu, so you can jump to a topic without navigating the sidebar first."
                ),
            ]
        ),
        .init(
            id: "dashboard",
            title: "Dashboard",
            symbol: "rectangle.3.group",
            summary: "Read network health, device totals, alert counts, and learning status.",
            blocks: [
                .init(
                    "Use the overview",
                    "The Dashboard summarizes the current sensor state. Select a card or use the sidebar to move into Devices, Alerts, Decoys, Scouts, or Settings."
                ),
                .init(
                    "Status cards and prompts",
                    "Some cards appear only when they have something to report.",
                    bullets: [
                        "Check what Router Guard pinned lists network identities the sensor pinned on first use. It stays until you confirm them in Settings.",
                        "Internet Exposure lists every port your router reports forwarding from the internet, the device behind each one, and whether you marked it Expected.",
                        "Detection shows when the sensor last proved that a decoy connection still becomes an alert, with Run self-test and, on a Mac other than the sensor's, Test from this Mac.",
                        "A banner names any alert method that has been failing for ten minutes.",
                    ]
                ),
                .init(
                    "Menu bar access",
                    "Choose Open Dashboard from the menu bar icon. If the dashboard already exists, SquirrelOps restores it, brings it in front of other apps, and gives it keyboard focus."
                ),
            ]
        ),
        .init(
            id: "devices",
            title: "Devices and Trust",
            symbol: "desktopcomputer",
            summary: "Identify devices and decide which network identities belong.",
            blocks: [
                .init(
                    "Review discovered devices",
                    "Use names, vendor data, IP and MAC addresses, open services, and fingerprint history together. Hostnames can be incomplete or reused, so do not trust a device from its name alone."
                ),
                .init(
                    "Set trust deliberately",
                    "Approve devices you recognize, reject identities that should not be present, and leave uncertain devices Unknown while investigating.",
                    bullets: [
                        "A device that is not approved raises a Medium New Device alert, and an uncertain fingerprint match raises Device Needs Verification. Approving a device stops both for it, but does not dismiss an alert already raised.",
                        "A MAC address change raises a High alert whatever the device's trust status.",
                        "Custom names help preserve your reasoning.",
                        "Offline means not recently observed; it does not delete the device history.",
                    ]
                ),
                .init(
                    "New services on approved devices",
                    "Once you approve a device, the sensor learns what it offers over at least three scans spread across 24 hours. After that, a service that was not in that set and is seen in two scans in a row raises a New Service on Known Device alert, one per device. Remote shell, remote desktop, file, and database services are High; web admin pages and other ports are Medium.",
                    bullets: [
                        "If a firmware update or your own change explains the service, open the alert and click Expected. The device's current ports become its normal set, and a service that appears later alerts again.",
                        "Closed ports and changed banners are recorded in the device's Port History card without an alert.",
                        "Once MySQL is found open on a device, its port is rechecked weekly, so a change there can take up to a week to be noticed.",
                    ]
                ),
            ]
        ),
        .init(
            id: "alerts-notifications",
            title: "Alerts and Notifications",
            symbol: "bell.badge",
            summary: "Review detections in the app and receive native macOS notifications.",
            blocks: [
                .init(
                    "Understand alert states",
                    "Unread alerts appear in the menu bar and Alerts view. Opening an alert shows its evidence and available response actions. Clearing an alert marks the represented event as reviewed; clearing history permanently removes stored alert and incident history."
                ),
                .init(
                    "macOS notifications",
                    "In Settings, select Alerts, enable macOS Notifications and choose a minimum severity. The first time, macOS asks for permission. New qualifying alerts appear as standard Notification Center banners with sound, even while the dashboard is behind other windows.",
                    bullets: [
                        "Click a SquirrelOps notification to open the Alerts view.",
                        "Silence for 1 Hour suppresses menu-bar escalation, critical dialogs, and macOS notifications.",
                        "If banners do not appear, check System Settings → Notifications → SquirrelOps Home.",
                    ]
                ),
                .init(
                    "Critical alert dialog",
                    "Critical and high alerts can also appear inside the dashboard. Review opens the full alert list without marking the batch read; Clear marks the displayed batch read."
                ),
                .init(
                    "Understand repeated decoy trips",
                    "Repeated connections from one source update one active alert instead of opening a dialog for every socket. The alert shows the total and the count for each service. Open its detail sheet for the recent connection timeline. Clear acknowledges that alert; a later connection then creates a new active alert."
                ),
                .init(
                    "Delivery retries",
                    "Alerts for Slack, the Automation Webhook, Home Assistant Events, and push wait in a queue on the sensor until the method accepts them, including across a sensor restart. A failing method backs off from 30 seconds to 15 minutes, then sends what waited, oldest first.",
                    bullets: [
                        "An alert that cannot be delivered within 24 hours is given up. Each method holds at most 500 waiting alerts and drops the oldest, lowest-severity ones first, Critical last.",
                        "Either case, or a method failing for 30 minutes, raises a Medium Alert Delivery Failed alert through your other methods, never the failing one. It resolves when the method delivers again.",
                        "When more than five alerts are due for Slack at once, they arrive as one summary message. The webhook and Home Assistant get every event.",
                        "Each alert's detail view has a Delivery card showing whether each method delivered it, is retrying, or gave up.",
                        "Turning a method off discards what was waiting for it.",
                    ]
                ),
            ]
        ),
        .init(
            id: "router-guard",
            title: "Router Guard",
            symbol: "wifi.router",
            summary: "Watch the router, DHCP, DNS, and IPv6 routers for changes you did not make.",
            blocks: [
                .init(
                    "What it watches",
                    "Pretending to be the router, the DHCP server, the DNS resolver, or an IPv6 router puts a device in the path of everything else without touching a decoy. The sensor pins your router's IP and MAC address, the DHCP servers, the DNS resolvers, and the IPv6 routers, then compares every scan with those pins.",
                    bullets: [
                        "The router answering from a new MAC address, several devices answering for it at once, or the default gateway moving is a Critical Router Impersonation alert.",
                        "A rogue DHCP server, a changed DNS resolver, or a new IPv6 router is High, and Critical when a resolver change arrives within 15 minutes of a new DHCP server or IPv6 router from the same MAC address.",
                        "A check that fails or cannot be read is unknown. It never raises an alert and never clears one.",
                    ]
                ),
                .init(
                    "Confirm the first pins",
                    "Trust on first use cannot tell whether the router was already being impersonated when the sensor started. Until you confirm what it pinned, the Dashboard shows Check what Router Guard pinned. Choose Review in Settings, check each value against the router's label or admin page, and click Confirm. If you do not recognize a value, do not confirm it."
                ),
                .init(
                    "This was me",
                    "If you replaced your router, changed its DNS settings, or turned on IPv6, open the alert, click This was me, and confirm. The sensor pins what it sees now, records which paired Mac accepted it, and resolves the alert. It refuses if the network changed again since the alert was shown, or while several devices answer for the gateway; disconnect the one you do not recognize, and the alert resolves once only your router answers."
                ),
                .init(
                    "Limits",
                    "Router Guard only observes. It never blocks a device or changes router settings. Do not wire its alerts to an automatic block: after you replace your router, the new router is the device the alert names.",
                    bullets: [
                        "On macOS it reads the sensor host's own ARP cache, so an ARP spoof aimed only at another device is not visible.",
                        "On macOS the DHCP check sees only the server that granted the sensor host's current lease.",
                    ]
                ),
            ]
        ),
        .init(
            id: "internet-exposure",
            title: "Internet Exposure",
            symbol: "globe",
            summary: "See which ports your router forwards from the internet, and to which devices.",
            blocks: [
                .init(
                    "What it reads",
                    "Every 30 minutes the sensor asks your router which ports it forwards from the internet and names the device behind each one. The first read is one review alert listing everything already forwarded. After that, new forwards alert grouped by service. The Dashboard's Internet Exposure card lists every forward. The audit runs on every profile, Lite included."
                ),
                .init(
                    "Severity",
                    "Each forward is rated by what it reaches.",
                    bullets: [
                        "High: a TCP forward to a remote shell, remote desktop, file, database, or camera stream service; a forward to a device that is not approved or not in inventory; and any forward that reaches the sensor or a decoy.",
                        "Medium: any other forward.",
                        "Low: the router accepts UPnP port forwards at all, or it answers NAT-PMP or PCP.",
                    ]
                ),
                .init(
                    "Expected",
                    "If you set up a forward on purpose, open its alert and click Expected next to it. Expected covers that device, protocol, and internal port, so a renewed lease or a new external port does not alert again. A forward that reaches the sensor or a decoy cannot be marked Expected. The alert resolves when every forward in it is Expected or gone."
                ),
                .init(
                    "Read only",
                    "The audit never adds or removes a forward and never asks for your public IP address. It talks only to the router address the privileged helper verified, and asks nothing while Router Guard has not pinned that router or has an open Router Impersonation alert. The text a device gave the router appears in the app as Router note and is never sent to Slack, push, or webhooks."
                ),
                .init(
                    "What it cannot tell you",
                    "The audit reports what the router says; it is not an outside scan. NAT-PMP and PCP cannot be listed, so a clean audit on a router that answers them is not proof that nothing is exposed. Forwards set by hand appear only on routers that include them in the UPnP list."
                ),
            ]
        ),
        namePoisoningTripwire,
        .init(
            id: "decoys",
            title: "Decoys",
            symbol: "shield.lefthalf.filled",
            summary: "Deploy believable local services and investigate unexpected connections.",
            blocks: [
                .init(
                    "Choose a decoy",
                    "Classic host listeners emulate selected HTTP routes: a file directory, a dev-server page, or Home Assistant login and error responses. Mimics replay observed service samples on a shared virtual IP. Studio Build Mac provides real SSH and SMB in a disposable Linux guest with macOS-shaped content; its model and MCP APIs return synthetic results. Use names that resemble your environment without copying real credentials or sensitive production data."
                ),
                .init(
                    "Understand the counts",
                    "Active decoy deployments are fake hosts plus host listeners. Service decoys are the individual ports nested inside fake hosts, so they are shown separately and are not added to the deployment total. Lite supports no fake hosts, Standard supports up to 5, and Full supports up to 10; eligible discovered services determine how many can actually deploy."
                ),
                .init(
                    "Hostnames",
                    "Mimic hostnames may be a bare name, end in .local, or end in .localdomain. The app stores the hostname you enter and applies it to every service belonging to that virtual host."
                ),
                .init(
                    "Respond to a trip",
                    "Unexpected decoy activity raises an alert, but operator tests and legitimate scanners can also trigger it. Automatic printer discovery is retained without an intrusion alert. Check the source IP, time, repeated interactions, recognized credentials, and related device history before isolating a device. SSH and SMB relays record connections, not login success or file operations."
                ),
                .init(
                    "Honey names",
                    "The Dev Server decoy's bait names a host that exists nowhere on your network. A device that looks that name up raises a High Bait Followed alert, because whoever fetched the bait is now acting on it. The alert shows the name, the file it was planted in, and, when the same address fetched the file earlier, how long the device took to use it.",
                    bullets: [
                        "The sensor only listens. It sees lookups made over multicast DNS on its own subnet, not lookups sent to a DNS server or made from another subnet or VLAN.",
                        "Honey names exist only while a Dev Server decoy is deployed. There is no setting; they replace the older DNS canaries.",
                        "Lookups from devices marked as trusted scanners are recorded without an alert.",
                    ]
                ),
                .init(
                    "Health checks",
                    "Classic listeners are checked every 30 minutes, and one that stopped answering is restarted. After three failed restarts within five minutes it is marked Degraded and retried every 30 minutes. Click Restart on its card to try sooner."
                ),
            ]
        ),
        .init(
            id: "detection-self-test",
            title: "Detection Self-Test",
            symbol: "checkmark.shield",
            summary: "Prove that each active decoy still turns a connection into an alert.",
            blocks: [
                .init(
                    "What it checks",
                    "A decoy that listens but cannot raise an alert is worse than none. A few minutes after the sensor starts and then daily, the sensor proves for each active decoy the listener, the recorded evidence, and the alert it would raise. A failure raises a High Detection Self-Test alert naming the decoy and stage, and so does 48 hours without a passing run. The alert resolves on the next passing run.",
                    bullets: [
                        "The Dashboard's Detection line turns amber when the last pass is more than 36 hours old, and red when the last run failed.",
                        "Each decoy card shows when it was last verified or the stage where it failed.",
                        "A test connection is recognized only after the decoy has answered it, so the decoy cannot tell it from any other client. It never becomes an alert, a notification, or a connection count.",
                        "On the Studio Build Mac the self-test covers the AI API listeners, not SSH and SMB logins.",
                    ]
                ),
                .init(
                    "Run self-test",
                    "Run self-test on the Dashboard runs the checks now and also sends one labelled test message to each enabled alert method. On the Automation Webhook and Home Assistant Events its event type is alert.test, so an automation keyed on alert.new never acts on it. A test message is sent once and not retried; a method that refuses it is reported as failing."
                ),
                .init(
                    "Test from this Mac",
                    "A test from the sensor itself does not cross the path a device on your network takes. When the app runs on a different Mac than the sensor, Test from this Mac connects across the network to one fake host chosen at random by the sensor and proves the path an intruder would take. Coverage builds up over several clicks: the Detection card lists each fake host as Network path verified or Network path not verified yet. Without fake hosts, the classic decoys stand in."
                ),
                .init(
                    "Network path not verified",
                    "On the Mac that runs the sensor, Test from this Mac is not shown, because a test from that Mac cannot cross the network path. The card reads Local path verified; network path not verified once the local self-test passes, or Network path not verified while it has not. To verify the network path, click Test from this Mac in the app on another paired Mac."
                ),
            ]
        ),
        .init(
            id: "scouts",
            title: "Squirrel Scouts",
            symbol: "binoculars",
            summary: "Probe discovered LAN services and create grouped fake hosts.",
            blocks: [
                .init(
                    "Deploy and monitor",
                    "On Standard or Full, use Run Scout to refresh HTTP samples, TLS metadata, and protocol banners from discovered devices. Fill Capacity creates one fake host per eligible source, up to the profile ceiling. Services copied from the same source share a virtual IP and hostname. Scouts runs inside the sensor; there is no remote scout enrollment or agent deployment."
                ),
                .init(
                    "Troubleshoot",
                    "Check the selected LAN, profile, collected service profiles, privileged-helper availability, and free virtual addresses. Reserve the virtual-IP pool outside DHCP. If every eligible source already has a fake host, Fill Capacity can return zero."
                ),
            ]
        ),
        .init(
            id: "home-assistant",
            title: "Home Assistant",
            symbol: "house",
            summary: "Connect SquirrelOps to a Home Assistant instance you control.",
            blocks: [
                .init(
                    "Connect",
                    "Create a long-lived access token in the Home Assistant profile, enter the full Home Assistant URL, paste the token, enable the integration, save, and run Test Connection.",
                    bullets: [
                        "Use the URL reachable from the sensor, not necessarily the URL reachable only from this Mac.",
                        "Include http:// or https:// and the port when it is not the default.",
                        "A successful test reports the number of visible Home Assistant devices.",
                    ]
                ),
                .init(
                    "If connection fails",
                    "Verify the token is current, the sensor can route to the URL, DNS resolves from the sensor, and TLS certificates are valid. For a local self-signed deployment, prefer a trusted local CA rather than disabling verification."
                ),
                .init(
                    "Home Assistant Events",
                    "Turn on the Home Assistant Events alert method to fire a squirrelops_alert event in Home Assistant for each alert, over the same connection. Nothing is sent until the integration is enabled with a URL and token. The event always includes the source MAC address and device ID, because it stays on your LAN. Self-test messages carry the event type alert.test, so automations keyed on alert.new ignore them."
                ),
            ]
        ),
        .init(
            id: "llm",
            title: "Optional AI Device Classification and Decoy Naming",
            symbol: "brain",
            summary: "Identify otherwise unknown devices and make some new fake-host names fit your network.",
            blocks: [
                .init(
                    "What AI does",
                    "Local signatures always run first. If they cannot identify a newly discovered device, the configured model may suggest its manufacturer, device type, model, and confidence. The sensor saves the accepted classification. AI does not analyze alerts, inspect packet contents, choose deployment targets, or take autonomous action."
                ),
                .init(
                    "How decoy naming works",
                    "New fake hosts normally use simple home and business names such as files, media, office, backup, printer, and automation. SquirrelOps avoids generic numbered or hexadecimal suffixes unless several real hostnames show that your network uses host identifiers. When AI is enabled, it reviews a bounded sample of existing hostnames and may suggest names for part of a new decoy batch. Every suggestion is validated locally, cannot collide with a real hostname, and never renames an existing decoy."
                ),
                .init(
                    "Choose a provider",
                    "None uses only deterministic local classification and naming. LM Studio and Ollama can run on this Mac or your private network. OpenRouter and Fireworks.ai require an API key. Custom supports another OpenAI-compatible endpoint. AI failures fall back locally and do not interrupt monitoring or decoy deployment."
                ),
                .init(
                    "Data sent to the provider",
                    "Device classification can send the MAC vendor prefix, sanitized DNS and mDNS names, open port numbers, detected service names, mDNS service types, and available UPnP metadata. DHCP option codes are supported if supplied, but this scanner does not collect them. It does not send fingerprint hashes, connection destinations, device IP addresses, full MAC addresses, packet contents, alert history, or credentials. Decoy naming sends a bounded, sanitized hostname sample. With a cloud provider, review its retention terms before enabling these features."
                ),
            ]
        ),
        .init(
            id: "settings",
            title: "Settings",
            symbol: "gearshape",
            summary: "Control resources, alerts, integrations, appearance, the app lock, and updates.",
            blocks: [
                .init(
                    "General",
                    "Choose a light or dark appearance, follow the system setting, set up App lock, or check for software updates."
                ),
                .init(
                    "Sensor",
                    "Check the sensor address, uptime and versions here. Lite minimizes resource use, Standard balances coverage and load, and Full enables the broadest supported analysis. Apply a profile only when the sensor has enough CPU and memory."
                ),
                .init(
                    "Alerts",
                    "Configure macOS notifications, menu bar alerts, Slack, the Automation Webhook, and Home Assistant Events independently. Minimum Severity limits each method.",
                    bullets: [
                        "Slack posts alert summaries to a channel through an incoming webhook. Enabling Include Device Identifiers sends MAC addresses and device IDs outside your network. With it off, no MAC address appears in a Slack message and the summary carries no IP address; each reads [hidden].",
                        "Automation Webhook posts one JSON event per alert to an endpoint you run. Set a Signing Secret and each request carries a signature your receiver verifies. Use it to connect a router or controller that can block a device: the sensor reports, your automation acts.",
                        "Home Assistant Events fires the same event in Home Assistant through the Home Assistant integration.",
                    ]
                ),
                .init(
                    "Integrations",
                    "Connect Home Assistant here, then choose which events to send under Alerts. With Standard or Full selected under Sensor, you can also configure an AI provider."
                ),
                .init(
                    "Protection",
                    "Set device matching and credential filenames here. Router Guard lists what the sensor accepts as your router, DHCP server, DNS resolvers, and IPv6 routers. A value pinned on first use has a Confirm button. Check it against your router's label or admin page before confirming."
                ),
                .init(
                    "Updates",
                    "The Home distribution, macOS app, and sensor have independent versions. Select Sensor in Settings to see all three. Compatibility uses the sensor API protocol rather than requiring matching version numbers. Check for Updates compares the installed Home distribution with the latest home-v release. Verify downloaded packages and release attestations before installation."
                ),
            ]
        ),
        .init(
            id: "app-lock",
            title: "App Lock",
            symbol: "lock",
            summary: "Require Touch ID or a security key to open the app on this Mac.",
            blocks: [
                .init(
                    "Set it up",
                    "In Settings, select General. Under App lock, click Set Up next to Touch ID, or click Add Security Key, name the key, and touch it when asked. Then turn on Lock SquirrelOps Home on this Mac.",
                    bullets: [
                        "Any FIDO2 security key connected by USB works. NFC, Bluetooth, and older U2F-only keys do not.",
                        "Set a PIN on your key. A key with no PIN and no fingerprint reader unlocks the app with a touch alone.",
                        "There is no password fallback, so enroll more than one method if you can, such as Touch ID and a key, or two keys.",
                    ]
                ),
                .init(
                    "Unlock the app",
                    "If you set up only Touch ID or only security keys, the prompt opens automatically when the lock screen comes forward. If you use both, choose a method. Canceling leaves the app locked. Use the button on the lock screen to try again."
                ),
                .init(
                    "When it locks",
                    "At every launch, when the Mac sleeps, when the screen locks, and when you switch to another user or the login window. A display that sleeps without locking the screen does not lock the app, and there is no idle timer."
                ),
                .init(
                    "What is hidden while locked",
                    "Only this app on this Mac is hidden. It stays connected to the sensor, and Slack, webhooks, Home Assistant, and other paired Macs receive what they did before.",
                    bullets: [
                        "The window shows only the lock screen.",
                        "The menu bar shows a lock, and its menu offers only Unlock.",
                        "Notifications say only that an alert arrived. Detailed notifications already in Notification Center are withdrawn.",
                        "The High and Critical alert prompt is replaced by the same notice on the lock screen.",
                    ]
                ),
                .init(
                    "Reset This Mac",
                    "If you lose your key or Touch ID stops working, choose Reset This Mac on the lock screen. It removes the selected pairing and its lock settings. The app opens the previous sensor or returns to setup if no pairings remain. To add a remote sensor again, use its setup key. Nothing on the sensor is lost.",
                    bullets: [
                        "The lock settings are signed with this Mac's pairing key. If they are deleted or edited, the app does not open unlocked and does not connect to the sensor. Reset This Mac, pair again, and set the lock up again.",
                    ]
                ),
                .init(
                    "Limits",
                    "The lock is a privacy screen against someone at your unlocked Mac. It does not protect against someone who knows this Mac's login password or has an administrator account. On the Mac that runs the sensor, someone at the unlocked Mac can reset the app and pair again without a setup key."
                ),
            ]
        ),
        .init(
            id: "troubleshooting",
            title: "Troubleshooting",
            symbol: "wrench.and.screwdriver",
            summary: "Work from connection state and exact error messages.",
            blocks: [
                .init(
                    "Sensor disconnected",
                    "Confirm the sensor is running, the Mac is on the correct network, and firewalls allow the sensor connection. The sensor listens only on its Mac's LAN address and on that Mac itself, not over a VPN or tailnet. After an update the sensor can take several minutes to start; if the sensor on this Mac has not answered after 20 minutes, see The Sensor Will Not Start After an Upgrade in the user guide. If Authentication Failed appears, use Repair Pairing and verify the new pairing code rather than bypassing certificate checks."
                ),
                .init(
                    "Dashboard or menu issues",
                    "Open Dashboard restores an existing window. If the menu bar icon is absent, relaunch SquirrelOps Home and check that the app is running in Activity Monitor."
                ),
                .init(
                    "Notifications missing",
                    "Confirm macOS Notifications is enabled in SquirrelOps Settings, the alert meets the selected severity, alerts are not silenced, and macOS Focus or Notification settings are not suppressing banners. While the app is locked, notifications say only that an alert arrived."
                ),
                .init(
                    "Alerts not reaching Slack or a webhook",
                    "Open the alert and check its Delivery card to see whether the method delivered it, is retrying, or gave up. A method that keeps failing raises Alert Delivery Failed through your other methods. Run self-test on the Dashboard sends one labelled test message to each enabled method."
                ),
                .init(
                    "Get useful diagnostics",
                    "Record the installed app version, sensor version, exact timestamp, affected IP or alert ID, and the full visible error. Do not share API keys, pairing credentials, certificates, or Home Assistant tokens."
                ),
            ]
        ),
        .init(
            id: "privacy-security",
            title: "Privacy and Security",
            symbol: "lock.shield",
            summary: "Understand what remains local and what can leave your network.",
            blocks: [
                .init(
                    "Local-first operation",
                    "Core discovery, device history, decoys, and deterministic classification run on systems you control. Pairing uses authenticated encrypted connections and macOS Keychain storage."
                ),
                .init(
                    "Explicit external services",
                    "Slack, the Automation Webhook, cloud or custom remote AI, manually configured APNs relay delivery, and requested GitHub update checks can send data outside your network. The Automation Webhook includes the source MAC address and device ID unless you turn off Include Device Identifiers for it. AI naming can include a sanitized hostname sample. Home Assistant enrichment and Home Assistant Events are restricted to validated private-LAN destinations. Configure optional services only with endpoints you trust."
                ),
                .init(
                    "App lock stays on this Mac",
                    "The app lock's settings stay in this Mac's Keychain, signed with the pairing key. Nothing about the lock is sent to the sensor or anywhere else."
                ),
                .init(
                    "Safe response",
                    "Treat alerts as evidence to investigate, not proof of compromise. Preserve logs before making destructive changes and avoid blocking infrastructure until you understand the effect."
                ),
            ]
        ),
        .init(
            id: "updates-verification",
            title: "Updates and Verification",
            symbol: "checkmark.seal",
            summary: "Verify the package, release record, and publisher before upgrading.",
            blocks: [
                .init(
                    "Verify a release",
                    "Download only from the official SquirrelOps release. Compare the package SHA-256 with the published release metadata and website, verify the GitHub artifact attestation, and confirm the Developer ID signature and notarization."
                ),
                .init(
                    "Homebrew",
                    "A Homebrew Cask install should resolve to the same release URL and SHA-256 as the verified package. If those values differ, stop and investigate before installing."
                ),
            ]
        ),
    ]

    // The opt-in name-poisoning tripwire. Every mention of it in the guide lives in this one
    // section, so withholding it means deleting this constant, its line in `sections`, and its
    // test in DesktopExperienceTests.
    static let namePoisoningTripwire = HelpGuideSection(
        id: "name-poisoning",
        title: "Name-Poisoning Tripwire",
        symbol: "exclamationmark.bubble",
        summary: "Opt in to catch a device that answers name lookups meant for other devices.",
        blocks: [
            .init(
                "What it catches",
                "A device that answers name lookups meant for other devices can capture their connections and the credentials that come with them. It is a common first step on a home network, and it never touches a decoy."
            ),
            .init(
                "Turn it on",
                "Detect name poisoning, under Settings > Protection > Tripwires, is off by default because it adds a small amount of network traffic from the sensor. Turning it on needs no sensor restart, but the first check can be hours later.",
                bullets: [
                    "The sensor confirms a finding before it alerts, so an alert can take a day or more to appear after a device starts answering.",
                ]
            ),
            .init(
                "The alert",
                "A device caught answering raises a Critical Name Poisoning alert naming the device, or its address when it is not in your inventory, and the addresses it gave. Devices marked as trusted scanners still raise it. The alert and every outbound message leave out the names the sensor looked up."
            ),
            .init(
                "Limits",
                "It cannot catch a device that only listens, or one that answers only particular names or particular devices. Devices on another subnet or VLAN, and a DNS server that gives false answers, are not covered."
            ),
        ]
    )
}

@MainActor
@Observable
final class HelpGuideNavigation {
    var selection = HelpGuideContent.sections.first?.id

    func select(_ sectionID: String) {
        guard HelpGuideContent.sections.contains(where: { $0.id == sectionID }) else {
            return
        }
        selection = sectionID
    }
}

struct HelpGuideView: View {
    @Bindable var navigation: HelpGuideNavigation

    var body: some View {
        NavigationSplitView {
            List(HelpGuideContent.sections, selection: $navigation.selection) { section in
                Label(section.title, systemImage: section.symbol)
                    .tag(section.id)
            }
            .navigationTitle("SquirrelOps Help")
            .navigationSplitViewColumnWidth(min: 210, ideal: 240)
        } detail: {
            if let section = selectedSection {
                ScrollView {
                    VStack(alignment: .leading, spacing: 24) {
                        Label(section.title, systemImage: section.symbol)
                            .font(.largeTitle.bold())
                        Text(section.summary)
                            .font(.title3)
                            .foregroundStyle(.secondary)

                        ForEach(Array(section.blocks.enumerated()), id: \.offset) { _, block in
                            VStack(alignment: .leading, spacing: 8) {
                                Text(block.heading)
                                    .font(.title2.bold())
                                Text(block.body)
                                    .textSelection(.enabled)
                                ForEach(block.bullets, id: \.self) { bullet in
                                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                                        Text("•")
                                        Text(bullet)
                                            .textSelection(.enabled)
                                    }
                                }
                            }
                        }
                    }
                    .frame(maxWidth: 720, alignment: .leading)
                    .padding(32)
                }
            }
        }
    }

    private var selectedSection: HelpGuideSection? {
        HelpGuideContent.sections.first(where: { $0.id == navigation.selection })
            ?? HelpGuideContent.sections.first
    }
}

struct SquirrelOpsHelpCommands: Commands {
    @Environment(\.openWindow) private var openWindow
    let navigation: HelpGuideNavigation

    static let sectionIDs = HelpGuideContent.sections.map(\.id)

    var body: some Commands {
        CommandGroup(replacing: .help) {
            Button("SquirrelOps Home Help") {
                WindowActivationController.present(.help) {
                    openWindow(id: AppWindow.help.rawValue)
                }
            }
            .keyboardShortcut("?", modifiers: .command)

            Divider()

            ForEach(HelpGuideContent.sections) { section in
                Button(section.title) {
                    navigation.select(section.id)
                    WindowActivationController.present(.help) {
                        openWindow(id: AppWindow.help.rawValue)
                    }
                }
            }
        }
    }
}
