#!/bin/bash
set -eu
cd "$(dirname "$0")"

unset NETBRIDGE_LIVE_TOKEN NETBRIDGE_LIVE_URL
mkdir -p build
common=(-swift-version 5 Sources/Models.swift Sources/IPv6.swift Sources/Interfaces.swift)
swiftc "${common[@]}" -parse-as-library Sources/CommandRunner.swift Sources/PublicIPv6Routes.swift Sources/HelperMain.swift -o build/helper-tests
build/helper-tests --self-test
swiftc "${common[@]}" Sources/CommandRunner.swift Sources/ShadowDNS.swift Sources/DDNS.swift DDNSTests/main.swift -o build/ddns-tests
build/ddns-tests
swiftc "${common[@]}" Sources/SSHImporter.swift ImporterTests/main.swift -o build/import-tests
build/import-tests
swiftc "${common[@]}" Sources/SSHImporter.swift Sources/NetbridgeSync.swift SSHSyncTests/main.swift -o build/ssh-sync-tests
build/ssh-sync-tests
swiftc "${common[@]}" Sources/SocketClient.swift Sources/CommandRunner.swift Sources/WeChatDiscovery.swift Tests/main.swift -o build/discovery-tests
build/discovery-tests
swiftc "${common[@]}" -parse-as-library Sources/{SSHImporter,NetbridgeSync,SocketClient,CommandRunner,WeChatDiscovery,ShadowDNS,DDNS,AppModel,SSHSyncModel}.swift SSHSyncTests/RefreshTests.swift -framework AppKit -framework Security -o build/refresh-tests
build/refresh-tests
swiftc -D RELAY_LOOPBACK_TEST "${common[@]}" Sources/CommandRunner.swift Sources/Relay.swift RelayTests/main.swift -o build/relay-tests
python3 RelayTests/roundtrip.py build/relay-tests
