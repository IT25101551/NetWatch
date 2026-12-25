# NetWatch (Java)

1. Unzip. In IntelliJ IDEA choose File > Open and select the `netwatch-java` folder.
2. Set the project SDK to JDK 17 or newer and let Maven download the dependencies.
3. Run `NetWatchApplication`, then open http://127.0.0.1:8080

Log in with `admin` / `ChangeThisPassword` (change it in `application.properties`).

Data is kept in memory, so it resets when you restart. Sample data loads by default.

## Live capture (optional)
1. Windows: install Npcap. Linux/macOS: install libpcap if missing.
2. Set `netwatch.capture-ip` in `application.properties` to this computer's IPv4 address.
3. Run IntelliJ as Administrator (or with capture permission on Linux/macOS).

Only monitor devices and networks you have permission to monitor.
