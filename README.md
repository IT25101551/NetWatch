# NetWatch

A network intrusion detection dashboard built with Java and Spring Boot. It applies simple rules to network traffic and raises alerts for suspicious activity.

![NetWatch dashboard](dashboard.png)

## Features
- Login page with an animated radar design
- Alerts for port scans, repeated remote access attempts and traffic spikes
- Alert statuses (New, Investigating, Resolved) saved in an H2 database
- Alert search, summary cards, traffic chart and busiest IP addresses
- CSV report download
- Sample data by default, with optional live capture using Pcap4J

## Tech stack
Java 17, Spring Boot, Spring Security, H2, HTML, CSS, JavaScript, Chart.js

## Run it
1. Clone the repository and open the folder containing `pom.xml` in IntelliJ IDEA.
2. Create a file named `local.properties` next to `pom.xml`:
   ```
   spring.security.user.password=choose-your-own-password
   ```
3. Run `NetWatchApplication` with that folder as the working directory.
4. Open http://127.0.0.1:8080 and log in as `admin`.

## Live capture (optional)
Install Npcap (Windows) or libpcap, set `netwatch.capture-ip` in `local.properties`, and run with the required permissions. Only monitor networks you have permission to monitor.

## Limitations
This is a learning project. It detects but does not block attacks, traffic history is lost on restart, and an alert does not prove an attack.

## Run it
1. Clone the repository and open the folder containing `pom.xml` in IntelliJ IDEA.
2. Create a file named `local.properties` next to `pom.xml`:
   ```
   spring.security.user.password=choose-an-admin-password
   netwatch.viewer.password=choose-a-user-password
   ```
3. Run `NetWatchApplication` with that folder as the working directory.
4. Open http://127.0.0.1:8080 and log in as `admin` or `user`.

The admin sees full monitoring details. The user sees a summary and a safety checklist.