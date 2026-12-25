package netwatch;

import java.net.InetAddress;
import java.util.Random;
import org.pcap4j.core.*;
import org.pcap4j.core.PcapNetworkInterface.PromiscuousMode;
import org.pcap4j.packet.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;

/** Loads sample data, or captures live traffic if netwatch.capture-ip is set. */
@Component
public class TrafficSource implements CommandLineRunner {
    private final Monitor monitor;
    private final String captureIp;

    public TrafficSource(Monitor monitor, @Value("${netwatch.capture-ip:}") String captureIp) {
        this.monitor = monitor;
        this.captureIp = captureIp.trim();
    }

    @Override
    public void run(String... args) throws Exception {
        if (captureIp.isEmpty()) loadSample();
        else capture();
    }

    private void add(double age, String src, String dst, int port, long bytes, boolean syn) {
        monitor.add(new Monitor.Connection(Monitor.now() - age, src, dst, port, "TCP", bytes, syn));
    }

    private void loadSample() {
        Random r = new Random();
        for (int i = 0; i < 600; i++)
            add(r.nextInt(1800), "192.168.1." + (2 + r.nextInt(11)), "203.0.113." + (1 + r.nextInt(30)),
                    r.nextBoolean() ? 443 : 80, 100 + r.nextInt(9000), true);
        for (int port = 20; port < 45; port++)
            add(r.nextInt(30), "198.51.100.23", "192.168.1.5", port, 60, true);
        for (int i = 0; i < 30; i++)
            add(r.nextInt(30), "198.51.100.77", "192.168.1.8", 22, 90, true);
        add(5, "192.168.1.9", "203.0.113.200", 443, 8_000_000, false);
        monitor.detect();
    }

    private void capture() throws Exception {
        PcapNetworkInterface device = Pcaps.getDevByAddress(InetAddress.getByName(captureIp));
        if (device == null) throw new IllegalStateException("No network adapter has IP " + captureIp);
        PcapHandle handle = device.openLive(65536, PromiscuousMode.PROMISCUOUS, 10);
        Thread thread = new Thread(() -> {
            try {
                handle.loop(-1, (PacketListener) this::handle);
            } catch (Exception e) {
                System.err.println("Capture stopped: " + e.getMessage());
            }
        });
        thread.setDaemon(true);
        thread.start();
    }

    private void handle(Packet packet) {
        IpV4Packet ip = packet.get(IpV4Packet.class);
        if (ip == null) return;
        String src = ip.getHeader().getSrcAddr().getHostAddress();
        String dst = ip.getHeader().getDstAddr().getHostAddress();
        TcpPacket tcp = packet.get(TcpPacket.class);
        UdpPacket udp = packet.get(UdpPacket.class);
        if (tcp != null)
            add(0, src, dst, tcp.getHeader().getDstPort().valueAsInt(), packet.length(),
                    tcp.getHeader().getSyn() && !tcp.getHeader().getAck());
        else if (udp != null)
            monitor.add(new Monitor.Connection(Monitor.now(), src, dst,
                    udp.getHeader().getDstPort().valueAsInt(), "UDP", packet.length(), false));
    }
}
