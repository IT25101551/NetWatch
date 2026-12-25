package netwatch;

import java.util.*;
import java.util.stream.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/** Keeps traffic in memory, saves alerts in the database and applies the detection rules. */
@Service
public class Monitor {
    public record Connection(double ts, String src, String dst, int port, String proto, long bytes, boolean syn) {}
    public record Alert(int id, double ts, String rule, String severity, String src, String dst,
                        String detail, String status) {}
    public record Point(long t, long bytes) {}
    public record Ip(String src, long total, long bytes, long ports) {}

    private final List<Connection> connections = new ArrayList<>();
    private final JdbcTemplate db;
    private double lastCheck;

    public Monitor(JdbcTemplate db) { this.db = db; }

    static double now() { return System.currentTimeMillis() / 1000.0; }

    public synchronized void add(Connection c) {
        connections.add(c);
        if (now() - lastCheck > 3) detect();
    }

    public synchronized void detect() {
        lastCheck = now();
        connections.removeIf(c -> c.ts() < lastCheck - 1800);
        Map<String, List<Connection>> pairs = connections.stream()
                .filter(c -> c.ts() > lastCheck - 60)
                .collect(Collectors.groupingBy(c -> c.src() + " " + c.dst()));

        pairs.values().forEach(list -> {
            Connection first = list.get(0);
            long ports = list.stream().filter(Connection::syn).map(Connection::port).distinct().count();
            long logins = list.stream()
                    .filter(c -> c.syn() && Set.of(22, 23, 3389).contains(c.port())).count();
            long bytes = list.stream().mapToLong(Connection::bytes).sum();

            if (ports >= 15) raise("Port scan", "High", first, ports + " different ports tried");
            if (logins >= 20) raise("Repeated login attempts", "High", first,
                    logins + " attempts on a remote access port");
            if (bytes >= 5_000_000) raise("Traffic spike", "Medium", first, bytes + " bytes in one minute");
        });
    }

    private void raise(String rule, String severity, Connection c, String detail) {
        Integer seen = db.queryForObject(
                "SELECT COUNT(*) FROM alerts WHERE rule_name=? AND src=? AND dst=? AND ts>?",
                Integer.class, rule, c.src(), c.dst(), now() - 600);
        if (seen == 0) db.update(
                "INSERT INTO alerts(ts,rule_name,severity,src,dst,detail,status) VALUES(?,?,?,?,?,?,'New')",
                now(), rule, severity, c.src(), c.dst(), detail);
    }

    public synchronized boolean setStatus(int id, String status) {
        return db.update("UPDATE alerts SET status=? WHERE id=?", status, id) == 1;
    }

    public synchronized List<Alert> alerts() {
        return db.query("SELECT * FROM alerts ORDER BY id DESC",
                (r, n) -> new Alert(r.getInt("id"), r.getDouble("ts"), r.getString("rule_name"),
                        r.getString("severity"), r.getString("src"), r.getString("dst"),
                        r.getString("detail"), r.getString("status")));
    }

    public synchronized Map<String, Object> summary() {
        List<Point> traffic = connections.stream()
                .collect(Collectors.groupingBy(c -> (long) (c.ts() / 60) * 60, TreeMap::new,
                        Collectors.summingLong(Connection::bytes)))
                .entrySet().stream().map(e -> new Point(e.getKey(), e.getValue())).toList();
        List<Connection> recent = connections.stream()
                .sorted(Comparator.comparingDouble(Connection::ts).reversed()).limit(20).toList();
        List<Ip> ips = connections.stream().collect(Collectors.groupingBy(Connection::src))
                .entrySet().stream()
                .map(e -> new Ip(e.getKey(), e.getValue().size(),
                        e.getValue().stream().mapToLong(Connection::bytes).sum(),
                        e.getValue().stream().map(Connection::port).distinct().count()))
                .sorted(Comparator.comparingLong(Ip::total).reversed()).limit(10).toList();
        return Map.of("traffic", traffic, "connections", recent, "alerts", alerts(), "ips", ips);
    }
}