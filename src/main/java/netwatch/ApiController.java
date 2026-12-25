package netwatch;

import java.time.Instant;
import java.util.*;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
public class ApiController {
    private final Monitor monitor;

    public ApiController(Monitor monitor) { this.monitor = monitor; }

    @GetMapping("/csrf")
    public org.springframework.security.web.csrf.CsrfToken csrf(
            org.springframework.security.web.csrf.CsrfToken token) {
        return token;
    }

    @GetMapping("/api/summary")
    public Map<String, Object> summary() { return monitor.summary(); }

    @PatchMapping("/api/alerts/{id}")
    public ResponseEntity<Void> update(@PathVariable("id") int id, @RequestBody Map<String, String> body) {
        String status = body.get("status");
        if (status == null || !List.of("New", "Investigating", "Resolved").contains(status))
            return ResponseEntity.badRequest().build();
        return monitor.setStatus(id, status)
                ? ResponseEntity.ok().build() : ResponseEntity.notFound().build();
    }

    @GetMapping("/report.csv")
    public ResponseEntity<String> report() {
        StringBuilder csv = new StringBuilder("time,rule,severity,source,destination,detail,status\n");
        for (Monitor.Alert a : monitor.alerts())
            csv.append(String.join(",", Instant.ofEpochSecond((long) a.ts()).toString(), a.rule(),
                    a.severity(), a.src(), a.dst(), a.detail(), a.status())).append('\n');
        return ResponseEntity.ok()
                .header("Content-Type", "text/csv")
                .header("Content-Disposition", "attachment; filename=netwatch-report.csv")
                .body(csv.toString());
    }
}
