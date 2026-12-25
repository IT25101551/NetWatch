package netwatch;

import java.util.Map;
import org.springframework.web.bind.annotation.*;

/** Safe summary for every signed-in person: counts only, no IP addresses. */
@RestController
public class StatusController {
    private final Monitor monitor;

    public StatusController(Monitor monitor) { this.monitor = monitor; }

    @GetMapping("/api/status")
    public Map<String, Long> status() {
        var open = monitor.alerts().stream().filter(a -> !a.status().equals("Resolved")).toList();
        return Map.of("open", (long) open.size(),
                "high", open.stream().filter(a -> a.severity().equals("High")).count());
    }
}
