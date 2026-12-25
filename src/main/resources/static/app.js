const clock = ts => new Date(ts * 1000).toLocaleTimeString();
const csrf = () => fetch("/csrf").then(r => r.json());
let chart;

function table(id, headings, data) {
  const el = document.getElementById(id);
  el.replaceChildren();
  const head = el.insertRow();
  headings.forEach(h => head.appendChild(document.createElement("th")).textContent = h);
  data.forEach(cells => {
    const row = el.insertRow();
    cells.forEach(c => {
      const td = row.insertCell();
      if (c instanceof Node) td.appendChild(c);
      else td.textContent = c;
    });
  });
}

function statusPicker(alert) {
  const select = document.createElement("select");
  ["New", "Investigating", "Resolved"].forEach(s => select.add(new Option(s, s)));
  select.value = alert.status;
  select.onchange = async () => {
    const t = await csrf();
    await fetch(`/api/alerts/${alert.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", [t.headerName]: t.token },
      body: JSON.stringify({ status: select.value })
    });
    select.blur();
    refresh();
  };
  return select;
}

function severity(level) {
  const span = document.createElement("span");
  span.className = span.textContent = level;
  return span;
}

function card([label, value]) {
  const div = document.createElement("div");
  const number = document.createElement("strong");
  number.textContent = value;
  div.append(number, label);
  return div;
}

async function refresh() {
  if (document.activeElement.tagName === "SELECT") return;
  const d = await (await fetch("/api/summary")).json();
  const open = d.alerts.filter(a => a.status !== "Resolved");
  document.getElementById("cards").replaceChildren(...[
    ["Open alerts", open.length],
    ["High severity", open.filter(a => a.severity === "High").length],
    ["Busy IPs shown", d.ips.length]
  ].map(card));

  const term = document.getElementById("search").value.toLowerCase();
  const found = d.alerts.filter(a => `${a.src} ${a.dst} ${a.rule}`.toLowerCase().includes(term));

  table("alerts", ["Time", "Severity", "Rule", "Source", "Target", "Detail", "Status"],
      found.map(a => [clock(a.ts), severity(a.severity), a.rule, a.src, a.dst, a.detail, statusPicker(a)]));
  table("ips", ["Source IP", "Records", "KB", "Ports used"],
      d.ips.map(i => [i.src, i.total, Math.round(i.bytes / 1024), i.ports]));
  table("connections", ["Time", "Source", "Destination", "Port", "Protocol", "Bytes"],
      d.connections.map(c => [clock(c.ts), c.src, c.dst, c.port, c.proto, c.bytes]));

  if (!window.Chart) return;
  const data = {
    labels: d.traffic.map(p => clock(p.t)),
    datasets: [{ label: "KB", data: d.traffic.map(p => p.bytes / 1024), borderColor: "#f2b134" }]
  };
  if (chart) { chart.data = data; chart.update("none"); }
  else chart = new Chart(document.getElementById("chart"), { type: "line", data });
}

document.getElementById("search").oninput = refresh;

csrf().then(t => {
  const input = document.createElement("input");
  input.type = "hidden";
  input.name = t.parameterName;
  input.value = t.token;
  document.getElementById("logout").append(input);
});

refresh();
setInterval(refresh, 5000);