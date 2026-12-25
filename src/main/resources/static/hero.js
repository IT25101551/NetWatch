async function showStatus() {
    const s = await (await fetch("/api/status")).json();
    const [name, color] = s.high ? ["High alert", "#ff7b6b"] : s.open ? ["Keep watch", "#f2b134"] : ["All calm", "#5fd39a"];
    document.documentElement.style.setProperty("--mood", color);
    document.getElementById("level").textContent = name;
    document.getElementById("summary").textContent = `${s.open} open alerts, ${s.high} of them high severity.`;
    document.getElementById("radar").replaceChildren(...Array.from({ length: Math.min(s.open, 12) }, (_, i) => {
        const dot = document.createElement("i");
        dot.style.left = `${50 + 32 * Math.cos(i * 2.4)}%`;
        dot.style.top = `${50 + 32 * Math.sin(i * 2.4)}%`;
        return dot;
    }));
}
showStatus();
setInterval(showStatus, 5000);