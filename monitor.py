import csv
import platform
import re
import subprocess
import threading
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from datetime import datetime

import psutil

APP_TITLE = "Network Traffic Monitoring and Performance Analyzer"
PING_HOST = "8.8.8.8"
SAMPLE_MS = 1000
PING_INTERVAL_SECONDS = 3
GRAPH_POINTS = 60


def bytes_to_mbps(byte_count):
    return (byte_count * 8) / 1_000_000


def bytes_to_gb(byte_count):
    return byte_count / (1024 ** 3)


class NetworkMonitor:
    def __init__(self, root):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("900x650")
        self.root.minsize(760, 560)

        self.running = True
        self.last_time = time.monotonic()
        self.previous = psutil.net_io_counters(pernic=True)
        self.total_received = 0
        self.total_sent = 0
        self.rx_mbps = 0.0
        self.tx_mbps = 0.0

        self.latency = None
        self.ping_attempts = 0
        self.ping_successes = 0
        self.last_ping_time = 0.0
        self.ping_thread_active = False
        self.ping_lock = threading.Lock()

        self.rx_history = [0.0] * GRAPH_POINTS
        self.tx_history = [0.0] * GRAPH_POINTS
        self.csv_rows = []

        self.interface_names = list(self.previous.keys())
        self.interface_var = tk.StringVar(value="All interfaces")
        self.status_var = tk.StringVar(value="Monitoring is running")
        self.latency_var = tk.StringVar(value="Checking...")
        self.loss_var = tk.StringVar(value="Checking...")
        self.rx_var = tk.StringVar(value="0.00 Mbps")
        self.tx_var = tk.StringVar(value="0.00 Mbps")
        self.total_rx_var = tk.StringVar(value="0.000 GB")
        self.total_tx_var = tk.StringVar(value="0.000 GB")
        self.packet_var = tk.StringVar(value="Received: 0 | Sent: 0")

        self.build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.tick()

    def build_ui(self):
        outer = ttk.Frame(self.root, padding=14)
        outer.pack(fill="both", expand=True)

        ttk.Label(outer, text=APP_TITLE, font=("Segoe UI", 17, "bold")).pack(anchor="w")
        ttk.Label(
            outer,
            text="Live bandwidth, traffic counters, latency and packet-loss estimate",
            font=("Segoe UI", 10)
        ).pack(anchor="w", pady=(2, 12))

        top = ttk.Frame(outer)
        top.pack(fill="x", pady=(0, 10))
        ttk.Label(top, text="Network interface:").pack(side="left")
        choices = ["All interfaces"] + self.interface_names
        self.interface_box = ttk.Combobox(
            top, textvariable=self.interface_var, values=choices,
            state="readonly", width=35
        )
        self.interface_box.pack(side="left", padx=8)
        self.interface_box.bind("<<ComboboxSelected>>", self.reset_baseline)

        cards = ttk.Frame(outer)
        cards.pack(fill="x", pady=4)
        self.make_card(cards, "Download speed", self.rx_var, 0)
        self.make_card(cards, "Upload speed", self.tx_var, 1)
        self.make_card(cards, "Latency", self.latency_var, 2)
        self.make_card(cards, "Packet loss", self.loss_var, 3)

        totals = ttk.LabelFrame(outer, text="Traffic totals", padding=10)
        totals.pack(fill="x", pady=10)
        ttk.Label(totals, text="Downloaded:").grid(row=0, column=0, sticky="w")
        ttk.Label(totals, textvariable=self.total_rx_var, font=("Segoe UI", 10, "bold")).grid(row=0, column=1, sticky="w", padx=8)
        ttk.Label(totals, text="Uploaded:").grid(row=0, column=2, sticky="w", padx=(20, 0))
        ttk.Label(totals, textvariable=self.total_tx_var, font=("Segoe UI", 10, "bold")).grid(row=0, column=3, sticky="w", padx=8)
        ttk.Label(totals, textvariable=self.packet_var).grid(row=1, column=0, columnspan=4, sticky="w", pady=(8, 0))

        graph_frame = ttk.LabelFrame(outer, text="Live bandwidth graph (last 60 samples)", padding=8)
        graph_frame.pack(fill="both", expand=True, pady=4)
        self.graph = tk.Canvas(graph_frame, height=230, background="#101820", highlightthickness=0)
        self.graph.pack(fill="both", expand=True)
        ttk.Label(
            graph_frame,
            text="Download = blue line   |   Upload = orange line   |   Vertical scale: Mbps",
            foreground="gray"
        ).pack(anchor="w", pady=(4, 0))

        bottom = ttk.Frame(outer)
        bottom.pack(fill="x", pady=(10, 0))
        ttk.Label(bottom, textvariable=self.status_var).pack(side="left")
        ttk.Button(bottom, text="Export CSV", command=self.export_csv).pack(side="right", padx=5)
        ttk.Button(bottom, text="Stop", command=self.stop).pack(side="right")
        ttk.Button(bottom, text="Start", command=self.start).pack(side="right", padx=5)

    def make_card(self, parent, title, variable, column):
        card = ttk.LabelFrame(parent, text=title, padding=10)
        card.grid(row=0, column=column, sticky="nsew", padx=4)
        parent.columnconfigure(column, weight=1)
        ttk.Label(card, textvariable=variable, font=("Segoe UI", 13, "bold")).pack()

    def selected_counters(self):
        counters = psutil.net_io_counters(pernic=True)
        selected = self.interface_var.get()
        if selected == "All interfaces":
            values = list(counters.values())
        else:
            value = counters.get(selected)
            values = [value] if value else []
        if not values:
            return 0, 0, 0, 0, 0, 0

        return (
            sum(v.bytes_recv for v in values),
            sum(v.bytes_sent for v in values),
            sum(v.packets_recv for v in values),
            sum(v.packets_sent for v in values),
            sum(v.errin for v in values),
            sum(v.errout for v in values),
        )

    def reset_baseline(self, _event=None):
        self.previous = psutil.net_io_counters(pernic=True)
        self.last_time = time.monotonic()
        self.rx_history = [0.0] * GRAPH_POINTS
        self.tx_history = [0.0] * GRAPH_POINTS
        self.draw_graph()

    def start(self):
        self.running = True
        self.last_time = time.monotonic()
        self.previous = psutil.net_io_counters(pernic=True)
        self.status_var.set("Monitoring is running")
        self.tick()

    def stop(self):
        self.running = False
        self.status_var.set("Monitoring stopped")

    def ping_worker(self):
        try:
            if platform.system().lower() == "windows":
                command = ["ping", "-n", "1", "-w", "1200", PING_HOST]
            else:
                command = ["ping", "-c", "1", "-W", "2", PING_HOST]
            result = subprocess.run(
                command, capture_output=True, text=True, timeout=4,
                errors="ignore"
            )
            output = (result.stdout or "") + (result.stderr or "")
            match = re.search(r"time[=<]\s*([\d.]+)\s*ms", output, re.IGNORECASE)
            if match and result.returncode == 0:
                value = float(match.group(1))
                success = True
            elif re.search(r"time<1\s*ms", output, re.IGNORECASE):
                value = 0.5
                success = True
            else:
                value = None
                success = False
        except Exception:
            value = None
            success = False

        with self.ping_lock:
            self.latency = value
            self.ping_attempts += 1
            if success:
                self.ping_successes += 1
            self.ping_thread_active = False
            self.last_ping_time = time.monotonic()

    def tick(self):
        if self.running:
            now = time.monotonic()
            elapsed = max(now - self.last_time, 0.001)
            self.last_time = now

            received, sent, packets_recv, packets_sent, errin, errout = self.selected_counters()
            # The OS counters are cumulative. Difference from previous sample gives
            # bytes transferred during this interval.
            previous_totals = self.get_previous_totals()
            delta_recv = max(received - previous_totals[0], 0)
            delta_sent = max(sent - previous_totals[1], 0)

            # Save the current counters as the baseline for the next sample.
            self.previous = psutil.net_io_counters(pernic=True)

            self.rx_mbps = bytes_to_mbps(delta_recv / elapsed)
            self.tx_mbps = bytes_to_mbps(delta_sent / elapsed)
            self.total_received = received
            self.total_sent = sent

            self.rx_var.set(f"{self.rx_mbps:.2f} Mbps")
            self.tx_var.set(f"{self.tx_mbps:.2f} Mbps")
            self.total_rx_var.set(f"{bytes_to_gb(received):.3f} GB")
            self.total_tx_var.set(f"{bytes_to_gb(sent):.3f} GB")
            self.packet_var.set(
                f"Packets received: {packets_recv:,} | Packets sent: {packets_sent:,} "
                f"| Errors in/out: {errin}/{errout}"
            )

            self.rx_history.append(self.rx_mbps)
            self.tx_history.append(self.tx_mbps)
            self.rx_history = self.rx_history[-GRAPH_POINTS:]
            self.tx_history = self.tx_history[-GRAPH_POINTS:]

            with self.ping_lock:
                latency = self.latency
                attempts = self.ping_attempts
                successes = self.ping_successes
                if latency is None:
                    self.latency_var.set("No response")
                else:
                    self.latency_var.set(f"{latency:.1f} ms")
                loss = ((attempts - successes) / attempts * 100) if attempts else 0
                self.loss_var.set(f"{loss:.1f}% ({attempts - successes}/{attempts})")

            self.csv_rows.append([
                datetime.now().isoformat(timespec="seconds"),
                self.interface_var.get(),
                round(self.rx_mbps, 4),
                round(self.tx_mbps, 4),
                "" if latency is None else round(latency, 2),
                round(loss, 2),
                received, sent, packets_recv, packets_sent, errin, errout
            ])

            if now - self.last_ping_time >= PING_INTERVAL_SECONDS and not self.ping_thread_active:
                self.ping_thread_active = True
                threading.Thread(target=self.ping_worker, daemon=True).start()

            self.draw_graph()

        self.root.after(SAMPLE_MS, self.tick)

    def get_previous_totals(self):
        # Keep interface totals as a baseline. This also handles interface selection.
        current = psutil.net_io_counters(pernic=True)
        selected = self.interface_var.get()
        if selected == "All interfaces":
            return (
                sum(v.bytes_recv for v in self.previous.values()),
                sum(v.bytes_sent for v in self.previous.values())
            )
        v = self.previous.get(selected)
        if v:
            return v.bytes_recv, v.bytes_sent
        return 0, 0

    def draw_graph(self):
        canvas = self.graph
        canvas.delete("all")
        width = max(canvas.winfo_width(), 300)
        height = max(canvas.winfo_height(), 150)
        left, right, top, bottom = 48, 12, 12, 28
        plot_w = width - left - right
        plot_h = height - top - bottom

        max_value = max(self.rx_history + self.tx_history + [1.0])
        max_value = max_value * 1.15
        for i in range(5):
            y = top + plot_h * i / 4
            value = max_value * (1 - i / 4)
            canvas.create_line(left, y, width - right, y, fill="#293845")
            canvas.create_text(left - 8, y, text=f"{value:.1f}", fill="#b8c7d1", anchor="e", font=("Segoe UI", 8))

        def points(data):
            result = []
            count = len(data)
            for i, value in enumerate(data):
                x = left + (plot_w * i / max(count - 1, 1))
                y = top + plot_h * (1 - value / max_value)
                result.extend([x, y])
            return result

        if len(self.rx_history) > 1:
            canvas.create_line(*points(self.rx_history), fill="#36a3ff", width=2, smooth=True)
            canvas.create_line(*points(self.tx_history), fill="#ff9f43", width=2, smooth=True)
        canvas.create_text(left, height - 10, text="Older", fill="#b8c7d1", anchor="w", font=("Segoe UI", 8))
        canvas.create_text(width - right, height - 10, text="Now", fill="#b8c7d1", anchor="e", font=("Segoe UI", 8))

    def export_csv(self):
        if not self.csv_rows:
            messagebox.showinfo("Export CSV", "No monitoring samples yet.")
            return
        path = filedialog.asksaveasfilename(
            title="Save monitoring report",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")]
        )
        if not path:
            return
        headers = [
            "timestamp", "interface", "download_mbps", "upload_mbps",
            "latency_ms", "packet_loss_percent", "bytes_received",
            "bytes_sent", "packets_received", "packets_sent",
            "errors_in", "errors_out"
        ]
        try:
            with open(path, "w", newline="", encoding="utf-8") as file:
                writer = csv.writer(file)
                writer.writerow(headers)
                writer.writerows(self.csv_rows)
            messagebox.showinfo("Export CSV", f"Report saved:\n{path}")
        except OSError as exc:
            messagebox.showerror("Export CSV", str(exc))

    def close(self):
        self.running = False
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    app = NetworkMonitor(root)
    root.mainloop()
