#!/usr/bin/env python3
"""
EarnApp Proxy Checker Desktop v1.1
- Python 3.9+; standard library only (tkinter is included with most Python builds).
- Checks proxy connectivity and obtains the proxy exit IP via api.ipify.org.
- Optional EarnApp IP lookup endpoint; if the endpoint is unavailable or its
  response cannot be interpreted, the EarnApp status is UNKNOWN.
- Proxy credentials are masked in the UI and CSV exports.
- No proxy list or credentials are uploaded to any private/third-party service.
"""
from __future__ import annotations

import csv
import json
import queue
import re
import socket
import zipfile
import xml.etree.ElementTree as ET
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from tkinter import (
    Tk, Toplevel, StringVar, IntVar, BooleanVar, END, filedialog, messagebox,
)
from tkinter import ttk


APP_TITLE = "EarnApp Proxy Checker"
VERSION = "1.3"
IPIFY_URL = "https://api.ipify.org?format=json"
DEFAULT_EARNAPP_URL = "https://earnapp.com/api/v2/network/availability?ip={ip}"


@dataclass
class ProxyItem:
    raw: str
    url: str
    display: str


def parse_proxy(line: str) -> ProxyItem:
    value = line.strip()
    if not value or value.startswith("#"):
        raise ValueError("empty")
    if "://" not in value:
        # Accept host:port and host:port:username:password.
        parts = value.split(":")
        if len(parts) == 2:
            host, port = parts
            value = f"http://{host}:{port}"
        elif len(parts) >= 4:
            host, port = parts[0], parts[1]
            username = ":".join(parts[2:-1])
            password = parts[-1]
            value = "http://" + urllib.parse.quote(username, safe="") + ":" + urllib.parse.quote(password, safe="") + f"@{host}:{port}"
        else:
            raise ValueError("Use scheme://user:pass@host:port or host:port[:user:pass]")
    parsed = urllib.parse.urlsplit(value)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS proxy schemes are supported")
    if not parsed.hostname or not parsed.port:
        raise ValueError("Proxy host/port is invalid")
    # Validate the port access above and normalize scheme.
    safe_host = parsed.hostname
    if ":" in safe_host and not safe_host.startswith("["):
        safe_host = f"[{safe_host}]"
    auth = ""
    if parsed.username is not None:
        auth = urllib.parse.quote(urllib.parse.unquote(parsed.username), safe="") + ":"
        auth += urllib.parse.quote(urllib.parse.unquote(parsed.password or ""), safe="") + "@"
    normalized = f"{scheme}://{auth}{safe_host}:{parsed.port}"
    masked = f"{scheme}://"
    if parsed.username is not None:
        masked += "***:***@"
    masked += f"{safe_host}:{parsed.port}"
    return ProxyItem(raw=line.strip(), url=normalized, display=masked)


def request_through_proxy(url: str, proxy_url: str, timeout: int) -> bytes:
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    )
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "EarnAppProxyChecker/1.1", "Accept": "application/json,text/plain,*/*"},
    )
    with opener.open(req, timeout=timeout) as response:
        return response.read(1024 * 128)


def get_exit_ip(proxy_url: str, timeout: int) -> str:
    data = request_through_proxy(IPIFY_URL, proxy_url, timeout)
    parsed = json.loads(data.decode("utf-8", "replace"))
    ip = str(parsed.get("ip", "")).strip()
    if not ip:
        raise RuntimeError("ipify did not return an IP address")
    return ip


def earnapp_ip_status(ip: str, endpoint_template: str, timeout: int) -> tuple[str, str]:
    if not endpoint_template.strip():
        return "UNKNOWN", "EarnApp endpoint not configured"
    url = endpoint_template.strip().replace("{ip}", urllib.parse.quote(ip, safe=""))
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "EarnAppProxyChecker/1.1", "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as response:
            body = response.read(256 * 1024).decode("utf-8", "replace")
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            return "UNKNOWN", "Unrecognized EarnApp response"
        # Interpret only explicit, unambiguous status fields. Do not guess.
        flat = json.dumps(payload, ensure_ascii=False).lower()
        for key in ("flagged", "blocked", "blacklisted", "banned", "abuse"):
            if isinstance(payload, dict) and payload.get(key) is True:
                return "FLAGGED", f"API field {key}=true"
        if isinstance(payload, dict):
            status = str(payload.get("status", payload.get("result", ""))).lower()
            if status in ("flagged", "blocked", "blacklisted", "banned", "abuse"):
                return "FLAGGED", f"API status: {status}"
            if status in ("clean", "ok", "allowed", "available", "good"):
                return "CLEAN", f"API status: {status}"
        return "UNKNOWN", "API response has no recognized status"
    except Exception as exc:
        return "UNKNOWN", f"EarnApp lookup unavailable: {type(exc).__name__}"


def proxy_tcp_ping(item: ProxyItem, timeout: int) -> tuple[str, float | None]:
    """Measure TCP connect latency to proxy host:port, not ICMP ping."""
    parsed = urllib.parse.urlsplit(item.url)
    started = time.monotonic()
    try:
        with socket.create_connection((parsed.hostname, parsed.port), timeout=timeout):
            return "OK", round((time.monotonic() - started) * 1000, 1)
    except Exception as exc:
        return f"FAILED: {type(exc).__name__}", None


def check_one(item: ProxyItem, timeout: int, endpoint: str) -> dict:
    started = time.monotonic()
    ping_status, ping_ms = proxy_tcp_ping(item, timeout)
    try:
        ip = get_exit_ip(item.url, timeout)
        status, detail = earnapp_ip_status(ip, endpoint, timeout)
        return {
            "proxy": item.display,
            "exit_ip": ip,
            "connectivity": "OK",
            "ping": f"{ping_ms} ms" if ping_ms is not None else ping_status,
            "ping_ms": ping_ms,
            "earnapp_status": status,
            "detail": detail,
            "elapsed_s": round(time.monotonic() - started, 2),
        }
    except Exception as exc:
        return {
            "proxy": item.display,
            "exit_ip": "",
            "connectivity": "FAILED",
            "ping": f"{ping_ms} ms" if ping_ms is not None else ping_status,
            "ping_ms": ping_ms,
            "earnapp_status": "UNKNOWN",
            "detail": f"{type(exc).__name__}: {str(exc)[:180]}",
            "elapsed_s": round(time.monotonic() - started, 2),
        }


class App:
    def __init__(self, root: Tk):
        self.root = root
        root.title(f"{APP_TITLE} v{VERSION}")
        root.geometry("1050x650")
        root.minsize(820, 500)
        self.events: queue.Queue = queue.Queue()
        self.results: list[dict] = []
        self.items: list[ProxyItem] = []
        self.paste_text = ""
        self.running = False
        self.stop_event = threading.Event()

        self.timeout = IntVar(value=12)
        self.workers = IntVar(value=100)
        self.endpoint = StringVar(value=DEFAULT_EARNAPP_URL)
        self.status = StringVar(value="Ready")
        self._build()
        self.root.after(120, self._poll)

    def _build(self):
        outer = ttk.Frame(self.root, padding=10)
        outer.pack(fill="both", expand=True)

        top = ttk.Frame(outer)
        top.pack(fill="x")
        ttk.Label(top, text="EarnApp Proxy Checker", font=("Segoe UI", 16, "bold")).pack(side="left")
        ttk.Label(top, text=f"v{VERSION}  |  HTTP / HTTPS  |  No pip required").pack(side="right")

        controls = ttk.LabelFrame(outer, text="Settings", padding=8)
        controls.pack(fill="x", pady=(10, 8))
        ttk.Label(controls, text="Timeout (s)").grid(row=0, column=0, sticky="w")
        ttk.Spinbox(controls, from_=3, to=120, width=6, textvariable=self.timeout).grid(row=0, column=1, padx=(5, 15))
        ttk.Label(controls, text="Threads").grid(row=0, column=2, sticky="w")
        ttk.Spinbox(controls, from_=1, to=1000, width=6, textvariable=self.workers).grid(row=0, column=3, padx=(5, 15))
        ttk.Label(controls, text="EarnApp IP endpoint").grid(row=1, column=0, sticky="w", pady=(8, 0))
        ttk.Entry(controls, textvariable=self.endpoint).grid(row=1, column=1, columnspan=5, sticky="ew", pady=(8, 0))
        controls.columnconfigure(5, weight=1)

        from tkinter import Text
        paste_frame = ttk.LabelFrame(outer, text="Paste multiple proxies here (one per line)", padding=6)
        paste_frame.pack(fill="x", pady=(0, 7))
        self.proxy_text = Text(paste_frame, height=5, wrap="none", undo=True)
        self.proxy_text.pack(fill="both", expand=True)
        if self.paste_text:
            self.proxy_text.insert("1.0", self.paste_text)

        actions = ttk.Frame(outer)
        actions.pack(fill="x", pady=(0, 8))
        ttk.Button(actions, text="Load pasted proxies", command=self.load_pasted).pack(side="left")
        ttk.Button(actions, text="Import TXT / CSV / XLSX", command=self.load_file).pack(side="left", padx=5)
        ttk.Button(actions, text="Clear", command=self.clear_all).pack(side="left")
        self.start_btn = ttk.Button(actions, text="Start check", command=self.start)
        self.start_btn.pack(side="left", padx=5)
        self.stop_btn = ttk.Button(actions, text="Stop", command=self.stop, state="disabled")
        self.stop_btn.pack(side="left")
        ttk.Button(actions, text="Export CSV (masked)", command=self.export_csv).pack(side="right")
        ttk.Button(actions, text="Export TXT (credentials)", command=self.export_txt).pack(side="right", padx=5)

        cols = ("proxy", "exit_ip", "connectivity", "ping", "earnapp_status", "detail", "elapsed_s")
        self.tree = ttk.Treeview(outer, columns=cols, show="headings", height=18)
        headings = {
            "proxy": ("Proxy (credentials masked)", 260),
            "exit_ip": ("Exit IP", 130),
            "connectivity": ("Connection", 90),
            "ping": ("TCP ping", 90),
            "earnapp_status": ("EarnApp", 90),
            "detail": ("Details", 300),
            "elapsed_s": ("Seconds", 75),
        }
        for col, (label, width) in headings.items():
            self.tree.heading(col, text=label)
            self.tree.column(col, width=width, minwidth=65, stretch=(col == "detail"))
        self.tree.pack(fill="both", expand=True)
        self.tree.tag_configure("CLEAN", foreground="#16803c")
        self.tree.tag_configure("FLAGGED", foreground="#c62828")
        self.tree.tag_configure("UNKNOWN", foreground="#9a6700")

        bottom = ttk.Frame(outer)
        bottom.pack(fill="x", pady=(8, 0))
        ttk.Label(bottom, textvariable=self.status).pack(side="left")
        ttk.Label(
            bottom,
            text="TCP ping = time to connect to proxy host:port (not ICMP ping). Credentials are masked.",
        ).pack(side="right")

    def load_pasted(self):
        self.paste_text = self.proxy_text.get("1.0", END).strip()
        self.set_items(self.paste_text.splitlines())

    def clear_all(self):
        self.proxy_text.delete("1.0", END)
        self.paste_text = ""
        self.items = []
        self.results = []
        for row in self.tree.get_children():
            self.tree.delete(row)
        self.status.set("Proxy list and results cleared.")

    def load_file(self):
        path = filedialog.askopenfilename(
            filetypes=[
                ("Supported proxy lists", "*.txt *.csv *.xlsx"),
                ("Text files", "*.txt"),
                ("CSV files", "*.csv"),
                ("Excel workbooks", "*.xlsx"),
                ("All files", "*.*"),
            ]
        )
        if not path:
            return
        try:
            lower = path.lower()
            if lower.endswith(".xlsx"):
                lines = self._read_xlsx_proxy_values(path)
            elif lower.endswith(".csv"):
                lines = self._read_csv_proxy_values(path)
            else:
                with open(path, "r", encoding="utf-8-sig") as f:
                    lines = f.read().splitlines()
            self.set_items(lines)
            self.status.set(f"Loaded {len(self.items)} proxies from {path.rsplit('/', 1)[-1]}.")
        except Exception as exc:
            messagebox.showerror("Import failed", str(exc))

    def _read_csv_proxy_values(self, path):
        values = []
        with open(path, "r", encoding="utf-8-sig", newline="") as f:
            sample = f.read(4096)
            f.seek(0)
            try:
                dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
            except csv.Error:
                dialect = csv.excel
            for row in csv.reader(f, dialect):
                for cell in row:
                    value = str(cell).strip()
                    if value and value.lower() not in ("proxy", "proxies", "address", "server"):
                        values.append(value)
        return values

    def _read_xlsx_proxy_values(self, path):
        """Read proxy cells from .xlsx without requiring third-party packages."""
        ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
              "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
              "rel": "http://schemas.openxmlformats.org/package/2006/relationships"}
        values = []
        with zipfile.ZipFile(path, "r") as book:
            shared = []
            if "xl/sharedStrings.xml" in book.namelist():
                root = ET.fromstring(book.read("xl/sharedStrings.xml"))
                for item in root.findall("m:si", ns):
                    shared.append("".join(t.text or "" for t in item.findall(".//m:t", ns)))
            workbook = ET.fromstring(book.read("xl/workbook.xml"))
            rels = ET.fromstring(book.read("xl/_rels/workbook.xml.rels"))
            targets = {rel.attrib["Id"]: rel.attrib["Target"] for rel in rels.findall("rel:Relationship", ns)}
            sheets = workbook.findall("m:sheets/m:sheet", ns)
            for sheet in sheets:
                rel_id = sheet.attrib.get("{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id")
                target = targets.get(rel_id)
                if not target:
                    continue
                sheet_path = target.lstrip("/")
                if not sheet_path.startswith("xl/"):
                    sheet_path = "xl/" + sheet_path
                if sheet_path not in book.namelist():
                    continue
                root = ET.fromstring(book.read(sheet_path))
                for cell in root.findall(".//m:sheetData/m:row/m:c", ns):
                    value_node = cell.find("m:v", ns)
                    if value_node is None:
                        continue
                    value = value_node.text or ""
                    if cell.attrib.get("t") == "s":
                        try:
                            value = shared[int(value)]
                        except (ValueError, IndexError):
                            continue
                    value = value.strip()
                    if value and value.lower() not in ("proxy", "proxies", "address", "server"):
                        values.append(value)
        return values

    def paste_dialog(self):
        win = Toplevel(self.root)
        win.title("Paste proxy list")
        win.geometry("700x460")
        win.transient(self.root)
        ttk.Label(
            win,
            text="Paste one proxy per line. The text is retained when you close and reopen this window.",
        ).pack(anchor="w", padx=10, pady=8)
        from tkinter import Text
        frame = ttk.Frame(win)
        frame.pack(fill="both", expand=True, padx=10, pady=5)
        box = Text(frame, wrap="none", undo=True)
        scroll_y = ttk.Scrollbar(frame, orient="vertical", command=box.yview)
        scroll_x = ttk.Scrollbar(frame, orient="horizontal", command=box.xview)
        box.configure(yscrollcommand=scroll_y.set, xscrollcommand=scroll_x.set)
        box.grid(row=0, column=0, sticky="nsew")
        scroll_y.grid(row=0, column=1, sticky="ns")
        scroll_x.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        if self.paste_text:
            box.insert("1.0", self.paste_text)

        buttons = ttk.Frame(win)
        buttons.pack(fill="x", padx=10, pady=8)

        def save_text():
            self.paste_text = box.get("1.0", END).strip()
            if not self.paste_text:
                messagebox.showwarning("Empty list", "Paste at least one proxy before saving.", parent=win)
                return
            self.set_items(self.paste_text.splitlines())
            self.status.set(f"Saved paste buffer and loaded {len(self.items)} proxies.")
            messagebox.showinfo("Saved", f"Paste buffer saved in this session. Loaded {len(self.items)} valid proxies.", parent=win)

        def clear_text():
            box.delete("1.0", END)
            self.paste_text = ""
            self.items = []
            self.status.set("Paste buffer cleared.")
        
        ttk.Button(buttons, text="Save & load proxies", command=save_text).pack(side="left")
        ttk.Button(buttons, text="Clear", command=clear_text).pack(side="left", padx=6)
        ttk.Button(buttons, text="Close", command=win.destroy).pack(side="right")

    def set_items(self, lines):
        items, errors = [], []
        seen = set()
        for number, line in enumerate(lines, 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            try:
                item = parse_proxy(line)
                if item.url not in seen:
                    items.append(item)
                    seen.add(item.url)
            except Exception as exc:
                errors.append(f"Line {number}: {exc}")
        self.items = items
        self.results = []
        for row in self.tree.get_children():
            self.tree.delete(row)
        self.status.set(f"Loaded {len(items)} proxies; skipped {len(errors)} invalid/duplicate lines.")
        if errors:
            messagebox.showwarning("Some lines were skipped", "\n".join(errors[:12]))

    def start(self):
        if self.running:
            return
        if not self.items:
            messagebox.showinfo("No proxies", "Load a TXT file or paste a proxy list first.")
            return
        try:
            timeout = max(3, min(120, int(self.timeout.get())))
            workers = max(1, min(1000, int(self.workers.get())))
        except Exception:
            messagebox.showerror("Invalid settings", "Timeout and threads must be whole numbers.")
            return
        self.running = True
        self.stop_event.clear()
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.status.set(f"Checking {len(self.items)} proxies...")
        threading.Thread(target=self._run_checks, args=(timeout, workers, self.endpoint.get()), daemon=True).start()

    def _run_checks(self, timeout, workers, endpoint):
        from concurrent.futures import ThreadPoolExecutor, as_completed
        done = 0
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(check_one, item, timeout, endpoint): item for item in self.items}
            for future in as_completed(futures):
                if self.stop_event.is_set():
                    for f in futures:
                        f.cancel()
                    break
                try:
                    result = future.result()
                except Exception as exc:
                    item = futures[future]
                    result = {"proxy": item.display, "exit_ip": "", "connectivity": "FAILED",
                              "ping": "", "ping_ms": None, "earnapp_status": "UNKNOWN", "detail": str(exc), "elapsed_s": 0}
                self.events.put(("result", result))
                done += 1
                self.events.put(("progress", done, len(self.items)))
        self.events.put(("finished", done, len(self.items)))

    def stop(self):
        self.stop_event.set()
        self.status.set("Stopping after current requests finish...")

    def _poll(self):
        try:
            while True:
                event = self.events.get_nowait()
                if event[0] == "result":
                    result = event[1]
                    self.results.append(result)
                    self.tree.insert("", END, values=(
                        result["proxy"], result["exit_ip"], result["connectivity"],
                        result.get("ping", ""), result["earnapp_status"], result["detail"], result["elapsed_s"],
                    ), tags=(result["earnapp_status"],))
                elif event[0] == "progress":
                    self.status.set(f"Checked {event[1]}/{event[2]}...")
                elif event[0] == "finished":
                    self.running = False
                    self.start_btn.config(state="normal")
                    self.stop_btn.config(state="disabled")
                    self.status.set(f"Finished: {len(self.results)} results received; {event[1]}/{event[2]} completed.")
        except queue.Empty:
            pass
        self.root.after(120, self._poll)

    def export_csv(self):
        if not self.results:
            messagebox.showinfo("No results", "There are no results to export.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")])
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                writer = csv.DictWriter(f, fieldnames=list(self.results[0].keys()))
                writer.writeheader()
                writer.writerows(self.results)
            messagebox.showinfo("Exported", "CSV saved. Proxy credentials are masked.")
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc))

    def export_txt(self):
        if not self.results:
            messagebox.showinfo("No results", "There are no results to export.")
            return
        if not messagebox.askyesno("Sensitive data", "TXT export includes the original proxy list and may contain usernames/passwords. Continue?"):
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text files", "*.txt")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write("# Original proxy entries (may contain credentials)\\n")
                f.write("\\n".join(item.raw for item in self.items))
                f.write("\\n")
            messagebox.showinfo("Exported", "Original proxy list saved. Keep this file private.")
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc))


def main():
    root = Tk()
    try:
        ttk.Style().theme_use("clam")
    except Exception:
        pass
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()