import customtkinter as ctk
import serial
import serial.tools.list_ports
import threading
import json
import csv
import os
import hashlib
import queue
from datetime import datetime

# Digital Forensic Evidence Collection - desktop interface
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("green")

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_DIR = os.path.join(ROOT, "Evidence")
CSV_PATH = os.path.join(EVIDENCE_DIR, "evidence.csv")
JSONL_PATH = os.path.join(EVIDENCE_DIR, "evidence.jsonl")
MANIFEST_PATH = os.path.join(EVIDENCE_DIR, "hash_manifest.txt")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

ui_queue = queue.Queue()
serial_connection = None
reader_thread = None
stop_event = threading.Event()
record_count = 0


def write_record(record):
    global record_count
    fields = ["timestamp", "event", "ssid", "mac", "ip", "rssi"]
    row = {key: record.get(key, "") for key in fields}

    file_exists = os.path.exists(CSV_PATH)
    with open(CSV_PATH, "a", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        if not file_exists or os.path.getsize(CSV_PATH) == 0:
            writer.writeheader()
        writer.writerow(row)

    with open(JSONL_PATH, "a", encoding="utf-8") as file:
        file.write(json.dumps(record, ensure_ascii=False) + "\n")

    record_count += 1
    ui_queue.put(("count", record_count))


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generate_hashes():
    files = [CSV_PATH, JSONL_PATH]
    existing = [path for path in files if os.path.isfile(path)]
    if not existing:
        return "No evidence files found yet."

    # The manifest is written after hashing the evidence files.
    lines = []
    for path in existing:
        lines.append(f"{sha256_file(path)}  {os.path.basename(path)}")

    with open(MANIFEST_PATH, "w", encoding="utf-8") as file:
        file.write("\n".join(lines) + "\n")
    return "SHA-256 manifest created:\n" + "\n".join(lines)


def verify_hashes():
    if not os.path.isfile(MANIFEST_PATH):
        return "Manifest not found. Generate hashes first."

    results = []
    with open(MANIFEST_PATH, "r", encoding="utf-8") as file:
        entries = [line.strip() for line in file if line.strip()]

    for entry in entries:
        try:
            expected, filename = entry.split("  ", 1)
        except ValueError:
            results.append("Invalid manifest entry")
            continue

        path = os.path.join(EVIDENCE_DIR, filename)
        if not os.path.isfile(path):
            results.append(f"{filename}: MISSING")
        elif sha256_file(path) == expected:
            results.append(f"{filename}: INTEGRITY OK")
        else:
            results.append(f"{filename}: MODIFIED")

    return "\n".join(results) if results else "Manifest is empty."


def serial_reader(port_name):
    global serial_connection
    try:
        serial_connection = serial.Serial(port_name, 115200, timeout=1)
        ui_queue.put(("status", f"CONNECTED — {port_name}"))
        ui_queue.put(("log", f"[{datetime.now():%H:%M:%S}] Serial connection opened."))

        while not stop_event.is_set():
            raw = serial_connection.readline()
            if not raw:
                continue

            line = raw.decode("utf-8", errors="replace").strip()
            if not line:
                continue

            try:
                record = json.loads(line)
                if isinstance(record, dict) and "event" in record:
                    write_record(record)
                    ui_queue.put(("record", record))
                else:
                    ui_queue.put(("log", line))
            except json.JSONDecodeError:
                # Boot messages and diagnostic text are shown, but not saved as evidence.
                ui_queue.put(("log", line))

    except Exception as error:
        ui_queue.put(("log", f"Serial error: {error}"))
    finally:
        if serial_connection is not None:
            try:
                if serial_connection.is_open:
                    serial_connection.close()
            except Exception:
                pass
        serial_connection = None
        ui_queue.put(("status", "DISCONNECTED"))


def refresh_ports():
    ports = [port.device for port in serial.tools.list_ports.comports()]
    port_menu.configure(values=ports if ports else ["No COM ports found"])
    port_menu.set(ports[0] if ports else "No COM ports found")
    add_log(f"Found {len(ports)} serial port(s).")


def connect_device():
    global reader_thread
    if reader_thread is not None and reader_thread.is_alive():
        add_log("Already connected or connecting.")
        return

    port_name = port_menu.get()
    if not port_name or port_name == "No COM ports found":
        add_log("No COM port selected. Check the USB cable and refresh ports.")
        return

    stop_event.clear()
    reader_thread = threading.Thread(
        target=serial_reader, args=(port_name,), daemon=True
    )
    reader_thread.start()


def disconnect_device():
    stop_event.set()
    add_log("Disconnect requested. Waiting for serial reader to stop...")


def add_log(message):
    log_box.configure(state="normal")
    log_box.insert("end", message + "\n")
    log_box.see("end")
    log_box.configure(state="disabled")


def show_record(record):
    event = record.get("event", "UNKNOWN")
    timestamp = record.get("timestamp", "")
    ssid = record.get("ssid", "")
    ip = record.get("ip", "")
    mac = record.get("mac", "")
    rssi = record.get("rssi", "")
    details = (
        f"{timestamp} | {event}\n"
        f"SSID: {ssid}    IP: {ip}    MAC: {mac}    RSSI: {rssi}"
    )
    add_log(details)


def process_queue():
    while True:
        try:
            kind, value = ui_queue.get_nowait()
        except queue.Empty:
            break

        if kind == "status":
            status_label.configure(text=value)
            status_dot.configure(text="●", text_color="#35d07f" if value.startswith("CONNECTED") else "#e5a84b")
        elif kind == "record":
            show_record(value)
        elif kind == "log":
            add_log(value)
        elif kind == "count":
            count_label.configure(text=str(value))

    app.after(150, process_queue)


def on_generate_hash():
    result = generate_hashes()
    add_log(result)


def on_verify():
    add_log("INTEGRITY CHECK:\n" + verify_hashes())


def open_evidence_folder():
    # Open the evidence folder using Windows Explorer.
    if os.name == "nt":
        os.startfile(EVIDENCE_DIR)
    else:
        add_log(f"Evidence folder: {EVIDENCE_DIR}")


app = ctk.CTk()
app.title("Digital Forensic Evidence Collection System")
app.geometry("1080x760")
app.minsize(850, 620)
app.configure(fg_color="#0b1220")

header = ctk.CTkFrame(app, fg_color="#111c2e", corner_radius=16)
header.pack(fill="x", padx=22, pady=(22, 14))

ctk.CTkLabel(
    header, text="DIGITAL FORENSIC",
    font=ctk.CTkFont(size=25, weight="bold"), text_color="#e8f1ff"
).pack(anchor="w", padx=22, pady=(18, 0))
ctk.CTkLabel(
    header, text="EVIDENCE COLLECTION & INTEGRITY VERIFICATION",
    font=ctk.CTkFont(size=12, weight="bold"), text_color="#6ee7a8"
).pack(anchor="w", padx=23, pady=(2, 18))

top = ctk.CTkFrame(app, fg_color="transparent")
top.pack(fill="x", padx=22, pady=4)

device_card = ctk.CTkFrame(top, fg_color="#111c2e", corner_radius=14)
device_card.pack(side="left", fill="both", expand=True, padx=(0, 8))
ctk.CTkLabel(device_card, text="DEVICE STATUS", text_color="#8fa3bd",
             font=ctk.CTkFont(size=11, weight="bold")).pack(anchor="w", padx=16, pady=(14, 2))
status_row = ctk.CTkFrame(device_card, fg_color="transparent")
status_row.pack(anchor="w", padx=16, pady=(0, 14))
status_dot = ctk.CTkLabel(status_row, text="●", text_color="#e5a84b", font=ctk.CTkFont(size=17))
status_dot.pack(side="left", padx=(0, 8))
status_label = ctk.CTkLabel(status_row, text="DISCONNECTED", text_color="#e8f1ff",
                             font=ctk.CTkFont(size=15, weight="bold"))
status_label.pack(side="left")

count_card = ctk.CTkFrame(top, fg_color="#111c2e", corner_radius=14)
count_card.pack(side="left", fill="both", expand=True, padx=(8, 0))
ctk.CTkLabel(count_card, text="RECORDS COLLECTED", text_color="#8fa3bd",
             font=ctk.CTkFont(size=11, weight="bold")).pack(anchor="w", padx=16, pady=(14, 2))
count_label = ctk.CTkLabel(count_card, text="0", text_color="#6ee7a8",
                            font=ctk.CTkFont(size=25, weight="bold"))
count_label.pack(anchor="w", padx=16, pady=(0, 10))

controls = ctk.CTkFrame(app, fg_color="#111c2e", corner_radius=14)
controls.pack(fill="x", padx=22, pady=14)
ctk.CTkLabel(controls, text="USB SERIAL CONNECTION",
             text_color="#8fa3bd", font=ctk.CTkFont(size=11, weight="bold")).pack(anchor="w", padx=16, pady=(14, 6))

control_row = ctk.CTkFrame(controls, fg_color="transparent")
control_row.pack(fill="x", padx=16, pady=(0, 14))
port_menu = ctk.CTkOptionMenu(control_row, values=["No COM ports found"], width=190)
port_menu.pack(side="left", padx=(0, 8))
ctk.CTkButton(control_row, text="Refresh Ports", command=refresh_ports, width=120).pack(side="left", padx=5)
ctk.CTkButton(control_row, text="Connect ESP32", command=connect_device,
              fg_color="#168653", hover_color="#116b42", width=130).pack(side="left", padx=5)
ctk.CTkButton(control_row, text="Disconnect", command=disconnect_device,
              fg_color="#8b3944", hover_color="#6e2d36", width=110).pack(side="left", padx=5)

evidence = ctk.CTkFrame(app, fg_color="#111c2e", corner_radius=14)
evidence.pack(fill="both", expand=True, padx=22, pady=(0, 14))
ctk.CTkLabel(evidence, text="LIVE EVIDENCE ACTIVITY",
             text_color="#8fa3bd", font=ctk.CTkFont(size=11, weight="bold")).pack(anchor="w", padx=16, pady=(14, 8))
log_box = ctk.CTkTextbox(evidence, fg_color="#080e18", text_color="#c9f7dc",
                         font=ctk.CTkFont(family="Consolas", size=12),
                         corner_radius=10)
log_box.pack(fill="both", expand=True, padx=16, pady=(0, 14))
log_box.configure(state="disabled")

actions = ctk.CTkFrame(app, fg_color="transparent")
actions.pack(fill="x", padx=22, pady=(0, 18))
ctk.CTkButton(actions, text="Generate SHA-256 Hash", command=on_generate_hash,
              fg_color="#176b91", hover_color="#125574").pack(side="left", padx=(0, 8))
ctk.CTkButton(actions, text="Verify Integrity", command=on_verify,
              fg_color="#168653", hover_color="#116b42").pack(side="left", padx=8)
ctk.CTkButton(actions, text="Open Evidence Folder", command=open_evidence_folder,
              fg_color="#35465f", hover_color="#29384d").pack(side="right")

add_log("System ready. Connect the ESP32-S3 to begin.")
refresh_ports()
process_queue()
app.mainloop()
