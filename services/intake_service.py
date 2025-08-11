import json
import logging
import os
import hashlib
import shutil
import time
from datetime import datetime

import lief
import requests
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# --- Configuration ---
CONFIG_FILE = 'config/vt_api_key.json'
UPLOAD_DIR = 'ryha-logs/uploads'
QUARANTINE_DIR = 'ryha-logs/quarantine'
REPORTS_DIR = 'ryha-logs/malware-analysis/intake_reports'
LOG_FILE = 'ryha-logs/malware-analysis/intake.log'
ALLOWED_EXTENSIONS = ['.exe', '.py', '.sh', '.js', '.apk', '.dll']
VT_API_URL = 'https://www.virustotal.com/api/v3/files/'

# --- Logging Setup ---
logging.basicConfig(filename=LOG_FILE, level=logging.INFO,
                    format='%(asctime)s - %(levelname)s - %(message)s')

def get_api_key():
    """Reads the VirusTotal API key from the config file."""
    try:
        with open(CONFIG_FILE, 'r') as f:
            config = json.load(f)
            return config.get('virustotal_api_key')
    except FileNotFoundError:
        logging.error(f"Configuration file not found: {CONFIG_FILE}")
        return None

def get_file_hashes(filepath):
    """Generates MD5 and SHA256 hashes for a file."""
    hasher_md5 = hashlib.md5()
    hasher_sha256 = hashlib.sha256()
    try:
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hasher_md5.update(chunk)
                hasher_sha256.update(chunk)
        return hasher_md5.hexdigest(), hasher_sha256.hexdigest()
    except IOError as e:
        logging.error(f"Error reading file for hashing {filepath}: {e}")
        return None, None

def get_file_type(filepath):
    """Detects the file type (PE, ELF, Mach-O, or script)."""
    try:
        # Using lief to parse executable formats
        binary = lief.parse(filepath)
        if isinstance(binary, lief.PE.Binary):
            return "PE"
        elif isinstance(binary, lief.ELF.Binary):
            return "ELF"
        elif isinstance(binary, lief.MachO.Binary):
            return "Mach-O"

        # Fallback for scripts or other file types
        _, extension = os.path.splitext(filepath)
        if extension in ['.py', '.sh', '.js']:
            return f"script/{extension[1:]}"

        return "unknown"
    except lief.bad_file as e:
        logging.warning(f"lief could not parse {filepath}, falling back to extension. Error: {e}")
        _, extension = os.path.splitext(filepath)
        if extension in ['.py', '.sh', '.js']:
            return f"script/{extension[1:]}"
        return "unknown"
    except Exception as e:
        logging.error(f"Error detecting file type for {filepath}: {e}")
        return "unknown"

def query_virustotal(api_key, sha256_hash):
    """Queries the VirusTotal API with a SHA256 hash."""
    if not api_key or api_key == "YOUR_VIRUSTOTAL_API_KEY_HERE":
        logging.warning("VirusTotal API key not configured. Skipping query.")
        return None

    headers = {'x-apikey': api_key}
    try:
        response = requests.get(VT_API_URL + sha256_hash, headers=headers)
        if response.status_code == 200:
            # Return the entire attributes dictionary
            return response.json().get('data', {}).get('attributes', {})
        elif response.status_code == 404:
            logging.info(f"Hash {sha256_hash} not found on VirusTotal.")
            return {"status": "not_found"}
        else:
            logging.error(f"VirusTotal API error: {response.status_code} - {response.text}")
            return None
    except requests.RequestException as e:
        logging.error(f"Error querying VirusTotal API: {e}")
        return None

def create_report(data):
    """Saves the analysis report to a JSON file."""
    filename = os.path.basename(data['filename'])
    report_path = os.path.join(REPORTS_DIR, f"{filename}_{data['hash_sha256']}.json")
    try:
        with open(report_path, 'w') as f:
            json.dump(data, f, indent=4)
        logging.info(f"Intake report created for {filename} at {report_path}")
    except IOError as e:
        logging.error(f"Error writing report for {filename}: {e}")

class IntakeHandler(FileSystemEventHandler):
    """Handles file system events for new files."""
    def __init__(self, api_key):
        self.api_key = api_key

    def on_created(self, event):
        if not event.is_directory:
            filepath = event.src_path
            filename = os.path.basename(filepath)
            _, extension = os.path.splitext(filename)

            if extension.lower() in ALLOWED_EXTENSIONS:
                logging.info(f"New file detected: {filename}")
                self.process_file(filepath)

    def process_file(self, filepath):
        """Processes a single file."""
        filename = os.path.basename(filepath)

        # Respect VirusTotal API rate limit (4 reqs/min -> 15s delay)
        time.sleep(15)

        md5, sha256 = get_file_hashes(filepath)
        if not md5:
            return

        file_type = get_file_type(filepath)

        # Move to quarantine
        quarantine_path = os.path.join(QUARANTINE_DIR, filename)
        try:
            shutil.move(filepath, quarantine_path)
            logging.info(f"Moved {filename} to {quarantine_path}")
        except shutil.Error as e:
            logging.error(f"Error moving {filename} to quarantine: {e}")
            # If move fails, we might not want to proceed.
            # For this implementation, we'll still generate a report but note the original path.
            quarantine_path = "move_failed"


        vt_data = query_virustotal(self.api_key, sha256)

        vt_detection = None
        if vt_data:
            if vt_data.get("status") == "not_found":
                vt_detection = {"status": "not_found"}
            else:
                stats = vt_data.get('last_analysis_stats', {})
                positives = stats.get('malicious', 0) + stats.get('suspicious', 0)
                total = sum(stats.values())
                scan_date_ts = vt_data.get('last_analysis_date')
                scan_date = datetime.utcfromtimestamp(scan_date_ts).strftime('%Y-%m-%d') if scan_date_ts else None

                vt_detection = {
                    "positives": positives,
                    "total": total,
                    "scan_date": scan_date
                }

        report = {
            "filename": filename,
            "original_path": filepath,
            "hash_md5": md5,
            "hash_sha256": sha256,
            "file_type": file_type,
            "quarantine_path": quarantine_path,
            "virustotal_detection": vt_detection,
            "status": "pending analysis",
            "intake_timestamp": datetime.utcnow().isoformat()
        }

        create_report(report)

def main():
    """Main function to start the intake service."""
    logging.info("Starting Malware Intake Service...")

    # Create directories if they don't exist
    for d in [UPLOAD_DIR, QUARANTINE_DIR, REPORTS_DIR]:
        os.makedirs(d, exist_ok=True)

    api_key = get_api_key()
    if not api_key or api_key == "YOUR_VIRUSTOTAL_API_KEY_HERE":
        logging.warning("VirusTotal API key not found or not set. The service will run without VirusTotal integration.")

    event_handler = IntakeHandler(api_key)
    observer = Observer()
    observer.schedule(event_handler, UPLOAD_DIR, recursive=False)

    logging.info(f"Monitoring directory: {UPLOAD_DIR}")

    observer.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
    logging.info("Malware Intake Service stopped.")

if __name__ == "__main__":
    main()
