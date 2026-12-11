# Digital Forensic Interface

This ZIP contains the Python desktop dashboard for the ESP32-S3 Wi-Fi metadata project.

## Included files
- `Python_Code/dashboard.py` — desktop GUI
- `requirements.txt` — required Python packages
- `Evidence/` — destination folder for collected evidence files

## Requirements
- Windows laptop (recommended for this beginner setup)
- Python 3 installed
- ESP32-S3 connected by a USB data cable
- ESP32 sketch that sends one JSON object per line at 115200 baud

## Installation
1. Extract this ZIP file.
2. Open Command Prompt in the extracted `Digital_Forensic_Interface` folder.
3. Install packages:

   `py -m pip install -r requirements.txt`

4. Run the dashboard:

   `py Python_Code\dashboard.py`

## Use
1. Upload the ESP32 metadata sketch to the board.
2. Close Arduino IDE Serial Monitor. Only one program can use the COM port at a time.
3. In the dashboard, click **Refresh Ports**.
4. Select the ESP32 COM port and click **Connect ESP32**.
5. JSON event records received from the board are saved to:
   - `Evidence/evidence.csv`
   - `Evidence/evidence.jsonl`
6. Click **Generate SHA-256 Hash** after collection.
7. Click **Verify Integrity** to compare current files with the saved manifest.

## Important limitations
- This is a learning prototype, not a certified forensic acquisition tool.
- The ESP32 sketch monitors its own Wi-Fi connection and status; it does not capture all traffic or activity from every device on the router.
- The hash manifest is stored in the same Evidence folder for convenience. For stronger evidence handling, copy it to separate protected storage and maintain a documented chain of custody.
- Generate a new manifest after finishing collection. If evidence files change after hashing, verification should report `MODIFIED`.
- Keep the Arduino Serial Monitor closed while the dashboard is connected.
