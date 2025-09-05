# Hands-on Guide

This guide extends the README with a practical workflow for the **PIP'd Employee Exfiltration** scenario.

## Goals
- Identify whether archiving and exfiltration occurred on `windows-target-1`.
- Build a precise **timeline** across processes, files, and network events.
- Document findings and response recommendations.

## Steps

1. **Confirm Telemetry Flow**
   - In MDE, open **Advanced Hunting**.
   - Run a quick query for `DeviceProcessEvents` filtered by `DeviceName == "windows-target-1"` over the last 24h.

2. **Discover Archiving Tools**
   - Run `detections/kql/archive-process-discovery.kql`.
   - Note `Timestamp`, `ProcessCommandLine`, `InitiatingProcessParentFileName`.

3. **Time-Pivot for File Operations**
   - Choose a suspicious `Timestamp` (T0).
   - Execute `file-activity-window.kql` with ±1 minute around T0.
   - Look for creations/reads of archives (e.g., `.zip`, `.7z`), temp paths, and source folders.

4. **Time-Pivot for Network**
   - Execute `network-activity-window.kql` ±2 minutes around T0.
   - Identify destinations (IP, FQDN), ports, protocols, and bytes sent.

5. **Hypothesis & ATT&CK Mapping**
   - If archiving and outbound traffic correlate, map to **T1560** and relevant exfil techniques.
   - Validate that the process lineage supports the hypothesis (e.g., `powershell.exe` → archiver).

6. **Response**
   - If confirmed: isolate endpoint, block binaries/hashes, rotate credentials, and begin containment.
   - Preserve evidence for forensic follow-up.

7. **Report & Improve**
   - Fill `docs/report-template.md`.
   - Add notes to `docs/improvements.md` and propose new detections in `detections/`.

## Notes
- Replace the `specificTime` constants in the example KQL with the T0 you discover.
- You can export hunting results as CSV/JSON and save **sanitized** samples into `examples/` for training.
