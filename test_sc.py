import subprocess, re
active = set()
res = subprocess.run(['sc.exe', 'query', 'type=', 'service'], capture_output=True, text=True)
current_svc = None
for line in res.stdout.splitlines():
    line_stripped = line.strip()
    match_svc = re.match(r"^SERVICE_NAME:\s*WireGuardTunnel\$(.+)$", line_stripped, re.IGNORECASE)
    if match_svc:
        current_svc = match_svc.group(1).strip()
    elif current_svc and "STATE" in line_stripped and ("RUNNING" in line_stripped or " 4 " in line_stripped):
        active.add(current_svc)
        current_svc = None
    elif line_stripped.startswith("SERVICE_NAME:"):
        current_svc = None
print("Detected active services:", active)
