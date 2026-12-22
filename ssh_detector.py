import json
import csv
import re
from datetime import datetime
from collections import defaultdict
import time

log_pattern = re.compile(
        r"^(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+).*(?P<status>Accepted|Failed) password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
    )

def parse_line(line):
    matched_log = log_pattern.search(line)
    if matched_log:
        return{
            "timestamp" : matched_log.group("timestamp"),
            "status" : matched_log.group("status"),
            "user" : matched_log.group("user"),
            "ip" : matched_log.group("ip")
            }  
    else:
        return None

def monitor_log(filename, config):
    live_logs = []
    printed_count = 0
    
    try:
        with open(filename, "r") as file:
            file.seek(0,2)
            print(f"Monitoring {filename} in real time.....(Press Ctrl + C to stop)")
            
            while True:
                line = file.readline()
                if not line:
                    time.sleep(1)
                    continue
                
                entry = parse_line(line)
                if entry:
                    live_logs.append(entry)
                    alerts, _, _, _ = detect_brute_force(
                        live_logs,
                        attempts = config["attempts"],
                        window_seconds = config["window_seconds"],
                        spray_threshold = config["spray_threshold"],
                        distributed_threshold = config["distributed_threshold"]
                    )
                    
                    if len(alerts) > printed_count:
                        for new_alert in alerts[printed_count:]:
                            print("[LIVE ALERT]", new_alert)
                        export_json(alerts)
                        export_csv(alerts)
                        printed_count = len(alerts)
                
    except FileNotFoundError:
        print("No Such File Exists")
    except KeyboardInterrupt:
        print("Monitoring stppd")

def log_reader(filename):
    parsed_logs = []
     
    try:
        with open(filename, "r") as file:
            for line in file:
                matched_log = parse_line(line)
                
                if matched_log:
                    parsed_logs.append(matched_log)

    except(FileNotFoundError):
        print(" No Such File Exists")

    return parsed_logs
#parsed_logs is the list of dictionaries

def detect_brute_force(parsed_logs, attempts = 3, window_seconds = 60, spray_threshold = 2, distributed_threshold = 2):
    failed_attempts = defaultdict(list)
    user_attempts = defaultdict(int)
    ip_to_user = defaultdict(set)
    user_to_ip = defaultdict(set)
    
    alerts = []
    alerted_ips = set()
    sprayed_ips = set()
    distributed_users = set()
    compromised_ips = set()

    for entry in parsed_logs:
        if entry["status"] == "Failed":
            user_info = entry["user"]
            failed_ip = entry["ip"]
            attempt_time = datetime.strptime(f"2026 {entry['timestamp']}", "%Y %b %d %H:%M:%S")

            failed_attempts[failed_ip].append(attempt_time)
            number_of_attempts = failed_attempts[failed_ip]
            user_attempts[user_info] = user_attempts[user_info] + 1
            ip_to_user[failed_ip].add(user_info)
            user_to_ip[user_info].add(failed_ip)
            
            if ((len(user_to_ip[user_info])) >= distributed_threshold) and user_info not in distributed_users:
                alerts.append({
                    "alert_type" : "Distributed Brute Force",
                    "Severity" : "High",
                    "mitre_id" : "T1110.001",
                    "user" : user_info,
                    "Attacking IPs" : list(user_to_ip[user_info])
                })
                distributed_users.add(user_info)
            
            if ((len(ip_to_user[failed_ip])) >= spray_threshold) and failed_ip not in sprayed_ips:
                alerts.append({
                    "alert_type" : "Password Spraying Attack",
                    "ip" : failed_ip,
                    "Severity" : "Medium",
                    "mitre_id" : "T1110.003",
                    "Usernames Tried" : list(ip_to_user[failed_ip])
                })
                sprayed_ips.add(failed_ip)
            
            if (len(number_of_attempts) >= attempts and (failed_ip not in alerted_ips)):
                time_diff = (number_of_attempts[-1] - number_of_attempts[-attempts]).total_seconds()
                
                if (time_diff <= window_seconds):
                    alerts.append({
                    "alert_type" : "SSH Brute Force Detected! All Hands on Deck!",
                    "ip" : failed_ip,
                    "Number of Attempts" : len(number_of_attempts),
                    "Severity" : "High",
                    "mitre_id" : "T1110.001",
                    "Time Window" : f"{time_diff} seconds"
                    })
                    alerted_ips.add(failed_ip)
            
        elif entry["status"] == "Accepted":
            accepted_ip = entry["ip"]
            accepted_user = entry["user"]
            
            if(len(failed_attempts[accepted_ip])) >= attempts and accepted_ip not in compromised_ips:
                alerts.append({
                "alert_type" : "Attack Successful!",
                "ip" : accepted_ip,
                "Number of Attempts" : len(failed_attempts[accepted_ip]),
                "Severity" : "Critical",
                "mitre_id" : "T1078.003",
                "user" : accepted_user 
                })
                compromised_ips.add(accepted_ip)
                
    
    return alerts, user_attempts, ip_to_user, user_to_ip #these are packed as tupple

def export_json(alerts, filename = "alerts_report.json"):
    with open(filename, "w") as file:
        json.dump(alerts, file, indent = 4)

def export_csv(alerts, filename = "alerts_report.csv"):
    if not alerts:
        return
    
    header_column = []
    for entry in alerts:
        for key in entry.keys():
            if key not in header_column:
                header_column.append(key)
    
    with open(filename, "w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames = header_column)
        writer.writeheader()
        writer.writerows(alerts)

def load_config(filename = "config.json"):
    default_dict = {
    "attempts": 3,
    "window_seconds": 60,
    "spray_threshold": 2,
    "distributed_threshold": 2
    }
    try:
        with open(filename, "r") as file:
            return json.load(file)
    except (FileNotFoundError, json.JSONDecodeError):
        print("Error!")
        return default_dict
    
#main program

if __name__ == "__main__":
    config = load_config()
    log_reader_result = log_reader("sample_auth.log")
    alert_notif, user_summary, ip_summary, user_to_ip_summary = detect_brute_force(log_reader_result, attempts=config["attempts"], window_seconds=config["window_seconds"], spray_threshold=config["spray_threshold"], distributed_threshold=config["distributed_threshold"]) #TUPPLE UNPACKING

    for entry in alert_notif:
        print(entry)
    
    export_json(alert_notif)
    export_csv(alert_notif)
    
    print("Failed attempts per user:", dict(user_summary))
    print("Attempted users per IP", dict(ip_summary))
    print("Attacking IPs per user", dict(user_to_ip_summary))
    
    monitor_log("sample_auth.log", config)
    



