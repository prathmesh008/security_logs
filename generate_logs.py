import random
import datetime
import os

LOG_FILE = "server.log"
NUM_ENTRIES = 10000
ATTACK_IP = "192.168.1.100"
SAFE_IPS = [f"192.168.1.{i}" for i in range(1, 20)]
ACTIONS = ["LOGIN", "LOGOUT", "DOWNLOAD", "UPLOAD"]

def generate_logs():
    with open(LOG_FILE, "w") as f:
        start_time = datetime.datetime(2025, 1, 12, 10, 0, 0)
        
        for i in range(NUM_ENTRIES):
            # Advance time slightly (0 to 2 seconds)
            start_time += datetime.timedelta(seconds=random.randint(0, 2))
            
            # 10% chance of a "Brute Force" burst from ATTACK_IP
            if random.random() < 0.1:
                # Generate a burst of 6-10 requests in 1 second
                for _ in range(random.randint(6, 10)):
                    timestamp = start_time.strftime("%Y-%m-%dT%H:%M:%S")
                    f.write(f"{timestamp} {ATTACK_IP} LOGIN\n")
            
            # Normal traffic
            ip = random.choice(SAFE_IPS)
            action = random.choice(ACTIONS)
            timestamp = start_time.strftime("%Y-%m-%dT%H:%M:%S")
            f.write(f"{timestamp} {ip} {action}\n")
            
    print(f"Generated {LOG_FILE} with ~{NUM_ENTRIES} entries.")

if __name__ == "__main__":
    generate_logs()
